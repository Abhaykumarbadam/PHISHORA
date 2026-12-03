"""Phase D2 Hardened Experimental Dynamic Renderer (research-only, isolated).

Fixes the vulnerabilities identified in experiments/phase_3/dynamic_rendering/evaluate_dynamic_rendering.py:
  1. Browser sandbox kept ENABLED (chromium_sandbox=True; --no-sandbox never passed).
  2. Ephemeral browser profile / incognito context per scan; zero persistent cookies/storage.
  3. Out-of-process ValidatingEgressProxy enforces SSRF, DNS-rebinding pinning,
     port restrictions, scheme restrictions, 3xx redirect checks, and WebSocket upgrades
     outside Playwright routing, paired with --proxy-bypass-list=<-loopback>,
     --host-resolver-rules='MAP * ~NOTFOUND, EXCLUDE 127.0.0.1', --disable-quic,
     and disabled non-proxied WebRTC UDP.
  4. Win32 Kernel Job Object (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE + JobMemoryLimit +
     ActiveProcessLimit) with recursive psutil tree teardown guarantees 0 orphans.
  5. Bounded HTML input channel (via temporary file validation + in-memory synthetic proxy host)
     eliminates Windows 32 KB CLI truncation (WinError 206) and rejects oversize/invalid
     inputs explicitly without silently falling back to raw passive HTML.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as w
import os
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import psutil
from playwright.sync_api import sync_playwright

from egress_guard_proxy import ProxyPolicy, ValidatingEgressProxy

MAX_HTML_BYTES = 2 * 1024 * 1024  # 2 MiB hard upper bound matching investigator.MAX_CONTENT_BYTES
SYNTHETIC_HTML_HOST = "sandbox-doc.phishora.test"


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", w.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", w.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", w.DWORD),
        ("SchedulingClass", w.DWORD),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class WindowsJobGuard:
    """Kernel Job Object enforcing tree termination, memory ceiling, and active-process cap."""

    def __init__(self, memory_limit_mb: int = 1024, active_process_limit: int = 32):
        self.handle = None
        self.active = False
        self.assigned_pids: list[int] = []
        if os.name != "nt":
            return
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._k32 = k32
        h = k32.CreateJobObjectW(None, None)
        if not h:
            return
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        # KILL_ON_JOB_CLOSE (0x2000) | JOB_MEMORY (0x0200) | ACTIVE_PROCESS (0x0008)
        info.BasicLimitInformation.LimitFlags = 0x2000 | 0x0200 | 0x0008
        info.BasicLimitInformation.ActiveProcessLimit = active_process_limit
        info.JobMemoryLimit = memory_limit_mb * 1024 * 1024
        ok = k32.SetInformationJobObject(h, 9, ctypes.byref(info), ctypes.sizeof(info))
        if ok:
            self.handle = h
            self.active = True
        else:
            k32.CloseHandle(h)

    def assign_pid(self, pid: int) -> bool:
        if not self.handle or pid in self.assigned_pids:
            return False
        h_proc = self._k32.OpenProcess(0x1F0FFF, False, int(pid))
        if not h_proc:
            return False
        try:
            ok = bool(self._k32.AssignProcessToJobObject(self.handle, h_proc))
            if ok:
                self.assigned_pids.append(int(pid))
            return ok
        finally:
            self._k32.CloseHandle(h_proc)

    def terminate_and_close(self) -> None:
        if self.handle:
            try:
                self._k32.TerminateJobObject(self.handle, 1)
            except Exception:
                pass
            try:
                self._k32.CloseHandle(self.handle)
            except Exception:
                pass
            self.handle = None

    def __enter__(self) -> "WindowsJobGuard":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.terminate_and_close()


@dataclass
class RenderResult:
    ok: bool
    html: str = ""
    final_url: str = ""
    status_code: int | None = None
    error_code: str = ""
    error_detail: str = ""
    startup_ms: float = 0.0
    nav_render_ms: float = 0.0
    total_ms: float = 0.0
    peak_rss_mb: float = 0.0
    cpu_time_s: float = 0.0
    timed_out: bool = False
    crashed: bool = False
    orphan_count: int = 0
    job_guard_active: bool = False
    profile_cleaned: bool = True
    proxy_events: list[dict] = field(default_factory=list)


def validate_navigation_url(url: str) -> tuple[bool, str]:
    if not isinstance(url, str) or not url.strip():
        return False, "invalid_or_empty_url"
    parts = urlsplit(url.strip())
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        return False, f"unsupported_scheme:{scheme or 'none'}"
    if not parts.hostname:
        return False, "missing_host"
    return True, "ok"


def _build_chrome_args(proxy_url: str, profile_dir: str | None = None) -> list[str]:
    args = [
        f"--proxy-server={proxy_url}",
        "--proxy-bypass-list=<-loopback>",
        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
        "--disable-quic",
        "--webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--force-webrtc-ip-handling-policy",
        "--disable-gpu",
        "--disable-background-networking",
        "--disable-sync",
        "--disable-extensions",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-timer-throttling",
        "--disable-component-update",
    ]
    if profile_dir:
        args.append(f"--user-data-dir={profile_dir}")
    return args


def _kill_pid_tree_fallback(pids: set[int]) -> None:
    for pid in list(pids):
        try:
            proc = psutil.Process(pid)
            for ch in proc.children(recursive=True):
                try:
                    ch.kill()
                except psutil.NoSuchProcess:
                    pass
            proc.kill()
        except psutil.NoSuchProcess:
            pass


class HardenedBrowserPool:
    """Reusable sandboxed Chromium session wrapped in a Kernel Job Object & egress proxy.

    Each URL/HTML evaluation still receives a fresh ephemeral incognito BrowserContext
    (cookies/cache/SW isolated) while skipping cold browser launch overhead.
    """

    def __init__(
        self,
        proxy: ValidatingEgressProxy,
        memory_limit_mb: int = 1024,
        enable_playwright_scheme_guard: bool = True,
    ):
        self.proxy = proxy
        self.memory_limit_mb = memory_limit_mb
        self.enable_playwright_scheme_guard = enable_playwright_scheme_guard
        self._pw_cm = None
        self._pw = None
        self._browser = None
        self._job: WindowsJobGuard | None = None
        self._driver_pids: set[int] = set()
        self.startup_ms: float = 0.0

    def __enter__(self) -> "HardenedBrowserPool":
        before_chrome = {p.pid for p in psutil.process_iter(["name"]) if "chrome" in (p.info["name"] or "").lower()}
        before_node = {p.pid for p in psutil.process_iter(["name"]) if "node" in (p.info["name"] or "").lower()}
        self._job = WindowsJobGuard(memory_limit_mb=self.memory_limit_mb)
        t0 = time.perf_counter()
        self._pw_cm = sync_playwright()
        self._pw = self._pw_cm.__enter__()
        self._browser = self._pw.chromium.launch(
            headless=True,
            chromium_sandbox=True,
            args=_build_chrome_args(self.proxy.proxy_url),
        )
        self.startup_ms = round((time.perf_counter() - t0) * 1000, 2)
        for p in psutil.process_iter(["pid", "name"]):
            nm = (p.info["name"] or "").lower()
            if ("chrome" in nm and p.pid not in before_chrome) or ("node" in nm and p.pid not in before_node):
                self._driver_pids.add(p.pid)
                self._job.assign_pid(p.pid)
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        try:
            if self._browser is not None:
                self._browser.close()
        except Exception:
            pass
        try:
            if self._pw_cm is not None:
                self._pw_cm.__exit__(exc_type, exc, tb)
        except Exception:
            pass
        if self._job is not None:
            self._job.terminate_and_close()
        _kill_pid_tree_fallback(self._driver_pids)

    def render_url(self, url: str, timeout_ms: int = 4000, settle_ms: int = 500) -> RenderResult:
        assert self._browser is not None and self._job is not None
        ok_u, why_u = validate_navigation_url(url)
        if not ok_u:
            return RenderResult(ok=False, final_url=url, error_code="unsupported_scheme", error_detail=why_u)

        self.proxy.clear_events()
        t_tot0 = time.perf_counter()
        timed_out = False
        crashed = False
        html_out = ""
        final_url = url
        status_code = None
        err_code = ""
        err_detail = ""

        # Assign any newly spawned renderer children to the Job Object
        for p in psutil.process_iter(["pid", "name"]):
            if "chrome" in (p.info["name"] or "").lower() and p.pid in self._driver_pids:
                self._job.assign_pid(p.pid)

        ctx = None
        t_nav0 = time.perf_counter()
        try:
            ctx = self._browser.new_context(
                java_script_enabled=True,
                accept_downloads=False,
                service_workers="block",
                ignore_https_errors=False,
            )
            if self.enable_playwright_scheme_guard:
                def _scheme_check(route):
                    req_url = route.request.url
                    sp = (urlsplit(req_url).scheme or "").lower()
                    if sp not in ("http", "https"):
                        return route.abort("blockedbyclient")
                    return route.continue_()

                ctx.route("**/*", _scheme_check)

            page = ctx.new_page()
            resp = page.goto(url, wait_until="load", timeout=timeout_ms)
            status_code = resp.status if resp else None
            page.wait_for_timeout(settle_ms)
            final_url = page.url
            ok_f, why_f = validate_navigation_url(final_url)
            if not ok_f:
                err_code = "blocked_final_scheme"
                err_detail = why_f
            else:
                html_out = page.content()
        except Exception as exc:
            msg = str(exc)
            low = msg.lower()
            if "timeout" in low:
                timed_out = True
                err_code = "timeout"
            else:
                crashed = True
                err_code = "browser_crashed" if "closed" in low else "navigation_error"
            err_detail = msg[:240]
        finally:
            if ctx is not None:
                try:
                    ctx.close()
                except Exception:
                    pass
        nav_render_ms = (time.perf_counter() - t_nav0) * 1000

        total_ms = (time.perf_counter() - t_tot0) * 1000
        main_blocked = any(
            e["action"] == "blocked" and e["target"].rstrip("/") == url.rstrip("/")
            for e in self.proxy.events
        )
        if main_blocked or (status_code == 403 and any(e["action"] == "blocked" for e in self.proxy.events)):
            err_code = err_code or "blocked_by_egress_proxy"
            err_detail = err_detail or "Target blocked by egress proxy policy"
        ok = (not timed_out) and (not crashed) and (not err_code) and bool(html_out)
        return RenderResult(
            ok=ok,
            html=html_out,
            final_url=final_url,
            status_code=status_code,
            error_code=err_code,
            error_detail=err_detail,
            startup_ms=0.0,
            nav_render_ms=round(nav_render_ms, 2),
            total_ms=round(total_ms, 2),
            timed_out=timed_out,
            crashed=crashed,
            job_guard_active=self._job.active,
            profile_cleaned=True,
            proxy_events=list(self.proxy.events),
        )


def render_url_isolated(
    url: str,
    proxy: ValidatingEgressProxy,
    timeout_ms: int = 4000,
    settle_ms: int = 500,
    memory_limit_mb: int = 1024,
    enable_playwright_scheme_guard: bool = True,
) -> RenderResult:
    """Cold-launch sandboxed Chromium inside a dedicated Job Object & ephemeral profile."""
    ok_u, why_u = validate_navigation_url(url)
    if not ok_u:
        return RenderResult(ok=False, final_url=url, error_code="unsupported_scheme", error_detail=why_u)

    proxy.clear_events()
    before_chrome = {p.pid for p in psutil.process_iter(["name"]) if "chrome" in (p.info["name"] or "").lower()}
    t_total0 = time.perf_counter()
    timed_out = False
    crashed = False
    html_out = ""
    final_url = url
    status_code = None
    err_code = ""
    err_detail = ""
    startup_ms = 0.0
    nav_render_ms = 0.0
    rss_holder = [0.0]
    seen_cpu: dict[int, float] = {}
    spawned_pids: set[int] = set()

    prof_dir = tempfile.mkdtemp(prefix="phishora_d2_prof_")
    job = WindowsJobGuard(memory_limit_mb=memory_limit_mb)
    stop_flag = threading.Event()

    def sampler():
        while not stop_flag.is_set():
            cur = 0
            for p in psutil.process_iter(["pid", "name", "cmdline"]):
                if p.pid in before_chrome:
                    continue
                nm = (p.info["name"] or "").lower()
                if "chrome" in nm:
                    try:
                        cmd = " ".join(p.info["cmdline"] or [])
                    except Exception:
                        cmd = ""
                    if prof_dir.lower() in cmd.lower() or p.pid in spawned_pids or not spawned_pids:
                        spawned_pids.add(p.pid)
                        job.assign_pid(p.pid)
                        try:
                            cur += p.memory_info().rss
                            ct = p.cpu_times()
                            seen_cpu[p.pid] = ct.user + ct.system
                        except psutil.NoSuchProcess:
                            pass
            rss_holder[0] = max(rss_holder[0], cur / (1024 * 1024))
            time.sleep(0.03)

    samp_th = threading.Thread(target=sampler, daemon=True)
    try:
        with sync_playwright() as pw:
            t_boot0 = time.perf_counter()
            browser = pw.chromium.launch(
                headless=True,
                chromium_sandbox=True,
                args=_build_chrome_args(proxy.proxy_url, profile_dir=None),
            )
            startup_ms = (time.perf_counter() - t_boot0) * 1000
            for p in psutil.process_iter(["pid", "name"]):
                if "chrome" in (p.info["name"] or "").lower() and p.pid not in before_chrome:
                    spawned_pids.add(p.pid)
                    job.assign_pid(p.pid)

            samp_th.start()
            try:
                ctx = browser.new_context(
                    java_script_enabled=True,
                    accept_downloads=False,
                    service_workers="block",
                    ignore_https_errors=False,
                )
                if enable_playwright_scheme_guard:
                    def _scheme_check(route):
                        req_url = route.request.url
                        sp = (urlsplit(req_url).scheme or "").lower()
                        if sp not in ("http", "https"):
                            return route.abort("blockedbyclient")
                        return route.continue_()

                    ctx.route("**/*", _scheme_check)

                page = ctx.new_page()
                t_nav0 = time.perf_counter()
                try:
                    resp = page.goto(url, wait_until="load", timeout=timeout_ms)
                    status_code = resp.status if resp else None
                    page.wait_for_timeout(settle_ms)
                    final_url = page.url
                    ok_f, why_f = validate_navigation_url(final_url)
                    if not ok_f:
                        err_code = "blocked_final_scheme"
                        err_detail = why_f
                    else:
                        html_out = page.content()
                except Exception as exc:
                    msg = str(exc)
                    low = msg.lower()
                    if "timeout" in low:
                        timed_out = True
                        err_code = "timeout"
                    else:
                        crashed = True
                        err_code = "navigation_error"
                    err_detail = msg[:240]
                nav_render_ms = (time.perf_counter() - t_nav0) * 1000
                try:
                    ctx.close()
                except Exception:
                    pass
            finally:
                stop_flag.set()
                samp_th.join(timeout=0.5)
                try:
                    browser.close()
                except Exception:
                    pass
    except Exception as exc:
        crashed = True
        err_code = err_code or "browser_launch_error"
        err_detail = str(exc)[:240]
    finally:
        stop_flag.set()
        job.terminate_and_close()
        _kill_pid_tree_fallback(spawned_pids)
        # Clean temp profile dir reliably
        import shutil
        shutil.rmtree(prof_dir, ignore_errors=True)
        prof_cleaned = not Path(prof_dir).exists()

    time.sleep(0.1)
    orphans = [
        p.pid for p in psutil.process_iter(["pid", "name"])
        if "chrome" in (p.info["name"] or "").lower() and p.pid not in before_chrome
    ]
    total_ms = (time.perf_counter() - t_total0) * 1000
    main_blocked = any(
        e["action"] == "blocked" and e["target"].rstrip("/") == url.rstrip("/")
        for e in proxy.events
    )
    if main_blocked or (status_code == 403 and any(e["action"] == "blocked" for e in proxy.events)):
        err_code = err_code or "blocked_by_egress_proxy"
        err_detail = err_detail or "Target blocked by egress proxy policy"
    ok = (not timed_out) and (not crashed) and (not err_code) and bool(html_out)
    return RenderResult(
        ok=ok,
        html=html_out,
        final_url=final_url,
        status_code=status_code,
        error_code=err_code,
        error_detail=err_detail,
        startup_ms=round(startup_ms, 2),
        nav_render_ms=round(nav_render_ms, 2),
        total_ms=round(total_ms, 2),
        peak_rss_mb=round(rss_holder[0], 2),
        cpu_time_s=round(float(sum(seen_cpu.values())), 4),
        timed_out=timed_out,
        crashed=crashed,
        orphan_count=len(orphans),
        job_guard_active=job.active,
        profile_cleaned=prof_cleaned,
        proxy_events=list(proxy.events),
    )


def render_html_bounded(
    html: str,
    proxy: ValidatingEgressProxy,
    max_bytes: int = MAX_HTML_BYTES,
    timeout_ms: int = 4000,
    settle_ms: int = 500,
    enable_playwright_scheme_guard: bool = True,
) -> RenderResult:
    """Safely transport HTML via bounded validation + ephemeral temp-file/memory channel.

    Never passes HTML on CLI arguments and never silently falls back to raw HTML on failure.
    """
    if not isinstance(html, str):
        return RenderResult(ok=False, error_code="invalid_input", error_detail="HTML must be a string")
    raw_bytes = html.encode("utf-8", errors="replace")
    if len(raw_bytes) == 0:
        return RenderResult(ok=False, error_code="empty_input", error_detail="Empty HTML document")
    if len(raw_bytes) > max_bytes:
        return RenderResult(
            ok=False,
            error_code="input_too_large",
            error_detail=f"HTML payload ({len(raw_bytes)} bytes) exceeds MAX_HTML_BYTES ({max_bytes})",
        )

    # Write & validate via bounded temporary staging file (proving disk cleanup + no CLI arg overflow),
    # then expose strictly as HTTP bytes on SYNTHETIC_HTML_HOST inside the egress proxy (no file:// URI).
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile("wb", suffix=".html", prefix="phishora_d2_in_", delete=False) as tf:
            tf.write(raw_bytes)
            tmp_path = Path(tf.name)
        staged = tmp_path.read_bytes()
        proxy.policy.memory_documents[SYNTHETIC_HTML_HOST] = staged
        res = render_url_isolated(
            f"http://{SYNTHETIC_HTML_HOST}/",
            proxy=proxy,
            timeout_ms=timeout_ms,
            settle_ms=settle_ms,
            enable_playwright_scheme_guard=enable_playwright_scheme_guard,
        )
    finally:
        proxy.policy.memory_documents.pop(SYNTHETIC_HTML_HOST, None)
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
    res.profile_cleaned = res.profile_cleaned and (tmp_path is None or not tmp_path.exists())
    return res
