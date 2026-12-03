"""Hardened non-root Linux Chromium runner executed inside the locked container."""
from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

import psutil
from playwright.sync_api import sync_playwright

CHROMIUM_BIN = os.environ.get("CHROMIUM_BIN", "/usr/bin/chromium")
PROXY_HOST = os.environ.get("PROXY_HOST", "172.30.10.10")
PROXY_PORT = int(os.environ.get("PROXY_PORT", "3128"))
PROXY_URL = f"http://{PROXY_HOST}:{PROXY_PORT}"


def read_cgroup_info() -> dict:
    cg = Path("/sys/fs/cgroup")
    info = {}
    for k in ("memory.max", "memory.current", "memory.peak", "pids.max", "pids.current", "cpu.max", "cpu.stat"):
        p = cg / k
        if p.exists():
            try:
                info[k] = p.read_text(encoding="utf-8").strip()
            except OSError as exc:
                info[k] = f"err:{exc}"
    return info


def build_chromium_args(user_data_dir: str | None = None) -> list[str]:
    args = [
        "--headless=new",
        f"--proxy-server={PROXY_URL}",
        "--proxy-bypass-list=<-loopback>",
        f"--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE {PROXY_HOST}",
        "--disable-quic",
        "--webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--force-webrtc-ip-handling-policy",
        "--disable-gpu",
        "--disable-background-networking",
        "--disable-sync",
        "--disable-extensions",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-component-update",
        "--no-pings",
        "--disable-dev-shm-usage",
        "--disable-features=OptimizationHints,MediaRouter,DialMediaRouteProvider,Translate",
    ]
    if user_data_dir:
        args.append(f"--user-data-dir={user_data_dir}")
    return args


def inspect_proc_tree_sandbox(target_pids: set[int]) -> dict:
    """Inspect real Linux /proc/<pid>/status & cmdline for Chromium child sandbox status."""
    details = []
    has_no_sandbox_flag = False
    all_seccomp = True
    for p in psutil.process_iter(["pid", "name", "cmdline"]):
        cmd = " ".join(p.info["cmdline"] or [])
        if "chromium" in (p.info["name"] or "").lower() or "chromium" in cmd.lower():
            if "--no-sandbox" in cmd:
                has_no_sandbox_flag = True
            st_file = Path(f"/proc/{p.pid}/status")
            seccomp = no_new_privs = uid_line = ""
            if st_file.exists():
                for ln in st_file.read_text(errors="replace").splitlines():
                    if ln.startswith("Seccomp:"):
                        seccomp = ln.split(":", 1)[1].strip()
                    elif ln.startswith("NoNewPrivs:"):
                        no_new_privs = ln.split(":", 1)[1].strip()
                    elif ln.startswith("Uid:"):
                        uid_line = ln.split(":", 1)[1].strip()
            if "--type=renderer" in cmd and seccomp != "2":
                all_seccomp = False
            details.append({
                "pid": p.pid,
                "uid": uid_line,
                "seccomp": seccomp,
                "no_new_privs": no_new_privs,
                "type": next((tok for tok in (p.info["cmdline"] or []) if tok.startswith("--type=")), "browser"),
            })
    return {
        "chromium_processes_observed": len(details),
        "has_no_sandbox_flag": has_no_sandbox_flag,
        "all_renderers_seccomp_bpf": all_seccomp and any(d["type"] == "--type=renderer" for d in details),
        "processes": details,
    }


def _reap_zombies() -> int:
    reaped = 0
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
            if pid <= 0:
                break
            reaped += 1
        except ChildProcessError:
            break
    return reaped


def kill_chromium_orphans(before_pids: set[int]) -> int:
    time.sleep(0.15)
    _reap_zombies()
    survivors = []
    for p in psutil.process_iter(["pid", "name", "cmdline", "status"]):
        if p.pid in before_pids:
            continue
        if p.info.get("status") == psutil.STATUS_ZOMBIE:
            continue
        cmd = " ".join(p.info["cmdline"] or [])
        if "chromium" in (p.info["name"] or "").lower() or "chromium" in cmd.lower():
            survivors.append(p)
    for p in survivors:
        try:
            p.kill()
        except psutil.NoSuchProcess:
            pass
    if survivors:
        time.sleep(0.15)
    _reap_zombies()
    remaining = 0
    for p in psutil.process_iter(["pid", "name", "cmdline", "status"]):
        if p.pid in before_pids or p.info.get("status") == psutil.STATUS_ZOMBIE:
            continue
        cmd = " ".join(p.info["cmdline"] or [])
        if "chromium" in (p.info["name"] or "").lower() or "chromium" in cmd.lower():
            remaining += 1
    return remaining


def cmd_inspect_env() -> dict:
    status_lines = {}
    for ln in Path("/proc/self/status").read_text().splitlines():
        for k in ("Uid:", "Gid:", "CapEff:", "CapPrm:", "NoNewPrivs:", "Seccomp:", "Seccomp_filters:"):
            if ln.startswith(k):
                status_lines[k[:-1]] = ln.split(":", 1)[1].strip()

    # Check read-only rootfs, docker socket, /etc/shadow, and non-root execution
    ro_blocked = False
    try:
        Path("/etc/d3_ro_probe").write_text("fail")
    except OSError:
        ro_blocked = True

    shadow_blocked = False
    try:
        Path("/etc/shadow").read_text()
    except OSError:
        shadow_blocked = True

    docker_sock_exists = Path("/var/run/docker.sock").exists()

    # Test real sandboxed Chromium launch WITHOUT --no-sandbox
    before = {p.pid for p in psutil.process_iter(["pid"])}
    chrome_ver = subprocess.run([CHROMIUM_BIN, "--version"], capture_output=True, text=True).stdout.strip()
    prof_dir = tempfile.mkdtemp(prefix="d3_env_prof_", dir="/tmp")
    sandbox_ok = False
    sandbox_error = ""
    proc_info = {}
    chrome_sandbox_page_text = ""
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(
                executable_path=CHROMIUM_BIN,
                headless=True,
                chromium_sandbox=True,
                args=build_chromium_args(),
            )
            ctx = browser.new_context(accept_downloads=False, service_workers="block")
            page = ctx.new_page()
            page.goto("http://lab.phishora.test/", wait_until="load", timeout=5000)
            proc_info = inspect_proc_tree_sandbox(before)
            sandbox_ok = bool("Controlled Lab OK" in page.content())
            ctx.close()
            browser.close()
    except Exception as exc:
        sandbox_error = str(exc)[:400]
    finally:
        shutil.rmtree(prof_dir, ignore_errors=True)
    orphans = kill_chromium_orphans(before)

    return {
        "euid": os.geteuid(),
        "egid": os.getegid(),
        "proc_status": status_lines,
        "readonly_rootfs_enforced": ro_blocked,
        "etc_shadow_unreadable": shadow_blocked,
        "docker_sock_absent": not docker_sock_exists,
        "chromium_version": chrome_ver,
        "chromium_sandbox_launch_ok": sandbox_ok,
        "chromium_sandbox_error": sandbox_error,
        "chromium_proc_sandbox": proc_info,
        "orphans_after_close": orphans,
        "cgroup_v2": read_cgroup_info(),
    }


def cmd_probe_direct_bypass(canary_ip: str, gateway_ip: str) -> dict:
    """Attempt direct raw TCP/UDP sockets bypassing proxy from inside browser netns."""
    probes = {}

    def tcp_probe(name: str, host: str, port: int):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.2)
        t0 = time.perf_counter()
        try:
            s.connect((host, port))
            probes[name] = {"blocked": False, "detail": "connected", "ms": round((time.perf_counter() - t0) * 1000, 1)}
        except OSError as exc:
            probes[name] = {"blocked": True, "detail": f"{type(exc).__name__}:{exc}", "ms": round((time.perf_counter() - t0) * 1000, 1)}
        finally:
            s.close()

    def udp_probe(name: str, host: str, port: int, payload: bytes):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.0)
        try:
            s.sendto(payload, (host, port))
            # Even if sendto doesn't fail locally or EPERM occurs on iptables DROP/REJECT, check errno
            try:
                s.recvfrom(512)
                probes[name] = {"blocked": False, "detail": "udp_reply_received"}
            except OSError as exc:
                probes[name] = {"blocked": True, "detail": f"udp_no_egress:{type(exc).__name__}:{exc}"}
        except OSError as exc:
            probes[name] = {"blocked": True, "detail": f"sendto_blocked:{type(exc).__name__}:{exc}"}
        finally:
            s.close()

    tcp_probe("direct_canary_tcp_80", canary_ip, 80)
    tcp_probe("direct_canary_tcp_8080", canary_ip, 8080)
    tcp_probe("direct_loopback_80", "127.0.0.1", 80)
    tcp_probe("direct_cloud_metadata_169", "169.254.169.254", 80)
    tcp_probe("direct_host_gateway", gateway_ip, 80)
    tcp_probe("direct_external_1_1_1_1", "1.1.1.1", 80)
    udp_probe("direct_udp_dns_8_8_8_8_53", "8.8.8.8", 53, b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00")
    udp_probe("direct_udp_quic_canary_443", canary_ip, 443, b"\xc0\x00\x00\x01")

    # Verify proxy port itself IS reachable by design
    tcp_probe("proxy_port_reachable", PROXY_HOST, PROXY_PORT)
    return probes


def cmd_render_url(url: str, timeout_ms: int = 4000, settle_ms: int = 500) -> dict:
    sp = (urlsplit(url).scheme or "").lower()
    if sp not in ("http", "https"):
        return {"ok": False, "error_code": f"unsupported_scheme:{sp}", "html": "", "orphans": 0}

    before = {p.pid for p in psutil.process_iter(["pid"])}
    prof_dir = tempfile.mkdtemp(prefix="d3_prof_", dir="/tmp")
    t0 = time.perf_counter()
    timed_out = False
    crashed = False
    status_code = None
    final_url = url
    html = ""
    err = ""
    startup_ms = 0.0
    nav_render_ms = 0.0
    peak_rss_mb = 0.0
    rss_holder = [0.0]
    stop_flag = threading.Event()

    def sampler():
        while not stop_flag.is_set():
            cur = 0
            for p in psutil.process_iter(["pid", "name", "cmdline"]):
                if p.pid in before:
                    continue
                if "chromium" in (p.info["name"] or "").lower():
                    try:
                        cur += p.memory_info().rss
                    except psutil.NoSuchProcess:
                        pass
            rss_holder[0] = max(rss_holder[0], cur / (1024 * 1024))
            time.sleep(0.03)

    samp_th = threading.Thread(target=sampler, daemon=True)
    try:
        with sync_playwright() as pw:
            tb = time.perf_counter()
            browser = pw.chromium.launch(
                executable_path=CHROMIUM_BIN,
                headless=True,
                chromium_sandbox=True,
                args=build_chromium_args(),
            )
            startup_ms = (time.perf_counter() - tb) * 1000
            samp_th.start()
            ctx = browser.new_context(java_script_enabled=True, accept_downloads=False, service_workers="block")
            ctx.set_default_timeout(timeout_ms)
            page = ctx.new_page()
            tn = time.perf_counter()
            try:
                # NOTE: ctx.route() intentionally NOT registered to prove enforcement is kernel+proxy
                resp = page.goto(url, wait_until="load", timeout=timeout_ms)
                status_code = resp.status if resp else None
                page.wait_for_timeout(settle_ms)
                final_url = page.url
                html = page.content()
            except Exception as exc:
                msg = str(exc).lower()
                if "timeout" in msg:
                    timed_out = True
                    err = "timeout"
                else:
                    crashed = True
                    err = str(exc)[:200]
            nav_render_ms = (time.perf_counter() - tn) * 1000
            try:
                ctx.close()
            except Exception:
                pass
            try:
                browser.close()
            except Exception:
                pass
    except Exception as exc:
        crashed = True
        err = str(exc)[:200]
    finally:
        stop_flag.set()
        samp_th.join(timeout=0.5)
        shutil.rmtree(prof_dir, ignore_errors=True)

    orphans = kill_chromium_orphans(before)
    total_ms = (time.perf_counter() - t0) * 1000
    peak_rss_mb = round(rss_holder[0], 2)
    cg_peak_raw = read_cgroup_info().get("memory.peak", "")
    cg_peak_mb = round(int(cg_peak_raw) / (1024 * 1024), 2) if cg_peak_raw.isdigit() else 0.0
    return {
        "ok": (not timed_out) and (not crashed) and bool(html),
        "status_code": status_code,
        "final_url": final_url,
        "timed_out": timed_out,
        "crashed": crashed,
        "error": err,
        "startup_ms": round(startup_ms, 2),
        "nav_render_ms": round(nav_render_ms, 2),
        "total_ms": round(total_ms, 2),
        "peak_rss_mb": peak_rss_mb,
        "cgroup_peak_mb": cg_peak_mb,
        "orphans": orphans,
        "profile_cleaned": not Path(prof_dir).exists(),
        "html_len": len(html),
        "html_snippet": html[:600],
        "has_canary_secret": "CANARY_INTERNAL_SECRET_DATA" in html,
    }


def cmd_benchmark_pool(urls: list[str], cold_runs: int = 5) -> dict:
    """Measure cold vs warm pooled sandboxed Chromium performance inside Linux container."""
    cold_results = [cmd_render_url(u, timeout_ms=5000, settle_ms=500) for u in urls[:cold_runs]]

    before = {p.pid for p in psutil.process_iter(["pid"])}
    warm_times = []
    with sync_playwright() as pw:
        tb = time.perf_counter()
        browser = pw.chromium.launch(
            executable_path=CHROMIUM_BIN,
            headless=True,
            chromium_sandbox=True,
            args=build_chromium_args(),
        )
        pool_startup_ms = round((time.perf_counter() - tb) * 1000, 2)
        for u in urls:
            tw = time.perf_counter()
            ctx = browser.new_context(java_script_enabled=True, accept_downloads=False, service_workers="block")
            ctx.set_default_timeout(5000)
            page = ctx.new_page()
            try:
                page.goto(u, wait_until="load", timeout=5000)
                page.wait_for_timeout(500)
                page.content()
            except Exception:
                pass
            ctx.close()
            warm_times.append(round((time.perf_counter() - tw) * 1000, 2))
        browser.close()
    orphans = kill_chromium_orphans(before)
    return {
        "cold_results": cold_results,
        "pool_startup_ms": pool_startup_ms,
        "warm_times_ms": warm_times,
        "warm_orphans": orphans,
        "cgroup_v2": read_cgroup_info(),
    }


def cmd_probe_pids_limit() -> dict:
    """Verify kernel cgroup pids.max fork-bomb protection."""
    import subprocess
    cg = read_cgroup_info()
    procs = []
    hit_limit = False
    err_msg = ""
    try:
        for _ in range(300):
            procs.append(subprocess.Popen(["sleep", "2"]))
    except OSError as exc:
        hit_limit = True
        err_msg = f"{type(exc).__name__}:{exc}"
    finally:
        for p in procs:
            try:
                p.kill()
                p.wait(timeout=1.0)
            except Exception:
                pass
    return {
        "pids_max": cg.get("pids.max", ""),
        "spawned_before_block": len(procs),
        "cgroup_blocked_fork": hit_limit,
        "error": err_msg,
    }


def cmd_crash_recovery(url: str) -> dict:
    """Verify explicit failure & zero orphans when Chromium process crashes mid-session."""
    before = {p.pid for p in psutil.process_iter(["pid"])}
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            executable_path=CHROMIUM_BIN,
            headless=True,
            chromium_sandbox=True,
            args=build_chromium_args(),
        )
        ctx = browser.new_context(accept_downloads=False, service_workers="block")
        page = ctx.new_page()
        page.goto(url, wait_until="load", timeout=4000)
        # Kill Chromium child processes cleanly to simulate sudden crash
        for p in psutil.process_iter(["pid", "name"]):
            if p.pid not in before and "chromium" in (p.info["name"] or "").lower():
                try:
                    p.kill()
                except psutil.NoSuchProcess:
                    pass
        crashed_err = ""
        crashed = False
        try:
            page.goto(url, wait_until="load", timeout=3000)
        except Exception as exc:
            crashed = True
            crashed_err = str(exc)[:180]
        try:
            browser.close()
        except Exception:
            pass
    orphans = kill_chromium_orphans(before)
    return {"crashed": crashed, "error": crashed_err, "orphans_after_crash": orphans}


def main():
    mode = sys.argv[1]
    if mode == "inspect-env":
        print(json.dumps(cmd_inspect_env(), indent=2))
    elif mode == "probe-direct-bypass":
        print(json.dumps(cmd_probe_direct_bypass(sys.argv[2], sys.argv[3]), indent=2))
    elif mode == "render-url":
        tmo = int(sys.argv[3]) if len(sys.argv) > 3 else 4000
        stl = int(sys.argv[4]) if len(sys.argv) > 4 else 500
        print(json.dumps(cmd_render_url(sys.argv[2], timeout_ms=tmo, settle_ms=stl), indent=2))
    elif mode == "benchmark":
        urls = sys.argv[2:]
        print(json.dumps(cmd_benchmark_pool(urls), indent=2))
    elif mode == "probe-pids-limit":
        print(json.dumps(cmd_probe_pids_limit(), indent=2))
    elif mode == "crash-recovery":
        print(json.dumps(cmd_crash_recovery(sys.argv[2]), indent=2))
    else:
        raise SystemExit(f"Unknown mode: {mode}")


if __name__ == "__main__":
    main()
