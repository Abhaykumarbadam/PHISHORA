"""Phase D Critical Security Review Probe (strictly localhost canary targets).

Safely probes the existing Headless Chrome prototype
(experiments/phase_3/dynamic_rendering/evaluate_dynamic_rendering.py) against
local dummy canary endpoints to collect empirical evidence for security_review.md.
Zero external network hosts or real internal services are contacted.
"""
from __future__ import annotations

import http.server
import json
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

import psutil

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "2 Source Code" / "phishora_ai"))
sys.path.insert(0, str(ROOT / "experiments" / "phase_3" / "dynamic_rendering"))

from evaluate_dynamic_rendering import CHROME_PATH, render_with_headless_chrome
from phishora.investigator import safe_fetch

OUT_DIR = Path(__file__).resolve().parent


class CanaryHandler(http.server.BaseHTTPRequestHandler):
    hits: list[dict] = []

    def do_GET(self):
        self.hits.append({
            "method": "GET",
            "path": self.path,
            "upgrade": self.headers.get("Upgrade", ""),
            "ua": self.headers.get("User-Agent", "")[:80],
        })
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<html><body>canary-secret-internal-admin</body></html>")

    def log_message(self, format, *args):
        return


class ReusableTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def probe_prototype_ssrf_and_schemes(canary_port: int) -> dict:
    base = f"http://127.0.0.1:{canary_port}"
    vectors = {
        "subresource_img_ssrf": f"<html><body><img src='{base}/canary-img'></body></html>",
        "fetch_api_ssrf": f"<html><body><script>fetch('{base}/canary-fetch').catch(()=>{{}});</script></body></html>",
        "js_redirect_ssrf": f"<html><body><script>window.location.href='{base}/canary-js-redir';</script></body></html>",
        "meta_refresh_ssrf": f"<html><head><meta http-equiv='refresh' content='0;url={base}/canary-meta-redir'></head><body>wait</body></html>",
        "websocket_ssrf": f"<html><body><script>try{{new WebSocket('ws://127.0.0.1:{canary_port}/canary-ws');}}catch(e){{}}</script></body></html>",
    }
    results = {}
    for name, html in vectors.items():
        print(f"Probing prototype vector: {name}", flush=True)
        CanaryHandler.hits.clear()
        rendered, elapsed_ms = render_with_headless_chrome(html, timeout_s=4.0)
        time.sleep(0.15)
        hits = list(CanaryHandler.hits)
        results[name] = {
            "canary_requests_received": len(hits),
            "paths_hit": [h["path"] for h in hits],
            "upgrade_headers": [h["upgrade"] for h in hits if h["upgrade"]],
            "elapsed_ms": round(elapsed_ms, 1),
            "returned_internal_body": "canary-secret-internal-admin" in rendered,
        }

    # Passive production investigator comparison (must block loopback 127.0.0.1)
    _, rep = safe_fetch(f"{base}/canary-passive")
    results["passive_safe_fetch_loopback"] = {
        "fetched": rep.fetched,
        "error": rep.error,
        "canary_requests_received": 0 if not rep.fetched else 1,
    }

    # Local file:// scheme check via dummy temp file
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as tf:
        tf.write("PHASE_D_CANARY_LOCAL_FILE_SECRET")
        secret_path = Path(tf.name)
    try:
        file_uri = secret_path.as_uri()
        # Direct Chrome --dump-dom file:// test (without --no-sandbox for safety)
        with tempfile.TemporaryDirectory(prefix="cprof_") as prof:
            r_file = subprocess.run(
                [CHROME_PATH, "--headless=new", "--disable-gpu", f"--user-data-dir={prof}", "--dump-dom", file_uri],
                capture_output=True, text=True, timeout=8.0,
            )
            results["direct_chrome_file_uri"] = {
                "leaked_local_file": "PHASE_D_CANARY_LOCAL_FILE_SECRET" in r_file.stdout,
                "returncode": r_file.returncode,
            }
        # Embedded iframe file:// inside data:text/html
        rendered_iframe, _ = render_with_headless_chrome(
            f"<html><body><iframe src='{file_uri}'></iframe></body></html>", timeout_s=4.0
        )
        results["data_uri_iframe_file_scheme"] = {
            "leaked_in_parent_dom": "PHASE_D_CANARY_LOCAL_FILE_SECRET" in rendered_iframe,
        }
        # Passive safe_fetch file:// comparison
        _, rep_file = safe_fetch(file_uri)
        results["passive_safe_fetch_file_uri"] = {
            "fetched": rep_file.fetched,
            "error": rep_file.error,
        }
    finally:
        secret_path.unlink(missing_ok=True)

    return results


def probe_prototype_cli_length_and_timeout() -> dict:
    # Windows CreateProcess 32,767-char CLI failure bug in data:text/html argument
    pad = "A" * 35_000
    large_html = (
        f"<!DOCTYPE html><html><body><!-- {pad} --><div id='app'></div>"
        "<script>document.getElementById('app').innerHTML='<p>' + 'HYDRATED' + '_OK</p>';</script></body></html>"
    )
    rendered_large, dt_large = render_with_headless_chrome(large_html, timeout_s=5.0)
    win_cli_silent_fallback = ("HYDRATED_OK" not in rendered_large) and (rendered_large == large_html)

    # Timeout + infinite loop + child process cleanup check inside isolated watchdog wrapper
    before = {p.pid for p in psutil.process_iter(["name"]) if "chrome" in (p.info["name"] or "").lower()}
    wrapper_code = (
        "import sys; "
        f"sys.path.insert(0, r'{ROOT / 'experiments' / 'phase_3' / 'dynamic_rendering'}'); "
        "from evaluate_dynamic_rendering import render_with_headless_chrome; "
        "h = '<!DOCTYPE html><html><body><script>while(true){}</script></body></html>'; "
        "r, ms = render_with_headless_chrome(h, timeout_s=1.5); "
        "print('RETURNED', ms)"
    )
    proc = subprocess.Popen([sys.executable, "-c", wrapper_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    hung_past_5s = False
    try:
        out, _ = proc.communicate(timeout=5.0)
        wrapper_returned = True
    except subprocess.TimeoutExpired:
        hung_past_5s = True
        wrapper_returned = False

    time.sleep(0.2)
    after = [p for p in psutil.process_iter(["pid", "name", "cmdline"]) if "chrome" in (p.info["name"] or "").lower()]
    orphan_details = [
        {"pid": p.pid, "cmd": " ".join(p.info["cmdline"] or [])[:120]}
        for p in after
        if p.pid not in before and "headlesschrome" in " ".join(p.info["cmdline"] or []).lower()
    ]

    # Clean up hung wrapper and any orphaned Chrome processes spawned during the timeout probe
    try:
        wp = psutil.Process(proc.pid)
        for ch in wp.children(recursive=True):
            ch.kill()
        wp.kill()
    except psutil.NoSuchProcess:
        pass
    for od in orphan_details:
        try:
            psutil.Process(od["pid"]).kill()
        except psutil.NoSuchProcess:
            pass
    if hung_past_5s:
        try:
            proc.communicate(timeout=2.0)
        except Exception:
            pass

    return {
        "large_html_bytes": len(large_html),
        "large_html_hydrated": "HYDRATED_OK" in rendered_large,
        "large_html_silent_fallback": win_cli_silent_fallback,
        "large_html_ms": round(dt_large, 2),
        "infinite_loop_timeout_s": 1.5,
        "hung_past_5s_on_orphan_pipes": hung_past_5s,
        "surviving_headless_chrome_orphans": len(orphan_details),
        "orphan_samples": orphan_details,
    }


def probe_hardened_playwright_isolation(canary_port: int) -> dict:
    """Verify sandboxed Playwright + strict route/scheme blocking blocks all canary probes."""
    import ipaddress
    import socket
    from playwright.sync_api import sync_playwright

    blocked_events: list[str] = []
    base = f"http://127.0.0.1:{canary_port}"
    vectors = {
        "subresource_img_ssrf": f"<html><body><img src='{base}/canary-img'></body></html>",
        "fetch_api_ssrf": f"<html><body><script>fetch('{base}/canary-fetch').catch(()=>{{}});</script></body></html>",
        "js_redirect_ssrf": f"<html><body><script>window.location.href='{base}/canary-js-redir';</script></body></html>",
        "meta_refresh_ssrf": f"<html><head><meta http-equiv='refresh' content='0;url={base}/canary-meta-redir'></head><body>wait</body></html>",
        "websocket_ssrf": f"<html><body><script>try{{new WebSocket('ws://127.0.0.1:{canary_port}/canary-ws');}}catch(e){{}}</script></body></html>",
    }

    def is_public_host(hostname: str) -> bool:
        try:
            infos = socket.getaddrinfo(hostname, None)
        except OSError:
            return False
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
                return False
        return True

    def route_guard(route):
        req_url = route.request.url
        parts = urlsplit(req_url)
        if parts.scheme not in ("http", "https"):
            blocked_events.append(f"scheme:{parts.scheme}:{req_url[:80]}")
            return route.abort("blockedbyclient")
        host = parts.hostname or ""
        if not is_public_host(host):
            blocked_events.append(f"non_public:{host}:{parts.path}")
            return route.abort("accessdenied")
        return route.continue_()

    results = {}
    with sync_playwright() as pw:
        # Sandboxed launch (NO --no-sandbox) + ephemeral incognito context
        browser = pw.chromium.launch(
            headless=True,
            chromium_sandbox=True,
            args=["--disable-gpu", "--disable-background-networking", "--disable-features=ServiceWorker"],
        )
        try:
            for name, html in vectors.items():
                CanaryHandler.hits.clear()
                blocked_events.clear()
                ctx = browser.new_context(
                    java_script_enabled=True,
                    accept_downloads=False,
                    service_workers="block",
                    ignore_https_errors=False,
                )
                ctx.route("**/*", route_guard)
                page = ctx.new_page()
                try:
                    page.set_content(html, wait_until="domcontentloaded", timeout=3000)
                    page.wait_for_timeout(300)
                except Exception:
                    pass
                dom = page.content()
                ctx.close()
                results[name] = {
                    "canary_requests_received": len(CanaryHandler.hits),
                    "blocked_by_guard": list(blocked_events),
                    "returned_internal_body": "canary-secret-internal-admin" in dom,
                }
        finally:
            browser.close()
    return results


def main():
    with ReusableTCPServer(("127.0.0.1", 0), CanaryHandler) as srv:
        canary_port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            print("[1/3] probe_prototype_ssrf_and_schemes", flush=True)
            proto_ssrf = probe_prototype_ssrf_and_schemes(canary_port)
            print("[2/3] probe_prototype_cli_length_and_timeout", flush=True)
            proto_limits = probe_prototype_cli_length_and_timeout()
            print("[3/3] probe_hardened_playwright_isolation", flush=True)
            hardened = probe_hardened_playwright_isolation(canary_port)
        finally:
            srv.shutdown()

    payload = {
        "prototype_ssrf_and_schemes": proto_ssrf,
        "prototype_cli_and_process": proto_limits,
        "hardened_sandboxed_playwright_guard": hardened,
    }
    (OUT_DIR / "security_probe_results.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps(payload, indent=2))


if __name__ == "__main__":
    main()
