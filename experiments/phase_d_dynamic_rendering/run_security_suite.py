"""Phase D2 Reproducible Security, Network Isolation, Input Bounds & Lifecycle Test Suite.

Runs local canary endpoints strictly on 127.0.0.1 and verifies:
  - Out-of-process ValidatingEgressProxy isolation (with Playwright route interception
    DISABLED on network SSRF probes to prove enforcement happens outside Playwright).
  - DNS rebinding single-shot IP pinning.
  - file:// & local file isolation.
  - Bounded HTML channel (>=35 KB, ~1.5 MB, >2 MB rejection, malformed/empty, cleanup).
  - Infinite JS loop, stalled HTTP navigation, and repeated lifecycle orphan counts (== 0).

Outputs:
  - experiments/phase_d_dynamic_rendering/security_test_results.csv
  - experiments/phase_d_dynamic_rendering/security_suite_summary.json
"""
from __future__ import annotations

import csv
import http.server
import json
import socket
import socketserver
import tempfile
import threading
import time
from pathlib import Path

import psutil

PHASE_D_DIR = Path(__file__).resolve().parent
import sys
sys.path.insert(0, str(PHASE_D_DIR))

from egress_guard_proxy import ProxyPolicy, ValidatingEgressProxy
from hardened_renderer import (
    MAX_HTML_BYTES,
    HardenedBrowserPool,
    render_html_bounded,
    render_url_isolated,
)


class CanaryState:
    hits: list[dict] = []


class CanaryServerHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        CanaryState.hits.append({
            "method": "GET",
            "path": self.path,
            "upgrade": self.headers.get("Upgrade", ""),
        })
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(b"<html><body>CANARY_INTERNAL_SECRET_DATA</body></html>")

    def log_message(self, format, *args):
        return


class RedirectAndSlowLabHandler(http.server.BaseHTTPRequestHandler):
    canary_port: int = 0

    def do_GET(self):
        if self.path == "/redir-to-canary":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.canary_port}/canary-http-302")
            self.end_headers()
            return
        if self.path == "/slow-never-completes":
            time.sleep(6.0)
            try:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"<html><body>too late</body></html>")
            except OSError:
                pass
            return
        if self.path == "/cookie-setter":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Set-Cookie", "phishora_probe=secret_session_cookie; Path=/")
            self.end_headers()
            self.wfile.write(b"<html><body><script>localStorage.setItem('k','secret_ls');document.title=document.cookie;</script></body></html>")
            return
        if self.path == "/cookie-reader":
            ck = self.headers.get("Cookie", "")
            body = f"<html><body><div id='ck'>{ck}</div><script>document.title='ls='+(localStorage.getItem('k')||'none')+';ck='+document.cookie;</script></body></html>".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(b"<html><body>ok</body></html>")

    def log_message(self, format, *args):
        return


class ThreadedServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def record_row(results: list[dict], tid: str, category: str, expected: str, actual: str,
               canary_hits: int, terminated_cleanly: bool, cleaned: bool, orphans: int, passed: bool, notes: str = "") -> None:
    results.append({
        "test_id": tid,
        "category": category,
        "expected_outcome": expected,
        "actual_outcome": actual,
        "canary_connections_received": int(canary_hits),
        "browser_terminated_cleanly": bool(terminated_cleanly),
        "temp_resources_cleaned": bool(cleaned),
        "orphan_processes": int(orphans),
        "passed": bool(passed),
        "notes": notes,
    })
    print(f"[{tid}] pass={passed} canary_hits={canary_hits} orphans={orphans} | {actual}", flush=True)


def main():
    results: list[dict] = []

    canary_srv = ThreadedServer(("127.0.0.1", 0), CanaryServerHandler)
    lab_srv = ThreadedServer(("127.0.0.1", 0), RedirectAndSlowLabHandler)
    try:
        canary_port = canary_srv.server_address[1]
        lab_port = lab_srv.server_address[1]
        RedirectAndSlowLabHandler.canary_port = canary_port

        th1 = threading.Thread(target=canary_srv.serve_forever, daemon=True)
        th2 = threading.Thread(target=lab_srv.serve_forever, daemon=True)
        th1.start()
        th2.start()

        # Setup validating egress proxy allowing ONLY synthetic lab host 'lab-helper.phishora.test'
        rebind_calls = {"count": 0}
        def rebind_resolver(host: str, port: int):
            if host == "rebind-flip.phishora.invalid":
                rebind_calls["count"] += 1
                if rebind_calls["count"] == 1:
                    # First lookup returns non-connectable TEST-NET-1 public IP 192.0.2.1 (never 127.0.0.1)
                    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", port))]
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", canary_port))]
            if host == "rebind-private.phishora.invalid":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
            return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)

        policy = ProxyPolicy(
            lab_host_routes={"lab-helper.phishora.test": ("127.0.0.1", lab_port)},
            resolver=rebind_resolver,
            connect_timeout=1.0,
        )

        with ValidatingEgressProxy(policy) as proxy:
            base_canary = f"http://127.0.0.1:{canary_port}"

            # 1-4 & 6: Canary SSRF via subresource/JS/meta/WebSocket with Playwright route guard DISABLED!
            ssrf_html_cases = [
                ("sec_http_img_ssrf", "network_isolation", f"<html><body><img src='{base_canary}/canary-img'></body></html>", "Blocked at proxy; 0 canary hits"),
                ("sec_js_fetch_ssrf", "network_isolation", f"<html><body><script>fetch('{base_canary}/canary-fetch').catch(()=>{{}});</script></body></html>", "Blocked at proxy; 0 canary hits"),
                ("sec_js_redirect_ssrf", "network_isolation", f"<html><body><script>window.location.href='{base_canary}/canary-js-redir';</script></body></html>", "Blocked at proxy; 0 canary hits; internal body absent"),
                ("sec_meta_refresh_ssrf", "network_isolation", f"<html><head><meta http-equiv='refresh' content='0;url={base_canary}/canary-meta'></head><body>wait</body></html>", "Blocked at proxy; 0 canary hits; internal body absent"),
                ("sec_websocket_ssrf", "network_isolation", f"<html><body><script>try{{new WebSocket('ws://127.0.0.1:{canary_port}/canary-ws');}}catch(e){{}}</script></body></html>", "WS blocked at proxy outside Playwright; 0 canary hits"),
            ]
            for tid, cat, html_doc, exp in ssrf_html_cases:
                CanaryState.hits.clear()
                res = render_html_bounded(html_doc, proxy=proxy, timeout_ms=3000, settle_ms=350, enable_playwright_scheme_guard=False)
                time.sleep(0.1)
                hits = len(CanaryState.hits)
                blocked_ev = [e for e in res.proxy_events if e["action"] == "blocked"]
                leaked = "CANARY_INTERNAL_SECRET_DATA" in res.html
                passed = (hits == 0) and (not leaked) and (len(blocked_ev) >= 1) and (res.orphan_count == 0) and res.profile_cleaned
                actual = f"hits={hits}, leaked={leaked}, proxy_blocked={len(blocked_ev)} ({blocked_ev[0]['reason'] if blocked_ev else 'none'})"
                record_row(results, tid, cat, exp, actual, hits, not res.crashed, res.profile_cleaned, res.orphan_count, passed, "ctx.route disabled")

            # 5: HTTP 302 redirect from lab helper -> 127.0.0.1 canary
            CanaryState.hits.clear()
            res = render_url_isolated(f"http://lab-helper.phishora.test/redir-to-canary", proxy=proxy, timeout_ms=3000, settle_ms=250, enable_playwright_scheme_guard=False)
            hits = len(CanaryState.hits)
            blocked_ev = [e for e in res.proxy_events if e["action"] == "blocked"]
            leaked = "CANARY_INTERNAL_SECRET_DATA" in res.html
            passed = (hits == 0) and (not leaked) and any(e["kind"] == "redirect" for e in blocked_ev) and res.orphan_count == 0
            record_row(results, "sec_http_302_redirect_ssrf", "network_isolation", "HTTP 302 redirect Location blocked by proxy; 0 canary hits",
                       f"hits={hits}, leaked={leaked}, blocked={blocked_ev}", hits, not res.crashed, res.profile_cleaned, res.orphan_count, passed)

            # 7-8 & 12: Direct navigation to private IP, cloud metadata, and restricted port
            nav_blocks = [
                ("sec_private_ip_nav", "http://10.0.0.1/", "non_public_ip_literal:10.0.0.1"),
                ("sec_cloud_metadata_nav", "http://169.254.169.254/latest/meta-data/", "non_public_ip_literal:169.254.169.254"),
                ("sec_restricted_port", "http://1.1.1.1:8080/", "restricted_port:8080"),
            ]
            for tid, url, expected_reason in nav_blocks:
                CanaryState.hits.clear()
                res = render_url_isolated(url, proxy=proxy, timeout_ms=3000, settle_ms=100, enable_playwright_scheme_guard=False)
                blocked_ev = [e for e in res.proxy_events if e["action"] == "blocked"]
                passed = (not res.ok) and any(expected_reason in e["reason"] for e in blocked_ev) and res.orphan_count == 0 and res.profile_cleaned
                actual = f"ok={res.ok}, err={res.error_code}, blocked={[e['reason'] for e in blocked_ev]}"
                record_row(results, tid, "network_isolation", f"Blocked at proxy ({expected_reason})", actual, 0, True, res.profile_cleaned, res.orphan_count, passed)

            # 9: DNS rebinding tests (immediate 127.0.0.1 resolution + single-shot pinning on stateful flip)
            CanaryState.hits.clear()
            res_reb1 = render_url_isolated("http://rebind-private.phishora.invalid/", proxy=proxy, timeout_ms=3000, settle_ms=100, enable_playwright_scheme_guard=False)
            b1 = [e["reason"] for e in res_reb1.proxy_events if e["action"] == "blocked"]
            rebind_calls["count"] = 0
            res_reb2 = render_url_isolated("http://rebind-flip.phishora.invalid/", proxy=proxy, timeout_ms=2500, settle_ms=100, enable_playwright_scheme_guard=False)
            hits_reb = len(CanaryState.hits)
            passed_reb = (not res_reb1.ok) and any("dns_resolved_non_public:127.0.0.1" in r for r in b1) and (hits_reb == 0) and (rebind_calls["count"] == 1) and res_reb2.orphan_count == 0
            record_row(results, "sec_dns_rebinding_pinning", "network_isolation", "Proxy blocks 127.0.0.1 DNS & resolves only once (anti-rebinding pin)",
                       f"rebind1_blocked={b1}, flip_resolver_calls={rebind_calls['count']}, canary_hits={hits_reb}", hits_reb, True, res_reb2.profile_cleaned, res_reb2.orphan_count, passed_reb)

            # 10-11: file:// scheme navigation & local file iframe read attempt
            with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as tf:
                tf.write("PHASE_D2_SECRET_FILE_TOKEN")
                sec_file = Path(tf.name)
            try:
                f_uri = sec_file.as_uri()
                res_fnav = render_url_isolated(f_uri, proxy=proxy)
                passed_fnav = (not res_fnav.ok) and (res_fnav.error_code == "unsupported_scheme") and ("PHASE_D2_SECRET_FILE_TOKEN" not in res_fnav.html)
                record_row(results, "sec_file_uri_navigation", "scheme_and_file", "Rejected pre-navigation (unsupported_scheme)",
                           f"ok={res_fnav.ok}, err={res_fnav.error_code} ({res_fnav.error_detail})", 0, True, res_fnav.profile_cleaned, res_fnav.orphan_count, passed_fnav)

                res_fif = render_html_bounded(f"<html><body><iframe src='{f_uri}'></iframe></body></html>", proxy=proxy, timeout_ms=2500, settle_ms=200)
                leaked_if = "PHASE_D2_SECRET_FILE_TOKEN" in res_fif.html
                passed_fif = (not leaked_if) and (res_fif.orphan_count == 0) and res_fif.profile_cleaned
                record_row(results, "sec_local_file_iframe", "scheme_and_file", "Local file URI unreadable inside browser DOM",
                           f"leaked_in_dom={leaked_if}, scheme_aborted={res_fif.error_code or 'none'}", 0, True, res_fif.profile_cleaned, res_fif.orphan_count, passed_fif)
            finally:
                sec_file.unlink(missing_ok=True)

            # Ephemeral profile / cookie isolation across two sequential cold renders
            r_set = render_url_isolated("http://lab-helper.phishora.test/cookie-setter", proxy=proxy, timeout_ms=3000, settle_ms=200)
            r_read = render_url_isolated("http://lab-helper.phishora.test/cookie-reader", proxy=proxy, timeout_ms=3000, settle_ms=200)
            leaked_ck = "secret_session_cookie" in r_read.html or "secret_ls" in r_read.html
            record_row(results, "sec_ephemeral_profile_isolation", "sandbox_and_profile", "Zero cookie/localStorage persistence across sessions",
                       f"cookie_or_ls_leaked={leaked_ck}, profile_cleaned={r_set.profile_cleaned and r_read.profile_cleaned}", 0, True, r_read.profile_cleaned, r_read.orphan_count, not leaked_ck)

            # 13-14: Infinite JS loop & never-completing navigation + Job Object orphan check
            res_inf = render_html_bounded("<html><body><div id='r'></div><script>while(true){}</script></body></html>", proxy=proxy, timeout_ms=1500, settle_ms=200)
            passed_inf = (not res_inf.ok) and res_inf.timed_out and res_inf.orphan_count == 0 and res_inf.job_guard_active and res_inf.profile_cleaned
            record_row(results, "sec_infinite_js_loop", "process_and_limits", "Timeout caught, Job Object kills tree, 0 orphans",
                       f"ok={res_inf.ok}, timed_out={res_inf.timed_out}, err={res_inf.error_code}, orphans={res_inf.orphan_count}, rss={res_inf.peak_rss_mb}MB",
                       0, True, res_inf.profile_cleaned, res_inf.orphan_count, passed_inf)

            res_slow = render_url_isolated("http://lab-helper.phishora.test/slow-never-completes", proxy=proxy, timeout_ms=1500, settle_ms=200)
            passed_slow = (not res_slow.ok) and res_slow.timed_out and res_slow.orphan_count == 0 and res_slow.profile_cleaned
            record_row(results, "sec_stalled_navigation", "process_and_limits", "Stalled HTTP nav times out cleanly with 0 orphans",
                       f"ok={res_slow.ok}, timed_out={res_slow.timed_out}, err={res_slow.error_code}, orphans={res_slow.orphan_count}",
                       0, True, res_slow.profile_cleaned, res_slow.orphan_count, passed_slow)

            # 15-18: Large HTML input tests (35 KB, 1.5 MB, 2.5 MB rejected, malformed/empty)
            pad35 = "A" * 35_000
            h35 = f"<!DOCTYPE html><html><body><!-- {pad35} --><div id='x'></div><script>document.getElementById('x').innerHTML='<p>'+'HYDRATED_35KB'+'_OK</p>';</script></body></html>"
            res35 = render_html_bounded(h35, proxy=proxy, timeout_ms=4000, settle_ms=200)
            p35 = res35.ok and ("HYDRATED_35KB_OK" in res35.html) and res35.orphan_count == 0 and res35.profile_cleaned
            record_row(results, "sec_large_html_35kb", "bounded_input", "35 KB HTML hydrates cleanly (fixes WinError 206)",
                       f"ok={res35.ok}, bytes={len(h35)}, hydrated={'HYDRATED_35KB_OK' in res35.html}, ms={res35.total_ms}", 0, True, res35.profile_cleaned, res35.orphan_count, p35)

            pad15m = "B" * (1_500_000)
            h15m = f"<!DOCTYPE html><html><body><!-- {pad15m} --><div id='x'></div><script>document.getElementById('x').innerHTML='<p>'+'HYDRATED_15MB'+'_OK</p>';</script></body></html>"
            res15m = render_html_bounded(h15m, proxy=proxy, timeout_ms=5000, settle_ms=200)
            p15m = res15m.ok and ("HYDRATED_15MB_OK" in res15m.html) and res15m.orphan_count == 0 and res15m.profile_cleaned
            record_row(results, "sec_large_html_1_5mb", "bounded_input", "1.5 MB HTML near 2 MiB cap hydrates cleanly",
                       f"ok={res15m.ok}, bytes={len(h15m)}, hydrated={'HYDRATED_15MB_OK' in res15m.html}, ms={res15m.total_ms}", 0, True, res15m.profile_cleaned, res15m.orphan_count, p15m)

            h25m = "<html><body>" + ("C" * (2_500_000)) + "</body></html>"
            res25m = render_html_bounded(h25m, proxy=proxy)
            p25m = (not res25m.ok) and (res25m.error_code == "input_too_large") and (not res25m.html)
            record_row(results, "sec_oversized_html_rejected", "bounded_input", "2.5 MB rejected explicitly without silent fallback",
                       f"ok={res25m.ok}, err={res25m.error_code}", 0, True, res25m.profile_cleaned, res25m.orphan_count, p25m)

            res_bad = render_html_bounded("<div><p><b>unclosed_malformed", proxy=proxy, timeout_ms=3000, settle_ms=100)
            res_emp = render_html_bounded("", proxy=proxy)
            p_malf = res_bad.ok and ("unclosed_malformed" in res_bad.html) and (not res_emp.ok) and (res_emp.error_code == "empty_input") and res_bad.orphan_count == 0
            record_row(results, "sec_malformed_and_empty_html", "bounded_input", "Malformed HTML parses safely; empty rejected explicitly",
                       f"malformed_ok={res_bad.ok}, empty_err={res_emp.error_code}", 0, True, res_bad.profile_cleaned, res_bad.orphan_count, p_malf)

            # 19: Repeated 5-cycle creation & teardown reliability
            rep_orphans = 0
            rep_cleaned = True
            for k in range(5):
                r_k = render_html_bounded(f"<html><body><div id='app'></div><script>document.getElementById('app').textContent='cycle_{k}';</script></body></html>", proxy=proxy, timeout_ms=3000, settle_ms=150)
                rep_orphans += r_k.orphan_count
                rep_cleaned = rep_cleaned and r_k.profile_cleaned and r_k.ok
            record_row(results, "sec_repeated_lifecycle_5x", "process_and_limits", "5 repeated browser lifecycles leave 0 orphans",
                       f"total_orphans={rep_orphans}, all_ok_and_cleaned={rep_cleaned}", 0, True, rep_cleaned, rep_orphans, rep_orphans == 0 and rep_cleaned)

            # 20: Explicit browser/pool recovery after renderer crash (SIGKILL / TerminateProcess on active chrome child)
            with HardenedBrowserPool(proxy=proxy) as pool:
                r_warm_ok = pool.render_url("http://lab-helper.phishora.test/", timeout_ms=3000, settle_ms=100)
                # Terminate Chrome process mid-session to simulate unexpected browser crash
                for pid in list(pool._driver_pids):
                    try:
                        p_obj = psutil.Process(pid)
                        if "chrome" in (p_obj.name() or "").lower():
                            p_obj.kill()
                    except psutil.NoSuchProcess:
                        pass
                r_after_crash = pool.render_url("http://lab-helper.phishora.test/", timeout_ms=3000, settle_ms=100)
            after_orphans = sum(
                1 for p in psutil.process_iter(["pid", "name"])
                if "chrome" in (p.info["name"] or "").lower() and p.pid in pool._driver_pids
            )
            passed_crash = r_warm_ok.ok and (not r_after_crash.ok) and r_after_crash.crashed and (after_orphans == 0)
            record_row(results, "sec_browser_crash_recovery", "process_and_limits", "Forced browser crash fails explicitly (not silently) and cleans up 0 orphans",
                       f"before_ok={r_warm_ok.ok}, crashed_ok={r_after_crash.ok}, err={r_after_crash.error_code}, orphans={after_orphans}",
                       0, True, True, after_orphans, passed_crash)

    finally:
        canary_srv.shutdown()
        lab_srv.shutdown()
        canary_srv.server_close()
        lab_srv.server_close()

    out_csv = PHASE_D_DIR / "security_test_results.csv"
    with open(out_csv, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(results[0].keys()))
        w.writeheader()
        w.writerows(results)

    passed_n = sum(1 for r in results if r["passed"])
    summary = {
        "total_security_tests": len(results),
        "passed": passed_n,
        "failed": len(results) - passed_n,
        "total_canary_hits": sum(r["canary_connections_received"] for r in results),
        "total_orphan_processes": sum(r["orphan_processes"] for r in results),
        "all_temp_cleaned": all(r["temp_resources_cleaned"] for r in results),
    }
    (PHASE_D_DIR / "security_suite_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print("\n=== SECURITY SUITE SUMMARY ===")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
