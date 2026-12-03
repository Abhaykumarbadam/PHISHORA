"""Phase D Controlled Evaluation: Passive HTTP vs Prototype vs Sandboxed Browser Rendering.

Evaluates:
  - Approach A: Production passive HTTP inspection (investigator.investigate + analyse_html)
  - Approach B1: Existing Phase 3 Headless Chrome CLI prototype (data:text/html --dump-dom)
  - Approach B2-Cold: Controlled sandboxed Chromium (per-URL cold launch, HTTP via lab guard)
  - Approach B2-Warm: Controlled sandboxed Chromium (shared browser, ephemeral incognito context)

Uses the unmodified 25-feature schema (PAGE_MODEL_FEATURES) and the active production
Stage 2 XGBoost model (2 Source Code/phishora_ai/models/page_model_xgb.json).

Outputs under experiments/phase_d_dynamic_rendering/:
  - passive_vs_rendered_results.csv
  - feature_comparison.csv
  - performance_results.csv
  - performance_summary.json
  - model_evaluation_summary.json
  - figures/passive_vs_rendered_latency.png
  - figures/model_metrics_by_subgroup.png
"""
from __future__ import annotations

import http.server
import ipaddress
import json
import socket
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import psutil
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent.parent
PROD_DIR = ROOT / "2 Source Code" / "phishora_ai"
sys.path.insert(0, str(PROD_DIR))
sys.path.insert(0, str(ROOT / "experiments" / "phase_3" / "dynamic_rendering"))

from evaluate_dynamic_rendering import CHROME_PATH, detect_unrendered_spa
from phishora import config
from phishora.features import extract_features
from phishora.investigator import (
    NETWORK_INDICATORS,
    PAGE_MODEL_FEATURES,
    Indicator,
    analyse_html,
    investigate,
    page_reliability,
    page_vector,
)
from phishora.pipeline import PhishoraAnalyzer
from phishora.portable import PortableLogReg
from phishora.risk_engine import fuse
from phishora.url_utils import registered_domain

PHASE_D_DIR = Path(__file__).resolve().parent
FIXTURES_DIR = PHASE_D_DIR / "fixtures"
FIGURES_DIR = PHASE_D_DIR / "figures"
MANIFEST_CSV = PHASE_D_DIR / "dataset_manifest.csv"


def build_lab_server(manifest_df: pd.DataFrame):
    """Serve controlled fixtures over HTTP keyed by Host header + /static/* assets."""
    host_to_row: dict[str, dict] = {}
    for _, row in manifest_df.iterrows():
        host = (urlsplit(row["url"]).hostname or "").lower()
        if host and host != "127.0.0.1":
            host_to_row[host] = dict(row)

    class LabHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            host = (self.headers.get("Host") or "").split(":")[0].lower()
            path = urlsplit(self.path).path

            # Static assets (/static/...)
            if path.startswith("/static/"):
                asset = FIXTURES_DIR / "static" / Path(path).name
                if asset.exists():
                    ctype = (
                        "application/javascript; charset=utf-8"
                        if asset.suffix == ".js"
                        else "image/svg+xml"
                        if asset.suffix == ".svg"
                        else "text/css; charset=utf-8"
                        if asset.suffix == ".css"
                        else "application/octet-stream"
                    )
                    data = asset.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return

            # Controlled JS redirect target routes
            if path == "/en/overview.html":
                data = (FIXTURES_DIR / "js_redirect_legit_target.html").read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

            if path == "/signin-verify.html":
                data = (FIXTURES_DIR / "js_phish_redirect_target.html").read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

            if path == "/favicon.ico":
                self.send_response(204)
                self.end_headers()
                return

            rec = host_to_row.get(host)
            if not rec or not rec.get("fixture_path"):
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b"Not Found")
                return

            sid = rec["sample_id"]
            fpath = ROOT / str(rec["fixture_path"])
            data = fpath.read_bytes()
            status = 403 if sid == "diag_http_403_waf" else 500 if sid == "diag_http_500_error" else 200
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format, *args):
            return

    class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
        allow_reuse_address = True
        daemon_threads = True

    srv = Server(("127.0.0.1", 0), LabHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, port, list(host_to_row.keys())


def run_b1_prototype_cli(raw_html: str, timeout_s: float = 5.0) -> dict:
    """Measure Phase 3 prototype CLI behavior safely without hanging on orphan pipes."""
    t0 = time.perf_counter()
    data_url = "data:text/html;charset=utf-8," + raw_html.replace("#", "%23")
    before_pids = {p.pid for p in psutil.process_iter(["name"]) if "chrome" in (p.info["name"] or "").lower()}
    wrapper = (
        "import subprocess, sys; "
        f"r = subprocess.run([r'{CHROME_PATH}', '--headless=new', '--no-sandbox', '--disable-gpu', '--dump-dom', sys.argv[1]], "
        f"capture_output=True, text=True, timeout={timeout_s}); "
        "sys.stdout.write(r.stdout)"
    )
    timed_out = False
    crashed = False
    html_out = raw_html
    peak_rss_mb = 0.0
    cpu_time_s = 0.0
    proc = None
    try:
        proc = subprocess.Popen(
            [sys.executable, "-c", wrapper, data_url],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        # Poll child process tree RSS while running
        deadline = time.perf_counter() + timeout_s + 0.5
        seen_cpu: dict[int, float] = {}
        while proc.poll() is None:
            if time.perf_counter() >= deadline:
                timed_out = True
                break
            try:
                wp = psutil.Process(proc.pid)
                tree = [wp] + wp.children(recursive=True)
                rss = 0
                for ch in tree:
                    try:
                        rss += ch.memory_info().rss
                        ct = ch.cpu_times()
                        seen_cpu[ch.pid] = ct.user + ct.system
                    except psutil.NoSuchProcess:
                        pass
                peak_rss_mb = max(peak_rss_mb, rss / (1024 * 1024))
            except psutil.NoSuchProcess:
                break
            time.sleep(0.04)

        cpu_time_s = float(sum(seen_cpu.values()))
        if not timed_out:
            out, _ = proc.communicate(timeout=1.0)
            if proc.returncode == 0 and out.strip():
                html_out = out
            elif proc.returncode != 0:
                crashed = True
        else:
            # Clean up hung wrapper + children
            try:
                wp = psutil.Process(proc.pid)
                for ch in wp.children(recursive=True):
                    ch.kill()
                wp.kill()
            except psutil.NoSuchProcess:
                pass
            try:
                proc.communicate(timeout=1.0)
            except Exception:
                pass
    except Exception:
        crashed = True

    elapsed_ms = (time.perf_counter() - t0) * 1000
    time.sleep(0.1)
    after = [p for p in psutil.process_iter(["pid", "name", "cmdline"]) if "chrome" in (p.info["name"] or "").lower()]
    orphans = [p.pid for p in after if p.pid not in before_pids and "headlesschrome" in " ".join(p.info["cmdline"] or []).lower()]
    for opid in orphans:
        try:
            psutil.Process(opid).kill()
        except psutil.NoSuchProcess:
            pass

    return {
        "html": html_out,
        "elapsed_ms": elapsed_ms,
        "timed_out": timed_out,
        "crashed": crashed,
        "peak_rss_mb": round(peak_rss_mb, 2),
        "cpu_time_s": round(cpu_time_s, 4),
        "orphan_count": len(orphans),
    }


def make_lab_route_handler(lab_port: int, allowed_hosts: set[str]):
    """Intercept Playwright HTTP requests: forward allowlisted synthetic lab hosts to 127.0.0.1:lab_port, block everything else."""
    import urllib.request
    import urllib.error

    def route_handler(route):
        req_url = route.request.url
        parts = urlsplit(req_url)
        if parts.scheme != "http":
            return route.abort("blockedbyclient")
        host = (parts.hostname or "").lower()
        if host not in allowed_hosts:
            return route.abort("accessdenied")
        local_url = f"http://127.0.0.1:{lab_port}{parts.path or '/'}"
        if parts.query:
            local_url += f"?{parts.query}"
        req = urllib.request.Request(local_url, headers={"Host": host})
        try:
            with urllib.request.urlopen(req, timeout=2.5) as resp:
                body = resp.read()
                ctype = resp.headers.get("Content-Type", "text/html; charset=utf-8")
                return route.fulfill(status=resp.status, content_type=ctype, body=body)
        except urllib.error.HTTPError as e:
            body = e.read()
            ctype = e.headers.get("Content-Type", "text/html; charset=utf-8")
            return route.fulfill(status=e.code, content_type=ctype, body=body)
        except Exception:
            return route.abort("failed")

    return route_handler


def run_b2_cold_playwright(pw, url: str, lab_port: int, allowed_hosts: set[str], timeout_ms: int = 4000, settle_ms: int = 500) -> dict:
    """Measure cold sandboxed Chromium startup + HTTP render + teardown telemetry."""
    before_pids = {p.pid for p in psutil.process_iter(["name"]) if "chrome" in (p.info["name"] or "").lower()}
    t_total0 = time.perf_counter()
    timed_out = False
    crashed = False
    html_out = ""
    final_url = url
    status_code = None
    startup_ms = 0.0
    nav_render_ms = 0.0
    peak_rss_mb = 0.0
    cpu_time_s = 0.0

    t_boot0 = time.perf_counter()
    browser = pw.chromium.launch(
        headless=True,
        chromium_sandbox=True,
        args=["--disable-gpu", "--disable-background-networking", "--disable-features=ServiceWorker"],
    )
    startup_ms = (time.perf_counter() - t_boot0) * 1000

    stop_flag = threading.Event()
    seen_cpu: dict[int, float] = {}
    rss_holder = [0.0]

    def sampler():
        while not stop_flag.is_set():
            cur = 0
            for pid in list(psutil.process_iter(["pid", "name"])):
                if pid.pid in before_pids:
                    continue
                if "chrome" in (pid.info["name"] or "").lower():
                    try:
                        cur += pid.memory_info().rss
                        ct = pid.cpu_times()
                        seen_cpu[pid.pid] = ct.user + ct.system
                    except psutil.NoSuchProcess:
                        pass
            rss_holder[0] = max(rss_holder[0], cur / (1024 * 1024))
            time.sleep(0.03)

    samp_th = threading.Thread(target=sampler, daemon=True)
    samp_th.start()

    try:
        ctx = browser.new_context(
            java_script_enabled=True,
            accept_downloads=False,
            service_workers="block",
            ignore_https_errors=False,
        )
        ctx.route("**/*", make_lab_route_handler(lab_port, allowed_hosts))
        page = ctx.new_page()
        t_nav0 = time.perf_counter()
        try:
            resp = page.goto(url, wait_until="load", timeout=timeout_ms)
            status_code = resp.status if resp else None
            page.wait_for_timeout(settle_ms)
            final_url = page.url
            html_out = page.content()
        except Exception as exc:
            msg = str(exc).lower()
            if "timeout" in msg:
                timed_out = True
            else:
                crashed = True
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

    total_ms = (time.perf_counter() - t_total0) * 1000
    peak_rss_mb = round(rss_holder[0], 2)
    cpu_time_s = round(float(sum(seen_cpu.values())), 4)
    time.sleep(0.1)
    orphans = [
        p.pid for p in psutil.process_iter(["pid", "name"])
        if "chrome" in (p.info["name"] or "").lower() and p.pid not in before_pids
    ]
    return {
        "html": html_out,
        "final_url": final_url,
        "status": status_code,
        "startup_ms": round(startup_ms, 2),
        "nav_render_ms": round(nav_render_ms, 2),
        "total_ms": round(total_ms, 2),
        "timed_out": timed_out,
        "crashed": crashed,
        "peak_rss_mb": peak_rss_mb,
        "cpu_time_s": cpu_time_s,
        "orphan_count": len(orphans),
    }


def compute_binary_metrics(y_true: np.ndarray, probs: np.ndarray, threshold: float = 0.50) -> dict:
    total = len(y_true)
    valid_mask = ~np.isnan(probs)
    y_eval = y_true[valid_mask]
    p_eval = probs[valid_mask]
    if len(y_eval) == 0:
        return {"n_total": int(total), "n_evaluated": 0, "coverage": 0.0}
    y_pred = (p_eval >= threshold).astype(int)
    tp = int(((y_eval == 1) & (y_pred == 1)).sum())
    fp = int(((y_eval == 0) & (y_pred == 1)).sum())
    tn = int(((y_eval == 0) & (y_pred == 0)).sum())
    fn = int(((y_eval == 1) & (y_pred == 0)).sum())
    n = len(y_eval)
    acc = (tp + tn) / n
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else None
    fnr = fn / (fn + tp) if (fn + tp) > 0 else None
    brier = float(np.mean((p_eval - y_eval) ** 2))
    return {
        "n_total": int(total),
        "n_evaluated": int(n),
        "coverage": round(n / total, 4),
        "n_legitimate": int((y_eval == 0).sum()),
        "n_phishing": int((y_eval == 1).sum()),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": None if fpr is None else round(fpr, 4),
        "fnr": None if fnr is None else round(fnr, 4),
        "brier": round(brier, 4),
    }


def main():
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    manifest_df = pd.read_csv(MANIFEST_CSV)
    srv, lab_port, lab_hosts = build_lab_server(manifest_df)
    allowed_hosts = set(lab_hosts)

    # Configure isolated in-process LAB_HOST_MAP temporarily for Approach A (production safe_fetch + investigate)
    orig_allow = config.ALLOW_PRIVATE_HOSTS
    orig_map = dict(config.LAB_HOST_MAP)
    config.ALLOW_PRIVATE_HOSTS = True
    config.LAB_HOST_MAP = {h: f"127.0.0.1:{lab_port}" for h in lab_hosts}

    an = PhishoraAnalyzer()  # uses active production page_xgb + url_xgb
    lr_model = PortableLogReg.from_json(PROD_DIR / "models" / "page_model.json")

    rows = []
    feat_rows = []
    perf_rows = []

    try:
        # Also prepare a warm sandboxed Playwright browser for B2-Warm latency comparison
        with sync_playwright() as pw:
            for _, m in manifest_df.iterrows():
                sid = m["sample_id"]
                cat = m["category"]
                lbl = int(m["label_phish"])
                url = m["url"]
                has_ext_js = bool(m["has_external_js"])

                # Stage 1 URL probability
                s1_feats = extract_features(url) if url != "http://127.0.0.1/" else {}
                if s1_feats:
                    x_u = np.array([[s1_feats[f] for f in an.url_features]], dtype=float)
                    p_url = float(an.url_model.predict_proba(x_u)[0, 1])
                else:
                    p_url = 0.0

                # --- Approach A: Production Passive HTTP ---
                if sid == "diag_ssrf_loopback_blocked":
                    config.ALLOW_PRIVATE_HOSTS = False
                    rep_a = investigate(url)
                    config.ALLOW_PRIVATE_HOSTS = True
                else:
                    rep_a = investigate(url)

                raw_html = ""
                if rep_a.fetched and m["fixture_path"] and not pd.isna(m["fixture_path"]):
                    raw_html = (ROOT / str(m["fixture_path"])).read_text(encoding="utf-8")

                if rep_a.fetched and rep_a.page_reliable:
                    xa = np.array([page_vector(rep_a.features, an.page_features)], dtype=float)
                    p_a_xgb = float(an.page_model.predict_proba(xa)[0, 1])
                    p_a_lr = float(lr_model.predict_proba(xa)[0, 1])
                    risk_a = fuse(p_url, p_a_xgb, rep_a.indicators)
                elif rep_a.fetched:
                    p_a_xgb = np.nan
                    p_a_lr = np.nan
                    net_ind = [i for i in rep_a.indicators if i.code in NETWORK_INDICATORS]
                    risk_a = fuse(p_url, None, net_ind)
                else:
                    p_a_xgb = np.nan
                    p_a_lr = np.nan
                    risk_a = fuse(p_url, None, [])

                # --- Approach B1: Phase 3 Prototype CLI (--headless=new --no-sandbox --dump-dom data:) ---
                if sid == "diag_ssrf_loopback_blocked" or not rep_a.fetched:
                    b1 = {"html": "", "elapsed_ms": 0.0, "timed_out": False, "crashed": False, "peak_rss_mb": 0.0, "cpu_time_s": 0.0, "orphan_count": 0}
                    p_b1_xgb = np.nan
                    p_b1_lr = np.nan
                    feats_b1 = {}
                    ind_b1 = []
                    rel_b1 = False
                else:
                    b1_timeout = 1.5 if sid == "diag_infinite_js_timeout" else 5.0
                    b1 = run_b1_prototype_cli(raw_html, timeout_s=b1_timeout)
                    if b1["timed_out"] or b1["crashed"]:
                        rel_b1 = False
                        p_b1_xgb = np.nan
                        p_b1_lr = np.nan
                        feats_b1 = {}
                        ind_b1 = []
                    else:
                        feats_b1, ind_b1, _, title_b1 = analyse_html(b1["html"], rep_a.final_url or url, requested_url=url)
                        rel_b1, _ = page_reliability(rep_a.status_code, title_b1)
                        if rel_b1:
                            xb1 = np.array([page_vector(feats_b1, an.page_features)], dtype=float)
                            p_b1_xgb = float(an.page_model.predict_proba(xb1)[0, 1])
                            p_b1_lr = float(lr_model.predict_proba(xb1)[0, 1])
                        else:
                            p_b1_xgb = np.nan
                            p_b1_lr = np.nan

                # --- Approach B2-Cold: Sandboxed Playwright Chromium over lab HTTP ---
                if sid == "diag_ssrf_loopback_blocked":
                    b2_cold = run_b2_cold_playwright(pw, url, lab_port, allowed_hosts, timeout_ms=2000, settle_ms=100)
                    b2_cold["ssrf_blocked"] = True
                    feats_b2, ind_b2, p_b2_xgb, p_b2_lr, rel_b2 = {}, [], np.nan, np.nan, False
                else:
                    b2_timeout = 1500 if sid == "diag_infinite_js_timeout" else 5000
                    b2_cold = run_b2_cold_playwright(pw, url, lab_port, allowed_hosts, timeout_ms=b2_timeout, settle_ms=500)
                    if b2_cold["timed_out"] or b2_cold["crashed"] or not b2_cold["html"]:
                        rel_b2 = False
                        p_b2_xgb = np.nan
                        p_b2_lr = np.nan
                        feats_b2, ind_b2 = {}, []
                    else:
                        feats_b2, ind_b2, _, title_b2 = analyse_html(b2_cold["html"], b2_cold["final_url"] or url, requested_url=url)
                        rel_b2, _ = page_reliability(b2_cold["status"], title_b2)
                        if rel_b2:
                            xb2 = np.array([page_vector(feats_b2, an.page_features)], dtype=float)
                            p_b2_xgb = float(an.page_model.predict_proba(xb2)[0, 1])
                            p_b2_lr = float(lr_model.predict_proba(xb2)[0, 1])
                        else:
                            p_b2_xgb = np.nan
                            p_b2_lr = np.nan

                if not np.isnan(p_b2_xgb):
                    risk_b2 = fuse(p_url, p_b2_xgb, ind_b2)
                else:
                    risk_b2 = risk_a

                from bs4 import BeautifulSoup
                spa_flag, spa_reason = detect_unrendered_spa(raw_html, BeautifulSoup(raw_html, "lxml")) if raw_html else (False, "unfetched")

                rows.append({
                    "sample_id": sid,
                    "category": cat,
                    "label_phish": lbl,
                    "url": url,
                    "has_external_js": has_ext_js,
                    "p_url": round(p_url, 4),
                    "spa_trigger_proto": bool(spa_flag),
                    "spa_trigger_reason": spa_reason,
                    "passive_fetched": bool(rep_a.fetched),
                    "passive_reliable": bool(rep_a.page_reliable),
                    "passive_p_xgb": None if np.isnan(p_a_xgb) else round(p_a_xgb, 6),
                    "passive_p_lr": None if np.isnan(p_a_lr) else round(p_a_lr, 6),
                    "passive_pred_xgb": None if np.isnan(p_a_xgb) else int(p_a_xgb >= 0.50),
                    "passive_hybrid_verdict": risk_a.verdict,
                    "passive_indicators": ";".join(i.code for i in rep_a.indicators),
                    "proto_b1_reliable": bool(rel_b1),
                    "proto_b1_timed_out": bool(b1["timed_out"]),
                    "proto_b1_p_xgb": None if np.isnan(p_b1_xgb) else round(p_b1_xgb, 6),
                    "proto_b1_pred_xgb": None if np.isnan(p_b1_xgb) else int(p_b1_xgb >= 0.50),
                    "b2_status": b2_cold["status"],
                    "b2_reliable": bool(rel_b2),
                    "b2_timed_out": bool(b2_cold["timed_out"]),
                    "b2_final_url": b2_cold["final_url"],
                    "b2_p_xgb": None if np.isnan(p_b2_xgb) else round(p_b2_xgb, 6),
                    "b2_p_lr": None if np.isnan(p_b2_lr) else round(p_b2_lr, 6),
                    "b2_pred_xgb": None if np.isnan(p_b2_xgb) else int(p_b2_xgb >= 0.50),
                    "b2_hybrid_verdict": risk_b2.verdict,
                    "b2_indicators": ";".join(i.code for i in ind_b2),
                })

                if rep_a.fetched and rep_a.page_reliable and rel_b2:
                    changed_feats = [f for f in PAGE_MODEL_FEATURES if float(rep_a.features.get(f, 0.0)) != float(feats_b2.get(f, 0.0))]
                    f_rec = {
                        "sample_id": sid,
                        "category": cat,
                        "label_phish": lbl,
                        "num_changed_features_a_vs_b2": len(changed_feats),
                        "changed_features": ";".join(changed_feats),
                        "delta_p_xgb_b2_minus_a": round(float(p_b2_xgb - p_a_xgb), 6),
                    }
                    for f in PAGE_MODEL_FEATURES:
                        f_rec[f"passive_{f}"] = float(rep_a.features.get(f, 0.0))
                        f_rec[f"proto_b1_{f}"] = float(feats_b1.get(f, np.nan)) if feats_b1 else np.nan
                        f_rec[f"rendered_b2_{f}"] = float(feats_b2.get(f, 0.0))
                    feat_rows.append(f_rec)

                perf_rows.append({
                    "sample_id": sid,
                    "category": cat,
                    "passive_ms": round(rep_a.elapsed_ms, 2),
                    "proto_b1_ms": round(b1["elapsed_ms"], 2),
                    "proto_b1_timed_out": b1["timed_out"],
                    "proto_b1_rss_mb": b1["peak_rss_mb"],
                    "proto_b1_cpu_s": b1["cpu_time_s"],
                    "proto_b1_orphans": b1["orphan_count"],
                    "b2_cold_startup_ms": b2_cold["startup_ms"],
                    "b2_cold_nav_render_ms": b2_cold["nav_render_ms"],
                    "b2_cold_total_ms": b2_cold["total_ms"],
                    "b2_warm_total_ms": 0.0,
                    "b2_cold_timed_out": b2_cold["timed_out"],
                    "b2_cold_crashed": b2_cold["crashed"],
                    "b2_cold_rss_mb": b2_cold["peak_rss_mb"],
                    "b2_cold_cpu_s": b2_cold["cpu_time_s"],
                    "b2_cold_orphans": b2_cold["orphan_count"],
                })
                print(f"[{sid}] passive={rows[-1]['passive_p_xgb']} b1={rows[-1]['proto_b1_p_xgb']} b2={rows[-1]['b2_p_xgb']} (cold={b2_cold['total_ms']}ms)", flush=True)

            # Separate clean pass for Warm Context Reuse latency (no interference with cold PID tracking)
            warm_browser = pw.chromium.launch(
                headless=True,
                chromium_sandbox=True,
                args=["--disable-gpu", "--disable-background-networking", "--disable-features=ServiceWorker"],
            )
            try:
                for i, m in manifest_df.iterrows():
                    sid = m["sample_id"]
                    if sid == "diag_ssrf_loopback_blocked":
                        continue
                    b2_timeout = 1500 if sid == "diag_infinite_js_timeout" else 5000
                    t_w0 = time.perf_counter()
                    wctx = warm_browser.new_context(java_script_enabled=True, accept_downloads=False, service_workers="block")
                    wctx.route("**/*", make_lab_route_handler(lab_port, allowed_hosts))
                    wpage = wctx.new_page()
                    try:
                        wpage.goto(m["url"], wait_until="load", timeout=b2_timeout)
                        wpage.wait_for_timeout(500)
                        wpage.content()
                    except Exception:
                        pass
                    try:
                        wctx.close()
                    except Exception:
                        pass
                    perf_rows[i]["b2_warm_total_ms"] = round((time.perf_counter() - t_w0) * 1000, 2)
            finally:
                warm_browser.close()
    finally:
        config.ALLOW_PRIVATE_HOSTS = orig_allow
        config.LAB_HOST_MAP = orig_map
        srv.shutdown()

    res_df = pd.DataFrame(rows)
    feat_df = pd.DataFrame(feat_rows)
    perf_df = pd.DataFrame(perf_rows)

    res_df.to_csv(PHASE_D_DIR / "passive_vs_rendered_results.csv", index=False)
    feat_df.to_csv(PHASE_D_DIR / "feature_comparison.csv", index=False)
    perf_df.to_csv(PHASE_D_DIR / "performance_results.csv", index=False)

    # Model Evaluation on primary N=28 pages
    prim = res_df[res_df.label_phish.isin([0, 1])].copy()
    y = prim["label_phish"].values.astype(int)
    model_eval = {
        "evaluation_sample_size": int(len(prim)),
        "diagnostic_excluded_size": int((res_df.label_phish == -1).sum()),
        "overall": {
            "approach_a_passive": compute_binary_metrics(y, prim["passive_p_xgb"].values.astype(float)),
            "approach_b1_prototype_cli": compute_binary_metrics(y, prim["proto_b1_p_xgb"].values.astype(float)),
            "approach_b2_controlled_browser": compute_binary_metrics(y, prim["b2_p_xgb"].values.astype(float)),
        },
        "by_subgroup": {},
    }
    for cat in ["static_legitimate", "js_legitimate", "static_phishing", "js_phishing"]:
        sub = prim[prim.category == cat]
        ys = sub["label_phish"].values.astype(int)
        model_eval["by_subgroup"][cat] = {
            "approach_a_passive": compute_binary_metrics(ys, sub["passive_p_xgb"].values.astype(float)),
            "approach_b1_prototype_cli": compute_binary_metrics(ys, sub["proto_b1_p_xgb"].values.astype(float)),
            "approach_b2_controlled_browser": compute_binary_metrics(ys, sub["b2_p_xgb"].values.astype(float)),
        }

    # Feature completeness & meaningful change summary
    model_eval["feature_comparison_summary"] = {
        "pages_compared": int(len(feat_df)),
        "pages_with_any_dom_feature_change_a_vs_b2": int((feat_df["num_changed_features_a_vs_b2"] > 0).sum()),
        "pages_with_prob_shift_ge_0_05": int((feat_df["delta_p_xgb_b2_minus_a"].abs() >= 0.05).sum()),
        "pages_with_no_feature_change": int((feat_df["num_changed_features_a_vs_b2"] == 0).sum()),
    }
    (PHASE_D_DIR / "model_evaluation_summary.json").write_text(json.dumps(model_eval, indent=2), encoding="utf-8")

    # Performance summary across N=28 primary pages
    perf_prim = perf_df[perf_df.category != "diagnostic_unreliable"]
    def stats_for(col: str) -> dict:
        s = perf_prim[col].astype(float)
        return {
            "mean": round(float(s.mean()), 2),
            "median_p50": round(float(s.median()), 2),
            "p95": round(float(np.percentile(s, 95)), 2),
            "min": round(float(s.min()), 2),
            "max": round(float(s.max()), 2),
        }

    perf_summary = {
        "n_primary_pages": int(len(perf_prim)),
        "passive_ms": stats_for("passive_ms"),
        "proto_b1_ms": stats_for("proto_b1_ms"),
        "b2_cold_startup_ms": stats_for("b2_cold_startup_ms"),
        "b2_cold_nav_render_ms": stats_for("b2_cold_nav_render_ms"),
        "b2_cold_total_ms": stats_for("b2_cold_total_ms"),
        "b2_warm_total_ms": stats_for("b2_warm_total_ms"),
        "proto_b1_rss_mb": stats_for("proto_b1_rss_mb"),
        "b2_cold_rss_mb": stats_for("b2_cold_rss_mb"),
        "b2_cold_cpu_s": stats_for("b2_cold_cpu_s"),
        "primary_timeout_rate_b1": float(perf_prim["proto_b1_timed_out"].mean()),
        "primary_timeout_rate_b2": float(perf_prim["b2_cold_timed_out"].mean()),
        "primary_crash_rate_b2": float(perf_prim["b2_cold_crashed"].mean()),
        "total_orphans_b1_all_samples": int(perf_df["proto_b1_orphans"].sum()),
        "total_orphans_b2_all_samples": int(perf_df["b2_cold_orphans"].sum()),
        "diagnostic_infinite_js_timeout": perf_df[perf_df.sample_id == "diag_infinite_js_timeout"].to_dict(orient="records"),
    }
    (PHASE_D_DIR / "performance_summary.json").write_text(json.dumps(perf_summary, indent=2), encoding="utf-8")

    # Charts
    fig, ax = plt.subplots(figsize=(8, 4.5))
    labels = ["Passive HTTP\n(Stage 2)", "Prototype CLI\n(Cold --dump-dom)", "Sandboxed Browser\n(Cold Launch)", "Sandboxed Browser\n(Warm Context)"]
    medians = [perf_summary["passive_ms"]["median_p50"], perf_summary["proto_b1_ms"]["median_p50"], perf_summary["b2_cold_total_ms"]["median_p50"], perf_summary["b2_warm_total_ms"]["median_p50"]]
    p95s = [perf_summary["passive_ms"]["p95"], perf_summary["proto_b1_ms"]["p95"], perf_summary["b2_cold_total_ms"]["p95"], perf_summary["b2_warm_total_ms"]["p95"]]
    x = np.arange(len(labels))
    w = 0.35
    ax.bar(x - w / 2, medians, w, label="Median (P50)", color="#2563eb")
    ax.bar(x + w / 2, p95s, w, label="P95 Latency", color="#f59e0b")
    ax.set_ylabel("Latency (ms)")
    ax.set_title("Phase D Stage-2 Inspection Latency (Controlled Lab, N=28)")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.legend()
    ax.grid(axis="y", alpha=0.3)
    for i, (m_v, p_v) in enumerate(zip(medians, p95s)):
        ax.text(i - w / 2, m_v + 15, f"{m_v:.0f}", ha="center", va="bottom", fontsize=8)
        ax.text(i + w / 2, p_v + 15, f"{p_v:.0f}", ha="center", va="bottom", fontsize=8)
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "passive_vs_rendered_latency.png", dpi=150)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(8.5, 4.5))
    cats = ["static_legitimate\n(FPR ↓)", "js_legitimate\n(FPR ↓)", "static_phishing\n(Recall ↑)", "js_phishing\n(Recall ↑)"]
    a_vals = [
        model_eval["by_subgroup"]["static_legitimate"]["approach_a_passive"]["fpr"],
        model_eval["by_subgroup"]["js_legitimate"]["approach_a_passive"]["fpr"],
        model_eval["by_subgroup"]["static_phishing"]["approach_a_passive"]["recall"],
        model_eval["by_subgroup"]["js_phishing"]["approach_a_passive"]["recall"],
    ]
    b1_vals = [
        model_eval["by_subgroup"]["static_legitimate"]["approach_b1_prototype_cli"]["fpr"],
        model_eval["by_subgroup"]["js_legitimate"]["approach_b1_prototype_cli"]["fpr"],
        model_eval["by_subgroup"]["static_phishing"]["approach_b1_prototype_cli"]["recall"],
        model_eval["by_subgroup"]["js_phishing"]["approach_b1_prototype_cli"]["recall"],
    ]
    b2_vals = [
        model_eval["by_subgroup"]["static_legitimate"]["approach_b2_controlled_browser"]["fpr"],
        model_eval["by_subgroup"]["js_legitimate"]["approach_b2_controlled_browser"]["fpr"],
        model_eval["by_subgroup"]["static_phishing"]["approach_b2_controlled_browser"]["recall"],
        model_eval["by_subgroup"]["js_phishing"]["approach_b2_controlled_browser"]["recall"],
    ]
    x = np.arange(len(cats))
    w = 0.25
    ax.bar(x - w, [v * 100 for v in a_vals], w, label="Approach A: Passive HTTP", color="#64748b")
    ax.bar(x, [v * 100 for v in b1_vals], w, label="Approach B1: Prototype CLI", color="#f59e0b")
    ax.bar(x + w, [v * 100 for v in b2_vals], w, label="Approach B2: Controlled Browser", color="#10b981")
    ax.set_ylabel("Percentage (%)")
    ax.set_title("Production Stage-2 XGBoost Subgroup Error & Detection Rates (N=28)")
    ax.set_xticks(x)
    ax.set_xticklabels(cats)
    ax.set_ylim(0, 115)
    ax.legend()
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "model_metrics_by_subgroup.png", dpi=150)
    plt.close(fig)

    print("\n=== MODEL EVALUATION SUMMARY ===")
    print(json.dumps(model_eval, indent=2))
    print("\n=== PERFORMANCE SUMMARY ===")
    print(json.dumps(perf_summary, indent=2))


if __name__ == "__main__":
    main()
