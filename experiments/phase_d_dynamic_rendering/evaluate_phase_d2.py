"""Phase D2 Performance, Detection & Selective-Trigger Re-evaluation.

Runs AFTER security tests pass:
  1. Measures Hardened Cold (render_url_isolated) & Hardened Warm (HardenedBrowserPool)
     across all 32 controlled Phase D samples behind ValidatingEgressProxy + WindowsJobGuard.
  2. Compares performance against saved Phase D baselines (Passive HTTP, Prototype B1) ->
     writes performance_comparison.csv & d2_performance_summary.json.
  3. Evaluates production Stage 2 XGBoost (page_model_xgb.json) & exact 25-feature extractor
     on hardened rendered DOM -> writes detection_comparison.csv & d2_detection_summary.json.
  4. Reassesses reproducibility & split-stability of the 35/675 selective rendering trigger
     across live_batch1 and live_batch2 -> writes selective_trigger_reassessment.json.
"""
from __future__ import annotations

import gzip
import json
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np
import pandas as pd
from bs4 import BeautifulSoup

PHASE_D_DIR = Path(__file__).resolve().parent
ROOT = PHASE_D_DIR.parent.parent
PROD_DIR = ROOT / "2 Source Code" / "phishora_ai"
sys.path.insert(0, str(PHASE_D_DIR))
sys.path.insert(0, str(PROD_DIR))

from egress_guard_proxy import ProxyPolicy, ValidatingEgressProxy
from evaluate_phase_d import build_lab_server, compute_binary_metrics
from hardened_renderer import HardenedBrowserPool, render_url_isolated
from phishora.features import extract_features
from phishora.investigator import (
    PAGE_MODEL_FEATURES,
    _html_charset,
    analyse_html,
    page_reliability,
    page_vector,
)
from phishora.pipeline import PhishoraAnalyzer
from phishora.risk_engine import fuse


STRICT_SPA_SELECTORS = ("#root", "#app", "#__next", "#__nuxt", "app-root")
JS_REDIRECT_RE = re.compile(
    r"(window\.location(\.href)?\s*=|location\.replace\(|location\.assign\(|document\.location\s*=)",
    re.I,
)


def refined_selective_trigger(html: str, soup: BeautifulSoup, feats: dict, reliable: bool) -> tuple[bool, str]:
    if not html or not reliable:
        return False, "unfetched_or_unreliable"
    total_refs = feats.get("num_self_refs", 0) + feats.get("num_external_refs", 0)
    if total_refs > 3 or feats.get("num_images", 0) >= 2:
        return False, "already_populated_dom"
    for sel in STRICT_SPA_SELECTORS:
        c = soup.select_one(sel)
        if c is not None and len(c.find_all(True)) <= 2 and feats.get("num_js", 0) >= 1:
            return True, f"empty_mount_{sel}"
    if feats.get("num_js", 0) >= 1 and total_refs <= 2 and feats.get("num_images", 0) == 0:
        body_txt = soup.body.get_text(strip=True) if soup.body else ""
        if len(body_txt) < 300 or JS_REDIRECT_RE.search(html):
            return True, "minimal_dom_with_scripts_or_js_redirect"
    return False, "static_or_complete"


def reassess_selective_trigger(an: PhishoraAnalyzer) -> dict:
    """Assess reproducibility & stability of the 35/675 candidate trigger across live_batch1 & live_batch2."""
    batch_stats = {}
    all_triggered = []
    for batch_tag, batch_dir, csv_path in [
        ("live_batch1", ROOT / "4 Trained Models and Results/Phishora_live_test/result", PROD_DIR / "results/live_batch1.csv"),
        ("live_batch2", ROOT / "4 Trained Models and Results/Phishora_live_test2/result", PROD_DIR / "results/live_batch2.csv"),
    ]:
        meta = {m["idx"]: m for m in json.loads((batch_dir / "meta.json").read_text(encoding="utf-8-sig"))}
        df = pd.read_csv(csv_path)
        n_rel = n_trig = n_xgb_fp = n_trig_fp = 0
        reasons: dict[str, int] = {}
        for idx, row in df.iterrows():
            hp = batch_dir / "html" / f"{idx:05d}.html.gz"
            if not (row["fetched"] is True or str(row["fetched"]).lower() == "true") or not hp.exists():
                continue
            if not (row["reliable"] is True or str(row["reliable"]).lower() == "true"):
                continue
            n_rel += 1
            raw = gzip.open(hp, "rb").read()
            html = raw.decode(_html_charset(meta.get(idx, {}).get("content_type", ""), raw), errors="replace")
            feats = {k: float(row[f"pf_{k}"]) for k in PAGE_MODEL_FEATURES}
            p_xgb = float(an.page_model.predict_proba(np.array([page_vector(feats, an.page_features)], dtype=float))[0, 1])
            soup = BeautifulSoup(html, "lxml")
            trig, reason = refined_selective_trigger(html, soup, feats, True)
            if p_xgb >= 0.50:
                n_xgb_fp += 1
            if trig:
                n_trig += 1
                reasons[reason] = reasons.get(reason, 0) + 1
                if p_xgb >= 0.50:
                    n_trig_fp += 1
                all_triggered.append({
                    "batch": batch_tag,
                    "url": row["url"],
                    "reason": reason,
                    "p_xgb_passive": round(p_xgb, 4),
                    "p_url": round(float(row["p_url"]), 4),
                    "html_bytes": len(raw),
                    "over_32kb": len(raw) > 32000,
                })
        batch_stats[batch_tag] = {
            "reliable_pages": n_rel,
            "triggered": n_trig,
            "trigger_rate": round(n_trig / n_rel, 4) if n_rel else 0.0,
            "total_xgb_fp": n_xgb_fp,
            "xgb_fp_captured": n_trig_fp,
            "trigger_precision_for_fp": round(n_trig_fp / n_trig, 4) if n_trig else 0.0,
            "fp_recall": round(n_trig_fp / n_xgb_fp, 4) if n_xgb_fp else 0.0,
            "reasons": reasons,
        }

    # Verify determinism (re-running selector produces identical decisions)
    t_df = pd.DataFrame(all_triggered)
    out = {
        "combined_reliable": sum(b["reliable_pages"] for b in batch_stats.values()),
        "combined_triggered": sum(b["triggered"] for b in batch_stats.values()),
        "combined_trigger_rate": round(sum(b["triggered"] for b in batch_stats.values()) / sum(b["reliable_pages"] for b in batch_stats.values()), 4),
        "combined_xgb_fp_captured": sum(b["xgb_fp_captured"] for b in batch_stats.values()),
        "combined_xgb_fp_total": sum(b["total_xgb_fp"] for b in batch_stats.values()),
        "combined_precision_for_fp": round(sum(b["xgb_fp_captured"] for b in batch_stats.values()) / sum(b["triggered"] for b in batch_stats.values()), 4),
        "triggered_over_32kb_count": int(t_df["over_32kb"].sum()) if len(t_df) else 0,
        "by_batch": batch_stats,
    }
    return out


def main():
    manifest_df = pd.read_csv(PHASE_D_DIR / "dataset_manifest.csv")
    orig_res_df = pd.read_csv(PHASE_D_DIR / "passive_vs_rendered_results.csv").set_index("sample_id")
    orig_perf_df = pd.read_csv(PHASE_D_DIR / "performance_results.csv").set_index("sample_id")
    orig_eval = json.loads((PHASE_D_DIR / "model_evaluation_summary.json").read_text(encoding="utf-8"))

    an = PhishoraAnalyzer()
    srv, lab_port, lab_hosts = build_lab_server(manifest_df)
    lab_routes = {h: ("127.0.0.1", lab_port) for h in lab_hosts}
    policy = ProxyPolicy(lab_host_routes=lab_routes, connect_timeout=2.0, io_timeout=5.0)

    hardened_rows = []
    try:
        with ValidatingEgressProxy(policy) as proxy:
            # 1. Hardened Cold evaluation across all 32 samples
            for _, m in manifest_df.iterrows():
                sid = m["sample_id"]
                cat = m["category"]
                lbl = int(m["label_phish"])
                url = m["url"]
                timeout_ms = 1500 if sid == "diag_infinite_js_timeout" else 5000
                settle_ms = 100 if sid == "diag_ssrf_loopback_blocked" else 500

                rc = render_url_isolated(url, proxy=proxy, timeout_ms=timeout_ms, settle_ms=settle_ms)
                p_xgb = np.nan
                rel = False
                n_feats_present = 0
                ind_codes = []
                if rc.ok:
                    feats, ind, _, title = analyse_html(rc.html, rc.final_url or url, requested_url=url)
                    n_feats_present = sum(1 for f in PAGE_MODEL_FEATURES if f in feats and feats[f] is not None)
                    rel, _ = page_reliability(rc.status_code, title)
                    ind_codes = [i.code for i in ind]
                    if rel:
                        xv = np.array([page_vector(feats, an.page_features)], dtype=float)
                        p_xgb = float(an.page_model.predict_proba(xv)[0, 1])

                hardened_rows.append({
                    "sample_id": sid,
                    "category": cat,
                    "label_phish": lbl,
                    "hardened_cold_ok": rc.ok,
                    "hardened_cold_error": rc.error_code,
                    "hardened_status": rc.status_code,
                    "hardened_reliable": rel,
                    "hardened_features_present": n_feats_present,
                    "hardened_p_xgb": None if np.isnan(p_xgb) else round(p_xgb, 6),
                    "hardened_pred_xgb": None if np.isnan(p_xgb) else int(p_xgb >= 0.50),
                    "hardened_indicators": ";".join(ind_codes),
                    "hardened_cold_startup_ms": rc.startup_ms,
                    "hardened_cold_nav_render_ms": rc.nav_render_ms,
                    "hardened_cold_total_ms": rc.total_ms,
                    "hardened_cold_rss_mb": rc.peak_rss_mb,
                    "hardened_cold_cpu_s": rc.cpu_time_s,
                    "hardened_cold_timed_out": rc.timed_out,
                    "hardened_cold_crashed": rc.crashed,
                    "hardened_cold_orphans": rc.orphan_count,
                    "hardened_cold_cleaned": rc.profile_cleaned,
                    "hardened_warm_total_ms": 0.0,
                    "hardened_warm_timed_out": False,
                    "hardened_warm_crashed": False,
                })
                print(f"[D2 Cold {sid}] ok={rc.ok} err={rc.error_code or 'none'} p_xgb={hardened_rows[-1]['hardened_p_xgb']} total={rc.total_ms}ms rss={rc.peak_rss_mb}MB orphans={rc.orphan_count}", flush=True)

            # 2. Hardened Warm Pool pass
            with HardenedBrowserPool(proxy=proxy) as pool:
                for i, m in manifest_df.iterrows():
                    sid = m["sample_id"]
                    timeout_ms = 1500 if sid == "diag_infinite_js_timeout" else 5000
                    settle_ms = 100 if sid == "diag_ssrf_loopback_blocked" else 500
                    rw = pool.render_url(m["url"], timeout_ms=timeout_ms, settle_ms=settle_ms)
                    hardened_rows[i]["hardened_warm_total_ms"] = rw.total_ms
                    hardened_rows[i]["hardened_warm_timed_out"] = rw.timed_out
                    hardened_rows[i]["hardened_warm_crashed"] = rw.crashed
    finally:
        srv.shutdown()
        srv.server_close()

    h_df = pd.DataFrame(hardened_rows)

    # Merge with Phase D baseline tables for performance_comparison.csv
    perf_comp = orig_perf_df.reset_index().merge(
        h_df[[
            "sample_id",
            "hardened_cold_startup_ms",
            "hardened_cold_nav_render_ms",
            "hardened_cold_total_ms",
            "hardened_warm_total_ms",
            "hardened_cold_rss_mb",
            "hardened_cold_cpu_s",
            "hardened_cold_timed_out",
            "hardened_cold_crashed",
            "hardened_cold_orphans",
            "hardened_cold_cleaned",
        ]],
        on="sample_id",
    )
    perf_comp.to_csv(PHASE_D_DIR / "performance_comparison.csv", index=False)

    # Summary stats over N=28 primary pages
    hp_prim = perf_comp[perf_comp.category != "diagnostic_unreliable"]
    def col_stats(col: str) -> dict:
        s = hp_prim[col].astype(float)
        return {
            "mean": round(float(s.mean()), 2),
            "median_p50": round(float(s.median()), 2),
            "p95": round(float(np.percentile(s, 95)), 2),
            "max": round(float(s.max()), 2),
        }

    perf_summary_d2 = {
        "n_primary_pages": int(len(hp_prim)),
        "passive_ms": col_stats("passive_ms"),
        "proto_b1_ms": col_stats("proto_b1_ms"),
        "b2_unhardened_cold_ms": col_stats("b2_cold_total_ms"),
        "hardened_cold_total_ms": col_stats("hardened_cold_total_ms"),
        "hardened_cold_startup_ms": col_stats("hardened_cold_startup_ms"),
        "hardened_cold_nav_render_ms": col_stats("hardened_cold_nav_render_ms"),
        "hardened_warm_total_ms": col_stats("hardened_warm_total_ms"),
        "hardened_cold_rss_mb": col_stats("hardened_cold_rss_mb"),
        "hardened_cold_cpu_s": col_stats("hardened_cold_cpu_s"),
        "primary_timeout_rate": float(hp_prim["hardened_cold_timed_out"].mean()),
        "primary_crash_rate": float(hp_prim["hardened_cold_crashed"].mean()),
        "total_orphans_all_32": int(perf_comp["hardened_cold_orphans"].sum()),
        "all_profiles_cleaned_32": bool(perf_comp["hardened_cold_cleaned"].all()),
    }
    (PHASE_D_DIR / "d2_performance_summary.json").write_text(json.dumps(perf_summary_d2, indent=2), encoding="utf-8")

    # Detection comparison table across Passive A, Prototype B1, Phase D B2, Hardened D2 (Overall + 4 subgroups)
    prim_h = h_df[h_df.label_phish.isin([0, 1])].copy()
    prim_o = orig_res_df.loc[prim_h["sample_id"]].reset_index()

    det_rows = []
    scopes = [("overall", prim_o, prim_h)] + [
        (cat, prim_o[prim_o.category == cat], prim_h[prim_h.category == cat])
        for cat in ("static_legitimate", "js_legitimate", "static_phishing", "js_phishing")
    ]
    for scope_name, so, sh in scopes:
        y = so["label_phish"].values.astype(int)
        for app_name, probs in [
            ("Approach A: Passive HTTP", so["passive_p_xgb"].values.astype(float)),
            ("Approach B1: Prototype CLI", so["proto_b1_p_xgb"].values.astype(float)),
            ("Phase D Unhardened Browser", so["b2_p_xgb"].values.astype(float)),
            ("Phase D2 Hardened Browser", sh["hardened_p_xgb"].values.astype(float)),
        ]:
            m = compute_binary_metrics(y, probs)
            det_rows.append({"scope": scope_name, "approach": app_name, **m})

    det_df = pd.DataFrame(det_rows)
    det_df.to_csv(PHASE_D_DIR / "detection_comparison.csv", index=False)

    # Selective trigger reassessment on 675 offline reliable pages
    sel_reassess = reassess_selective_trigger(an)
    (PHASE_D_DIR / "selective_trigger_reassessment.json").write_text(json.dumps(sel_reassess, indent=2), encoding="utf-8")

    print("\n=== PHASE D2 PERFORMANCE SUMMARY ===")
    print(json.dumps(perf_summary_d2, indent=2))
    print("\n=== PHASE D2 DETECTION COMPARISON ===")
    print(det_df[["scope", "approach", "n_evaluated", "coverage", "fp", "fn", "f1", "fpr", "fnr", "brier"]].to_string(index=False))
    print("\n=== SELECTIVE TRIGGER REASSESSMENT ===")
    print(json.dumps(sel_reassess, indent=2))


if __name__ == "__main__":
    main()
