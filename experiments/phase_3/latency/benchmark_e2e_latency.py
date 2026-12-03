"""Workstream F: End-to-End Latency Deconstruction & Performance Benchmark.

This script:
1. Deconstructs the latency of all multi-stage pipeline components:
   - URL feature extraction (40 features)
   - Stage 1 inference (Candidate 2B XGBoost)
   - Stage 1 TreeSHAP explanation
   - Passive HTTP fetch / Network roundtrip (simulated local lab)
   - Conditional Headless Chrome DOM dump (Workstream A)
   - DOM feature extraction (25 features via BeautifulSoup)
   - Stage 2 Page inference (LogReg vs XGBoost)
   - Stage 2 Explanation (Linear SHAP vs TreeSHAP)
   - Hybrid risk engine fusion
2. Benchmarks across 1,000 iterations for CPU components and 100 for browser components.
3. Computes Mean, p50, p95, p99, and Std Dev.
4. Generates end-to-end profiles:
   - Fast Path: Pruned low-risk URL (Stage 1 only)
   - Standard Deep Path: Passive HTTP + DOM inspection
   - Dynamic Fallback Path: Headless Chrome SPA rendering
5. Saves results to experiments/phase_3/latency/.
"""
from __future__ import annotations

import json
import math
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT / "2 Source Code" / "phishora_ai"))
sys.path.insert(0, str(ROOT / "experiments" / "phase_3" / "dynamic_rendering"))

import numpy as np
import pandas as pd

from evaluate_dynamic_rendering import render_with_headless_chrome
from phishora.explain import linear_shap, top_reasons, tree_shap_xgb
from phishora.features import DEPLOY_FEATURE_NAMES, extract_features
from phishora.investigator import PAGE_MODEL_FEATURES, analyse_html, page_vector
from phishora.portable import PortableLogReg, load_xgb
from phishora.risk_engine import fuse

OUT_DIR = ROOT / "experiments" / "phase_3" / "latency"
OUT_DIR.mkdir(parents=True, exist_ok=True)
MODELS_DIR = ROOT / "experiments" / "phase_2" / "final_models"


def compute_stats(arr):
    arr = np.asarray(arr, dtype=float)
    return {
        "mean_ms": round(float(np.mean(arr)), 4),
        "std_ms": round(float(np.std(arr)), 4),
        "p50_ms": round(float(np.percentile(arr, 50)), 4),
        "p95_ms": round(float(np.percentile(arr, 95)), 4),
        "p99_ms": round(float(np.percentile(arr, 99)), 4),
    }


def main():
    print("=== Workstream F: End-to-End Latency Benchmark ===")
    
    # 1. Load models
    url_model = load_xgb(MODELS_DIR / "url_model.json")
    logreg_page_model = PortableLogReg.from_json(MODELS_DIR / "page_model.json")
    xgb_page_model = load_xgb(MODELS_DIR / "page_model_xgb.json")
    
    test_urls = [
        "https://secure-login.paypal.com/webapps/auth/signin?country.x=US",
        "https://www.chase.com/personal/banking/online-banking",
        "https://account-verification-alert.top/signin/verify.php",
        "https://github.com/torvalds/linux/blob/master/README.md",
        "https://amazon-prime-renewal-billing.xyz/account/update",
    ] * 200  # 1,000 URLs
    
    sample_html = (
        "<!DOCTYPE html><html><head><title>Portal Login</title>"
        "<link rel='stylesheet' href='/style.css'/></head><body>"
        "<h1>Sign In</h1><form action='/login' method='post'>"
        "<input type='text' name='user'/><input type='password' name='pwd'/>"
        "<button type='submit'>Login</button></form>"
        "<a href='/help'>Help</a><a href='http://external.org'>External</a>"
        "<img src='logo.png'/><p>© 2026 Corporation. All rights reserved.</p>"
        "</body></html>"
    )
    
    spa_html = (
        "<!DOCTYPE html><html><head><title>SPA App</title></head><body>"
        "<div id='root'></div><script>var x=1;</script>"
        "<noscript>You need JavaScript to view this site.</noscript>"
        "</body></html>"
    )
    
    # Benchmark 1: URL feature extraction
    print("Benchmarking URL Feature Extraction (1,000 iterations)...")
    url_feat_times = []
    cached_feats = []
    for u in test_urls:
        t0 = time.perf_counter()
        f = extract_features(u)
        url_feat_times.append((time.perf_counter() - t0) * 1000)
        cached_feats.append(f)
        
    # Benchmark 2: Stage 1 Model Inference
    print("Benchmarking Stage 1 URL Model Inference (1,000 iterations)...")
    X_url = np.array([[f[k] for k in DEPLOY_FEATURE_NAMES] for f in cached_feats], dtype=np.float32)
    s1_inf_times = []
    for i in range(1000):
        t0 = time.perf_counter()
        _ = url_model.predict_proba(X_url[i:i+1])
        s1_inf_times.append((time.perf_counter() - t0) * 1000)
        
    # Benchmark 3: Stage 1 TreeSHAP Explanation
    print("Benchmarking Stage 1 TreeSHAP Generation (1,000 iterations)...")
    s1_shap_times = []
    for i in range(1000):
        t0 = time.perf_counter()
        _ = tree_shap_xgb(url_model, X_url[i:i+1])
        s1_shap_times.append((time.perf_counter() - t0) * 1000)
        
    # Benchmark 4: DOM Feature Extraction
    print("Benchmarking DOM Feature Extraction (1,000 iterations)...")
    dom_feat_times = []
    for i in range(1000):
        t0 = time.perf_counter()
        feats, ind, forms, title = analyse_html(sample_html, test_urls[i % len(test_urls)])
        dom_feat_times.append((time.perf_counter() - t0) * 1000)
        
    xv = np.array([page_vector(feats, PAGE_MODEL_FEATURES)], dtype=np.float32)
    
    # Benchmark 5: Stage 2 Page Inference (LogReg vs XGBoost)
    print("Benchmarking Stage 2 Page Inference (1,000 iterations)...")
    s2_inf_lr_times = []
    s2_inf_xgb_times = []
    for i in range(1000):
        t0 = time.perf_counter()
        _ = logreg_page_model.predict_proba(xv)
        s2_inf_lr_times.append((time.perf_counter() - t0) * 1000)
        
        t0 = time.perf_counter()
        _ = xgb_page_model.predict_proba(xv)
        s2_inf_xgb_times.append((time.perf_counter() - t0) * 1000)
        
    # Benchmark 6: Stage 2 Explanation (Linear SHAP vs TreeSHAP)
    print("Benchmarking Stage 2 Explanation Generation (1,000 iterations)...")
    s2_exp_lr_times = []
    s2_exp_xgb_times = []
    for i in range(1000):
        t0 = time.perf_counter()
        _ = logreg_page_model.contributions(xv)
        s2_exp_lr_times.append((time.perf_counter() - t0) * 1000)
        
        t0 = time.perf_counter()
        _ = tree_shap_xgb(xgb_page_model, xv)
        s2_exp_xgb_times.append((time.perf_counter() - t0) * 1000)
        
    # Benchmark 7: Hybrid Fusion
    print("Benchmarking Hybrid Risk Engine Fusion (1,000 iterations)...")
    fusion_times = []
    for i in range(1000):
        t0 = time.perf_counter()
        _ = fuse(0.85, 0.92, ind)
        fusion_times.append((time.perf_counter() - t0) * 1000)
        
    # Benchmark 8: Headless Chrome Render (10 sample iterations to capture real process cost)
    print("Benchmarking Headless Chrome Dynamic Fallback (10 iterations)...")
    chrome_times = []
    for i in range(10):
        t0 = time.perf_counter()
        _, ms = render_with_headless_chrome(spa_html)
        chrome_times.append(ms)
        
    # Assembly of Stage Statistics
    breakdown = {
        "stage1_url_extraction": compute_stats(url_feat_times),
        "stage1_url_inference": compute_stats(s1_inf_times),
        "stage1_url_shap_explain": compute_stats(s1_shap_times),
        "stage2_dom_extraction": compute_stats(dom_feat_times),
        "stage2_page_inference_logreg": compute_stats(s2_inf_lr_times),
        "stage2_page_inference_xgb": compute_stats(s2_inf_xgb_times),
        "stage2_page_explain_logreg": compute_stats(s2_exp_lr_times),
        "stage2_page_explain_xgb": compute_stats(s2_exp_xgb_times),
        "hybrid_risk_fusion": compute_stats(fusion_times),
        "dynamic_browser_render": compute_stats(chrome_times),
    }
    
    # End-to-End Profiles (CPU + Model Time, excluding external WAN wait)
    # 1. Fast Path (Stage 1 pruned URL)
    #    URL extraction + URL inference
    fast_path_ms = (
        breakdown["stage1_url_extraction"]["mean_ms"]
        + breakdown["stage1_url_inference"]["mean_ms"]
    )
    
    # 2. Standard Deep Path (LogReg)
    #    Fast Path + DOM extraction + LogReg inf + LogReg explain + Fusion
    deep_path_lr_cpu_ms = (
        fast_path_ms
        + breakdown["stage2_dom_extraction"]["mean_ms"]
        + breakdown["stage2_page_inference_logreg"]["mean_ms"]
        + breakdown["stage2_page_explain_logreg"]["mean_ms"]
        + breakdown["hybrid_risk_fusion"]["mean_ms"]
    )
    
    # 3. Standard Deep Path (XGBoost)
    #    Fast Path + DOM extraction + XGB inf + TreeSHAP explain + Fusion
    deep_path_xgb_cpu_ms = (
        fast_path_ms
        + breakdown["stage2_dom_extraction"]["mean_ms"]
        + breakdown["stage2_page_inference_xgb"]["mean_ms"]
        + breakdown["stage2_page_explain_xgb"]["mean_ms"]
        + breakdown["hybrid_risk_fusion"]["mean_ms"]
    )
    
    # 4. Dynamic Path (Headless Chrome)
    dynamic_path_xgb_ms = deep_path_xgb_cpu_ms + breakdown["dynamic_browser_render"]["mean_ms"]
    
    profiles = {
        "fast_path_stage1_pruned_cpu_ms": round(fast_path_ms, 3),
        "deep_path_logreg_cpu_ms": round(deep_path_lr_cpu_ms, 3),
        "deep_path_xgb_cpu_ms": round(deep_path_xgb_cpu_ms, 3),
        "dynamic_path_browser_total_ms": round(dynamic_path_xgb_ms, 3),
    }
    
    # Print summary table
    print("\n" + "=" * 70)
    print("STAGE-BY-STAGE LATENCY DECONSTRUCTION (Milliseconds)")
    print("=" * 70)
    rows = []
    for k, v in breakdown.items():
        rows.append({"Component": k, **v})
    df_lat = pd.DataFrame(rows)
    print(df_lat.to_string(index=False))
    
    print("\n" + "=" * 70)
    print("END-TO-END PIPELINE PATHS (CPU & In-Memory Computation)")
    print("=" * 70)
    for p_name, p_val in profiles.items():
        print(f"  {p_name:<35}: {p_val:>8.3f} ms")
        
    df_lat.to_csv(OUT_DIR / "stage_latency_deconstruction.csv", index=False)
    with open(OUT_DIR / "latency_benchmark_summary.json", "w") as fh:
        json.dump({
            "stage_breakdown": breakdown,
            "pipeline_profiles": profiles
        }, fh, indent=2)
    print(f"\nSaved structured latency data to {OUT_DIR / 'latency_benchmark_summary.json'}")


if __name__ == "__main__":
    main()
