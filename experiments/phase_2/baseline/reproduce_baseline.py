"""Reproduce Baseline Evaluation for Phishora AI.

This script strictly reads:
- Canonical datasets: 3 Dataset/processed/urls.csv.gz, phiusiil_pages.csv.gz, external_phishdb.csv.gz
- Shipped models: 2 Source Code/phishora_ai/models/url_model.json, url_model_meta.json, page_model.json, risk_config.json
- Evaluates Stage 1 (URL model), Stage 2 (Page model), and Hybrid Pipeline on canonical test splits.
- Saves all reproduced results under experiments/phase_2/baseline/
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT / "2 Source Code" / "phishora_ai"))

import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, average_precision_score,
                             confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)

from phishora.config import ESCALATION_THRESHOLD, URL_WEIGHT
from phishora.features import DEPLOY_FEATURE_NAMES, FEATURE_NAMES, extract_batch
from phishora.investigator import PAGE_MODEL_FEATURES
from phishora.models import compute_metrics
from phishora.portable import PortableLogReg, load_xgb
from phishora.risk_engine import fuse

DATA_DIR = ROOT / "3 Dataset" / "processed"
MODEL_DIR = ROOT / "2 Source Code" / "phishora_ai" / "models"
OUT_DIR = ROOT / "experiments" / "phase_2" / "baseline"
CACHE_PATH = ROOT / "experiments" / "phase_2" / "url_features_cache.npz"


def get_url_features(df, ext_df):
    if CACHE_PATH.exists():
        print(f"Loading cached URL features from {CACHE_PATH}...")
        z = np.load(CACHE_PATH, allow_pickle=False)
        if list(z["names"]) == FEATURE_NAMES and len(z["X"]) == len(df):
            return z["X"], z["Xe"]
    print("Extracting 42 URL features for 305,527 corpus URLs (takes ~90-120 seconds)...")
    t0 = time.time()
    X, ok = extract_batch(df["url"])
    assert ok.all(), "All URLs must parse successfully"
    print(f"Main corpus extracted in {time.time() - t0:.1f}s. Extracting external holdout...")
    Xe, ok2 = extract_batch(ext_df["url"])
    assert ok2.all()
    np.savez_compressed(CACHE_PATH, X=X.values.astype(np.float32), Xe=Xe.values.astype(np.float32),
                        names=np.array(FEATURE_NAMES))
    print(f"Saved feature cache to {CACHE_PATH}")
    return X.values.astype(np.float32), Xe.values.astype(np.float32)


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    print("=" * 60)
    print("STAGE 0: REPRODUCE HISTORICAL BASELINE")
    print("=" * 60)

    # Load canonical datasets
    df = pd.read_csv(DATA_DIR / "urls.csv.gz")
    ext_df = pd.read_csv(DATA_DIR / "external_phishdb.csv.gz")
    page_df = pd.read_csv(DATA_DIR / "phiusiil_pages.csv.gz")

    X_all, Xe_all = get_url_features(df, ext_df)

    # Identify canonical splits
    te_mask = (df["split"] == "test").values
    va_mask = (df["split"] == "val").values
    tr_mask = (df["split"] == "train").values

    y_te = df["label"].values[te_mask]
    y_ext = ext_df["label"].values

    # Feature column indices for DEPLOY set (40 features)
    deploy_indices = [FEATURE_NAMES.index(f) for f in DEPLOY_FEATURE_NAMES]
    X_te = X_all[te_mask][:, deploy_indices]
    X_ext = Xe_all[:, deploy_indices]

    # --- 1. Evaluate Stage 1 Deployed URL Model ---
    print("\n--- 1. Evaluating Stage 1 (URL Model: XGBoost DEPLOY 40 feats) ---")
    url_model = load_xgb(MODEL_DIR / "url_model.json")

    # Latency benchmark
    t0 = time.perf_counter()
    p_te_url = url_model.predict_proba(X_te)[:, 1]
    url_batch_s = time.perf_counter() - t0
    batch_ms_per_url = (url_batch_s / len(X_te)) * 1000

    single_times = []
    sample_X = X_te[:1000]
    for i in range(1000):
        t_s = time.perf_counter()
        url_model.predict_proba(sample_X[i:i+1])
        single_times.append((time.perf_counter() - t_s) * 1000)
    single_url_ms_median = float(np.median(single_times))
    single_url_ms_p95 = float(np.percentile(single_times, 95))

    m_url = compute_metrics(y_te, p_te_url, threshold=0.5)

    # External holdout evaluation
    p_ext_url = url_model.predict_proba(X_ext)[:, 1]
    ext_recall = float((p_ext_url >= 0.5).mean())

    url_metrics = {
        "model": "XGBoost DEPLOY (40 feats)",
        "test_records": int(len(y_te)),
        "accuracy": float(m_url.accuracy),
        "precision": float(m_url.precision),
        "recall": float(m_url.recall),
        "f1": float(m_url.f1),
        "roc_auc": float(m_url.roc_auc),
        "pr_auc": float(m_url.pr_auc),
        "fpr": float(m_url.fpr),
        "fnr": float(m_url.fnr),
        "tn": int(m_url.tn),
        "fp": int(m_url.fp),
        "fn": int(m_url.fn),
        "tp": int(m_url.tp),
        "external_recall": ext_recall,
        "single_url_ms_median": single_url_ms_median,
        "single_url_ms_p95": single_url_ms_p95,
        "batch_ms_per_url": batch_ms_per_url
    }
    print(f"URL Model Test F1: {m_url.f1:.4f} | Recall: {m_url.recall:.4f} | Prec: {m_url.precision:.4f} | ROC-AUC: {m_url.roc_auc:.4f}")
    print(f"External Holdout Recall (2026): {ext_recall:.4f}")

    # --- 2. Evaluate Stage 2 Deployed Page Model ---
    print("\n--- 2. Evaluating Stage 2 (Page Model: Portable LogReg 25 feats) ---")
    page_model = PortableLogReg.from_json(MODEL_DIR / "page_model.json")
    
    page_te_mask = (page_df["split"] == "test").values
    page_te_df = page_df[page_te_mask].reset_index(drop=True)
    y_te_page = page_te_df["label"].values
    X_te_page = page_te_df[PAGE_MODEL_FEATURES].values.astype(float)

    t0 = time.perf_counter()
    p_te_page = page_model.predict_proba(X_te_page)[:, 1]
    page_batch_s = time.perf_counter() - t0
    batch_ms_per_page = (page_batch_s / len(X_te_page)) * 1000

    single_page_times = []
    sample_page_X = X_te_page[:1000]
    for i in range(1000):
        t_s = time.perf_counter()
        page_model.predict_proba(sample_page_X[i:i+1])
        single_page_times.append((time.perf_counter() - t_s) * 1000)
    single_page_ms_median = float(np.median(single_page_times))
    single_page_ms_p95 = float(np.percentile(single_page_times, 95))

    m_page = compute_metrics(y_te_page, p_te_page, threshold=0.5)
    page_metrics = {
        "model": "PortableLogReg (25 DOM feats)",
        "test_records": int(len(y_te_page)),
        "accuracy": float(m_page.accuracy),
        "precision": float(m_page.precision),
        "recall": float(m_page.recall),
        "f1": float(m_page.f1),
        "roc_auc": float(m_page.roc_auc),
        "pr_auc": float(m_page.pr_auc),
        "fpr": float(m_page.fpr),
        "fnr": float(m_page.fnr),
        "tn": int(m_page.tn),
        "fp": int(m_page.fp),
        "fn": int(m_page.fn),
        "tp": int(m_page.tp),
        "single_page_ms_median": single_page_ms_median,
        "single_page_ms_p95": single_page_ms_p95,
        "batch_ms_per_page": batch_ms_per_page
    }
    print(f"Page Model Test F1: {m_page.f1:.4f} | Recall: {m_page.recall:.4f} | Prec: {m_page.precision:.4f} | ROC-AUC: {m_page.roc_auc:.4f}")

    # --- 3. Evaluate Hybrid Two-Stage Pipeline ---
    print("\n--- 3. Evaluating Hybrid Two-Stage Pipeline (Tested on 47,048 Test Pages) ---")
    with open(MODEL_DIR / "risk_config.json") as rf:
        r_cfg = json.load(rf)
    alpha = float(r_cfg.get("URL_WEIGHT", 0.40))
    tau = float(r_cfg.get("ESCALATION_THRESHOLD", 0.03))

    # Match page URLs with their URL model probabilities
    # Extract URL probabilities for the 47,048 test pages
    url_to_idx = {u: i for i, u in enumerate(df[te_mask]["url"])}
    page_url_indices = [url_to_idx[u] for u in page_te_df["url"]]
    p_sub_url = p_te_url[page_url_indices]

    # Two-stage decision logic:
    # If p_url >= tau: escalate to Stage 2 -> score = 100 * ((1 - alpha) * p_page + alpha * p_url)
    # Else: score = 100 * p_url
    escalate = p_sub_url >= tau
    escalation_rate = float(escalate.mean())
    escalation_count = int(escalate.sum())

    fused_scores = np.zeros_like(p_sub_url)
    fused_scores[escalate] = 100.0 * ((1.0 - alpha) * p_te_page[escalate] + alpha * p_sub_url[escalate])
    fused_scores[~escalate] = 100.0 * p_sub_url[~escalate]

    # Verdict mapping (40/70 tiers or 50 threshold for binary comparison)
    # In pipeline evaluation, threshold is score >= 50.0 (or normalized probability >= 0.50)
    p_fused = fused_scores / 100.0
    m_pipe = compute_metrics(y_te_page, p_fused, threshold=0.50)

    pipe_metrics = {
        "model": f"Two-Stage Hybrid (alpha={alpha}, tau={tau})",
        "test_records": int(len(y_te_page)),
        "escalation_threshold_tau": tau,
        "fusion_weight_alpha": alpha,
        "escalation_count": escalation_count,
        "escalation_rate": escalation_rate,
        "accuracy": float(m_pipe.accuracy),
        "precision": float(m_pipe.precision),
        "recall": float(m_pipe.recall),
        "f1": float(m_pipe.f1),
        "roc_auc": float(m_pipe.roc_auc),
        "pr_auc": float(m_pipe.pr_auc),
        "fpr": float(m_pipe.fpr),
        "fnr": float(m_pipe.fnr),
        "tn": int(m_pipe.tn),
        "fp": int(m_pipe.fp),
        "fn": int(m_pipe.fn),
        "tp": int(m_pipe.tp)
    }
    print(f"Hybrid Pipeline F1: {m_pipe.f1:.4f} | Recall: {m_pipe.recall:.4f} | Prec: {m_pipe.precision:.4f} | ROC-AUC: {m_pipe.roc_auc:.4f}")
    print(f"Stage 2 Escalation Rate: {escalation_rate*100:.2f}% ({escalation_count} / {len(y_te_page)})")

    # Save summary
    results_summary = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "stage1_url_model": url_metrics,
        "stage2_page_model": page_metrics,
        "hybrid_pipeline": pipe_metrics
    }
    with open(OUT_DIR / "baseline_metrics.json", "w") as jf:
        json.dump(results_summary, jf, indent=2)

    pd.DataFrame([url_metrics, page_metrics, pipe_metrics]).to_csv(OUT_DIR / "baseline_metrics.csv", index=False)
    
    # Save Confusion Matrices
    pd.DataFrame(confusion_matrix(y_te, (p_te_url >= 0.5).astype(int)),
                 index=["True 0", "True 1"], columns=["Pred 0", "Pred 1"]).to_csv(OUT_DIR / "baseline_url_cm.csv")
    pd.DataFrame(confusion_matrix(y_te_page, (p_te_page >= 0.5).astype(int)),
                 index=["True 0", "True 1"], columns=["Pred 0", "Pred 1"]).to_csv(OUT_DIR / "baseline_page_cm.csv")
    pd.DataFrame(confusion_matrix(y_te_page, (p_fused >= 0.5).astype(int)),
                 index=["True 0", "True 1"], columns=["Pred 0", "Pred 1"]).to_csv(OUT_DIR / "baseline_pipeline_cm.csv")

    print(f"\nAll baseline results saved to {OUT_DIR}")


if __name__ == "__main__":
    main()
