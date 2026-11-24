"""Workstream C: Hybrid Risk Engine & Operating Profiles Evaluation.

This script:
1. Evaluates 5 operating profiles across Validation (23,676) and Test (47,048) partitions:
   - Profile 1: High-Security Baseline (tau=0.03, alpha=0.40, LogReg Page)
   - Profile 2: Balanced Default (tau=0.05, alpha=0.40, LogReg Page)
   - Profile 3: High-Throughput Proxy (tau=0.15, alpha=0.40, LogReg Page)
   - Profile 4: Advanced High-Precision (tau=0.03, alpha=0.40, XGBoost Page)
   - Profile 5: Advanced Balanced (tau=0.05, alpha=0.40, XGBoost Page)
2. Rigorously distinguishes early gating misses from final pipeline false negatives.
3. Accurately calculates network fetch savings and latency trade-offs.
4. Generates comparison tables and exports to experiments/phase_3/hybrid_optimization/.
"""
from __future__ import annotations

import json
import math
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT / "2 Source Code" / "phishora_ai"))

import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, average_precision_score,
                             brier_score_loss, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score)

from phishora.features import DEPLOY_FEATURE_NAMES
from phishora.investigator import PAGE_MODEL_FEATURES
from phishora.portable import PortableLogReg, load_xgb

DATA_DIR = ROOT / "3 Dataset" / "processed"
OUT_DIR = ROOT / "experiments" / "phase_3" / "hybrid_optimization"
MODELS_DIR = ROOT / "experiments" / "phase_2" / "final_models"
CACHE_PATH = ROOT / "experiments" / "phase_2" / "url_features_cache.npz"

OUT_DIR.mkdir(parents=True, exist_ok=True)


def expected_calibration_error(y_true, y_prob, n_bins=10):
    bin_boundaries = np.linspace(0, 1, n_bins + 1)
    ece = 0.0
    n = len(y_true)
    for i in range(n_bins):
        bin_lower = bin_boundaries[i]
        bin_upper = bin_boundaries[i + 1]
        mask = (y_prob >= bin_lower) & (y_prob < bin_upper) if i < n_bins - 1 else (y_prob >= bin_lower) & (y_prob <= bin_upper)
        bin_size = mask.sum()
        if bin_size > 0:
            bin_acc = y_true[mask].mean()
            bin_conf = y_prob[mask].mean()
            ece += (bin_size / n) * abs(bin_acc - bin_conf)
    return float(ece)


def evaluate_profile(name, tau, alpha, page_model_name, p_url, p_page, y_true):
    n_samples = len(y_true)
    n_pos = int(np.sum(y_true == 1))
    n_neg = int(np.sum(y_true == 0))
    
    # Stage 1 gating
    escalate = p_url >= tau
    esc_count = int(np.sum(escalate))
    esc_rate = float(esc_count / n_samples)
    
    # Early gating misses: true phishing that was NOT escalated
    early_gating_misses = int(np.sum((y_true == 1) & (~escalate)))
    
    # Fusion
    p_fused = np.copy(p_url)
    p_fused[escalate] = (1.0 - alpha) * p_page[escalate] + alpha * p_url[escalate]
    
    y_pred = (p_fused >= 0.50).astype(int)
    
    # Confusion matrix
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    
    # Final false negatives = fn (which includes early gating misses + stage 2 errors)
    stage2_misses = fn - early_gating_misses
    
    acc = float(accuracy_score(y_true, y_pred))
    prec = float(precision_score(y_true, y_pred))
    rec = float(recall_score(y_true, y_pred))
    f1 = float(f1_score(y_true, y_pred))
    roc_auc = float(roc_auc_score(y_true, p_fused))
    pr_auc = float(average_precision_score(y_true, p_fused))
    brier = float(brier_score_loss(y_true, p_fused))
    ece = float(expected_calibration_error(y_true, p_fused))
    
    fpr = float(fp / n_neg) if n_neg > 0 else 0.0
    fnr = float(fn / n_pos) if n_pos > 0 else 0.0
    network_savings_pct = float((1.0 - esc_rate) * 100.0)
    
    return {
        "profile": name,
        "tau": tau,
        "alpha": alpha,
        "page_model": page_model_name,
        "n_samples": n_samples,
        "escalation_count": esc_count,
        "escalation_rate_pct": round(esc_rate * 100, 2),
        "network_savings_pct": round(network_savings_pct, 2),
        "early_gating_misses": early_gating_misses,
        "stage2_misses": stage2_misses,
        "final_false_negatives": int(fn),
        "false_positives": int(fp),
        "true_positives": int(tp),
        "true_negatives": int(tn),
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "roc_auc": round(roc_auc, 4),
        "pr_auc": round(pr_auc, 4),
        "fpr": round(fpr, 4),
        "fnr": round(fnr, 4),
        "brier_score": round(brier, 4),
        "ece": round(ece, 4),
    }


def main():
    print("=== Workstream C: Hybrid Risk Engine & Operating Profiles ===")
    
    # 1. Load data
    df_url = pd.read_csv(DATA_DIR / "urls.csv.gz")
    df_page = pd.read_csv(DATA_DIR / "phiusiil_pages.csv.gz")
    
    print(f"Loaded {len(df_url)} URLs and {len(df_page)} pages.")
    
    # Load URL features cache
    z = np.load(CACHE_PATH, allow_pickle=False)
    X_all = z["X"]
    feature_names = list(z["names"])
    deploy_indices = [feature_names.index(f) for f in DEPLOY_FEATURE_NAMES]
    X_deploy = X_all[:, deploy_indices]
    
    url_to_idx = {u: i for i, u in enumerate(df_url["url"])}
    
    # Load Models
    url_model = load_xgb(MODELS_DIR / "url_model.json")
    logreg_page_model = PortableLogReg.from_json(MODELS_DIR / "page_model.json")
    xgb_page_model = load_xgb(MODELS_DIR / "page_model_xgb.json")
    print("Loaded Stage 1 URL model and both Stage 2 Page models.")
    
    # Precompute URL predictions
    print("Computing URL model predictions across 305k corpus...")
    p_url_all = url_model.predict_proba(X_deploy)[:, 1]
    
    # Precompute Page predictions
    X_page_all = df_page[PAGE_MODEL_FEATURES].to_numpy(dtype=np.float32)
    print("Computing Page model predictions across 234k pages (LogReg & XGB)...")
    p_page_lr_all = logreg_page_model.predict_proba(X_page_all)[:, 1]
    p_page_xgb_all = xgb_page_model.predict_proba(X_page_all)[:, 1]
    
    # Subsets
    val_mask = (df_page["split"] == "val").values
    test_mask = (df_page["split"] == "test").values
    
    # Validation data
    df_val = df_page[val_mask].reset_index(drop=True)
    y_val = df_val["label"].values
    val_url_idx = [url_to_idx[u] for u in df_val["url"]]
    p_url_val = p_url_all[val_url_idx]
    p_page_lr_val = p_page_lr_all[val_mask]
    p_page_xgb_val = p_page_xgb_all[val_mask]
    
    # Test data
    df_test = df_page[test_mask].reset_index(drop=True)
    y_test = df_test["label"].values
    test_url_idx = [url_to_idx[u] for u in df_test["url"]]
    p_url_test = p_url_all[test_url_idx]
    p_page_lr_test = p_page_lr_all[test_mask]
    p_page_xgb_test = p_page_xgb_all[test_mask]
    
    print(f"Validation Pages: {len(y_val)} | Test Pages: {len(y_test)}")
    
    profiles_config = [
        ("Profile 1 (High-Security Baseline)", 0.03, 0.40, "logreg"),
        ("Profile 2 (Balanced Default)", 0.05, 0.40, "logreg"),
        ("Profile 3 (High-Throughput Proxy)", 0.15, 0.40, "logreg"),
        ("Profile 4 (Advanced High-Precision)", 0.03, 0.40, "xgb"),
        ("Profile 5 (Advanced Balanced)", 0.05, 0.40, "xgb"),
    ]
    
    val_records = []
    test_records = []
    
    for name, tau, alpha, page_m in profiles_config:
        # Val
        p_p_val = p_page_xgb_val if page_m == "xgb" else p_page_lr_val
        val_rec = evaluate_profile(name, tau, alpha, page_m, p_url_val, p_p_val, y_val)
        val_records.append(val_rec)
        
        # Test
        p_p_test = p_page_xgb_test if page_m == "xgb" else p_page_lr_test
        test_rec = evaluate_profile(name, tau, alpha, page_m, p_url_test, p_p_test, y_test)
        test_records.append(test_rec)
        
    val_df = pd.DataFrame(val_records)
    test_df = pd.DataFrame(test_records)
    
    val_df.to_csv(OUT_DIR / "hybrid_profiles_validation.csv", index=False)
    test_df.to_csv(OUT_DIR / "hybrid_profiles_test.csv", index=False)
    
    print("\n" + "=" * 80)
    print("VALIDATION SET RESULTS (23,676 pages)")
    print("=" * 80)
    cols = ["profile", "escalation_rate_pct", "network_savings_pct", "early_gating_misses", "final_false_negatives", "false_positives", "precision", "recall", "f1", "roc_auc"]
    print(val_df[cols].to_string(index=False))
    
    print("\n" + "=" * 80)
    print("CANONICAL TEST SET RESULTS (47,048 pages)")
    print("=" * 80)
    print(test_df[cols].to_string(index=False))
    
    # Convert all int/float types to native Python types for json serialization
    def convert_types(obj):
        if isinstance(obj, dict):
            return {k: convert_types(v) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [convert_types(v) for v in obj]
        elif isinstance(obj, (np.integer, int)):
            return int(obj)
        elif isinstance(obj, (np.floating, float)):
            return float(obj)
        return obj

    # Save structured json
    with open(OUT_DIR / "hybrid_profiles_summary.json", "w") as fh:
        json.dump({
            "validation_results": convert_types(val_records),
            "test_results": convert_types(test_records)
        }, fh, indent=2)
    print(f"\nSaved results to {OUT_DIR / 'hybrid_profiles_summary.json'}")


if __name__ == "__main__":
    main()
