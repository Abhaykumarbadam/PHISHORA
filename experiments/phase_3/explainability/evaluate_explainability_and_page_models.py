"""Workstream B: Explainability Implementation & Page Model Benchmark.

This script:
1. Validates TreeSHAP exactness and additivity for XGBoost page model.
2. Compares Linear SHAP (LogReg) vs TreeSHAP (XGBoost) attribution distributions.
3. Evaluates predictive performance on validation (23,676) and test (47,048) partitions.
4. Measures inference latency and explanation generation latency.
5. Saves machine-readable results to experiments/phase_3/explainability/.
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
from scipy.stats import spearmanr
from sklearn.metrics import (accuracy_score, brier_score_loss, f1_score,
                             precision_score, recall_score, roc_auc_score,
                             average_precision_score)

from phishora.explain import (contributions, linear_shap, top_reasons,
                             tree_shap_xgb)
from phishora.investigator import PAGE_MODEL_FEATURES
from phishora.portable import PortableLogReg, load_xgb

DATA_PATH = ROOT / "3 Dataset" / "processed" / "phiusiil_pages.csv.gz"
MODELS_DIR = ROOT / "experiments" / "phase_2" / "final_models"
OUT_DIR = ROOT / "experiments" / "phase_3" / "explainability"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def main():
    print("=== Workstream B: Explainability & Page Model Benchmark ===")
    
    # 1. Load data
    print(f"Loading page dataset: {DATA_PATH}")
    df = pd.read_csv(DATA_PATH)
    print(f"Total rows: {len(df)}")
    
    val_df = df[df["split"] == "val"].copy()
    test_df = df[df["split"] == "test"].copy()
    print(f"Val rows: {len(val_df)}, Test rows: {len(test_df)}")
    
    # Feature matrix (25 active DOM features)
    X_val = val_df[PAGE_MODEL_FEATURES].to_numpy(dtype=np.float32)
    y_val = val_df["label"].to_numpy(dtype=int)
    
    X_test = test_df[PAGE_MODEL_FEATURES].to_numpy(dtype=np.float32)
    y_test = test_df["label"].to_numpy(dtype=int)
    
    # 2. Load models
    logreg_model = PortableLogReg.from_json(MODELS_DIR / "page_model.json")
    xgb_model = load_xgb(MODELS_DIR / "page_model_xgb.json")
    print("Loaded PortableLogReg and PortableXGB models.")
    
    # 3. Additivity & Exactness Check on 1000 test samples
    print("\n--- 1. TreeSHAP Additivity Verification (1,000 samples) ---")
    sub_X = X_test[:1000]
    sub_p = xgb_model.predict_proba(sub_X)[:, 1]
    contribs_raw = tree_shap_xgb(xgb_model, sub_X)  # shape (1000, 26)
    
    max_diff = 0.0
    for i in range(1000):
        margin_sum = float(np.sum(contribs_raw[i]))
        p_from_margin = 1.0 / (1.0 + math.exp(-margin_sum))
        diff = abs(sub_p[i] - p_from_margin)
        if diff > max_diff:
            max_diff = diff
    print(f"Max absolute probability discrepancy from margin sum: {max_diff:.2e}")
    assert max_diff < 1e-4, f"TreeSHAP additivity violated: max_diff = {max_diff}"
    print("TreeSHAP exactness and additivity confirmed!")
    
    # 4. Latency Benchmark
    print("\n--- 2. Latency Benchmarking (1,000 iterations single-sample) ---")
    # Single sample inference latency
    t0 = time.perf_counter()
    for i in range(1000):
        _ = logreg_model.predict_proba(sub_X[i:i+1])
    logreg_inf_us = (time.perf_counter() - t0) * 1000  # us per sample
    
    t0 = time.perf_counter()
    for i in range(1000):
        _ = xgb_model.predict_proba(sub_X[i:i+1])
    xgb_inf_us = (time.perf_counter() - t0) * 1000
    
    # Single sample explanation generation latency
    t0 = time.perf_counter()
    for i in range(1000):
        _ = logreg_model.contributions(sub_X[i:i+1])
    logreg_exp_us = (time.perf_counter() - t0) * 1000
    
    t0 = time.perf_counter()
    for i in range(1000):
        _ = tree_shap_xgb(xgb_model, sub_X[i:i+1])
    xgb_exp_us = (time.perf_counter() - t0) * 1000
    
    print(f"LogReg single inference:    {logreg_inf_us:.2f} us/call ({logreg_inf_us/1000:.3f} ms)")
    print(f"XGBoost single inference:   {xgb_inf_us:.2f} us/call ({xgb_inf_us/1000:.3f} ms)")
    print(f"LogReg Linear SHAP explain: {logreg_exp_us:.2f} us/call ({logreg_exp_us/1000:.3f} ms)")
    print(f"XGBoost TreeSHAP explain:   {xgb_exp_us:.2f} us/call ({xgb_exp_us/1000:.3f} ms)")
    
    # 5. Predictive Performance on Validation and Test
    print("\n--- 3. Predictive Performance Comparison ---")
    results = {}
    
    for split_name, X_split, y_split in [("val", X_val, y_val), ("test", X_test, y_test)]:
        # LogReg
        p_lr = logreg_model.predict_proba(X_split)[:, 1]
        y_pred_lr = (p_lr >= 0.5).astype(int)
        
        # XGBoost
        p_xgb = xgb_model.predict_proba(X_split)[:, 1]
        y_pred_xgb = (p_xgb >= 0.5).astype(int)
        
        metrics = {
            f"{split_name}_logreg": {
                "accuracy": float(accuracy_score(y_split, y_pred_lr)),
                "f1": float(f1_score(y_split, y_pred_lr)),
                "precision": float(precision_score(y_split, y_pred_lr)),
                "recall": float(recall_score(y_split, y_pred_lr)),
                "roc_auc": float(roc_auc_score(y_split, p_lr)),
                "pr_auc": float(average_precision_score(y_split, p_lr)),
                "brier": float(brier_score_loss(y_split, p_lr)),
            },
            f"{split_name}_xgb": {
                "accuracy": float(accuracy_score(y_split, y_pred_xgb)),
                "f1": float(f1_score(y_split, y_pred_xgb)),
                "precision": float(precision_score(y_split, y_pred_xgb)),
                "recall": float(recall_score(y_split, y_pred_xgb)),
                "roc_auc": float(roc_auc_score(y_split, p_xgb)),
                "pr_auc": float(average_precision_score(y_split, p_xgb)),
                "brier": float(brier_score_loss(y_split, p_xgb)),
            }
        }
        results.update(metrics)
        
        print(f"\n[{split_name.upper()} SET RESULTS]")
        print(f"  LogReg  - Acc: {metrics[f'{split_name}_logreg']['accuracy']:.4f}, F1: {metrics[f'{split_name}_logreg']['f1']:.4f}, Recall: {metrics[f'{split_name}_logreg']['recall']:.4f}, ROC-AUC: {metrics[f'{split_name}_logreg']['roc_auc']:.4f}")
        print(f"  XGBoost - Acc: {metrics[f'{split_name}_xgb']['accuracy']:.4f}, F1: {metrics[f'{split_name}_xgb']['f1']:.4f}, Recall: {metrics[f'{split_name}_xgb']['recall']:.4f}, ROC-AUC: {metrics[f'{split_name}_xgb']['roc_auc']:.4f}")
    
    # 6. Feature Attribution Alignment
    print("\n--- 4. Feature Attribution Alignment Analysis ---")
    lr_contribs = logreg_model.contributions(sub_X)          # (1000, 25)
    xgb_contribs = tree_shap_xgb(xgb_model, sub_X)[:, :-1]  # (1000, 25)
    
    rhos = []
    top1_matches = 0
    top3_overlap_counts = []
    
    for i in range(1000):
        r, _ = spearmanr(lr_contribs[i], xgb_contribs[i])
        if not np.isnan(r):
            rhos.append(r)
        # Top 1 match
        top1_lr = np.argmax(np.abs(lr_contribs[i]))
        top1_xgb = np.argmax(np.abs(xgb_contribs[i]))
        if top1_lr == top1_xgb:
            top1_matches += 1
        # Top 3 overlap
        top3_lr = set(np.argsort(-np.abs(lr_contribs[i]))[:3])
        top3_xgb = set(np.argsort(-np.abs(xgb_contribs[i]))[:3])
        top3_overlap_counts.append(len(top3_lr & top3_xgb))
        
    mean_rho = float(np.mean(rhos))
    top1_agreement_pct = float(top1_matches / 1000.0 * 100.0)
    top3_overlap_avg = float(np.mean(top3_overlap_counts))
    
    print(f"Mean Spearman Rank Correlation between LogReg and TreeSHAP: {mean_rho:.4f}")
    print(f"Top-1 Attribution Agreement: {top1_agreement_pct:.2f}%")
    print(f"Average Top-3 Overlap: {top3_overlap_avg:.2f} / 3.00 features")
    
    # Global feature importance ranking (mean absolute contribution)
    global_lr_imp = np.mean(np.abs(lr_contribs), axis=0)
    global_xgb_imp = np.mean(np.abs(xgb_contribs), axis=0)
    
    imp_df = pd.DataFrame({
        "feature": PAGE_MODEL_FEATURES,
        "mean_abs_linear_shap": global_lr_imp,
        "mean_abs_treeshap": global_xgb_imp,
    }).sort_values(by="mean_abs_treeshap", ascending=False)
    
    imp_df.to_csv(OUT_DIR / "page_feature_importance_comparison.csv", index=False)
    print("\nTop 10 features by TreeSHAP importance saved to CSV:")
    print(imp_df.head(10).to_string(index=False))
    
    # Save complete benchmark payload
    payload = {
        "tree_shap_max_additivity_error": float(max_diff),
        "latency_benchmarks_microseconds": {
            "logreg_single_inference_us": float(logreg_inf_us),
            "xgb_single_inference_us": float(xgb_inf_us),
            "logreg_single_explain_us": float(logreg_exp_us),
            "xgb_single_explain_us": float(xgb_exp_us),
        },
        "attribution_alignment": {
            "mean_spearman_rho": float(mean_rho),
            "top1_agreement_pct": float(top1_agreement_pct),
            "average_top3_overlap": float(top3_overlap_avg),
        },
        "predictive_metrics": results,
    }
    with open(OUT_DIR / "explainability_page_benchmark.json", "w") as fh:
        json.dump(payload, fh, indent=2)
    print(f"\nSaved structured results to {OUT_DIR / 'explainability_page_benchmark.json'}")


if __name__ == "__main__":
    main()
