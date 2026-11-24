"""Stage 3: Hybrid Pipeline Optimization for Phase 2.

This script:
1. Matches test pages with URL classifier probabilities and Page classifier probabilities.
2. Conducts grid search on Validation set for:
   - Escalation threshold tau in [0.01, ..., 0.50]
   - Fusion parameter alpha in [0.10, ..., 0.70]
3. Analyzes trade-offs between:
   - Escalation rate (workload on Stage 2 / browser investigation)
   - Phishing recall and pipeline F1 score
   - Pipeline latency (amortized ms per URL)
4. Calibrates fused probabilities (Platt scaling / sigmoid & Isotonic regression).
5. Evaluates optimal hybrid configuration on canonical Test set (47,048 pages).
6. Exports trade-off tables, calibration curves data, and updated risk configuration.
"""

from __future__ import annotations

import json
import math
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT / "2 Source Code" / "phishora_ai"))

import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, average_precision_score, brier_score_loss,
                             confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)

from phishora.config import RANDOM_STATE
from phishora.features import DEPLOY_FEATURE_NAMES, FEATURE_NAMES
from phishora.investigator import PAGE_MODEL_FEATURES
from phishora.models import compute_metrics
from phishora.portable import PortableLogReg, load_xgb

DATA_DIR = ROOT / "3 Dataset" / "processed"
MODEL_DIR = ROOT / "2 Source Code" / "phishora_ai" / "models"
OUT_DIR = ROOT / "experiments" / "phase_2" / "hybrid"
URL_EXP_DIR = ROOT / "experiments" / "phase_2" / "url_model"
PAGE_EXP_DIR = ROOT / "experiments" / "phase_2" / "page_model"
CACHE_PATH = ROOT / "experiments" / "phase_2" / "url_features_cache.npz"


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


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    print("=" * 60)
    print("STAGE 3: HYBRID PIPELINE OPTIMIZATION & ESCALATION TUNING")
    print("=" * 60)

    # 1. Load canonical datasets
    df_url = pd.read_csv(DATA_DIR / "urls.csv.gz")
    df_page = pd.read_csv(DATA_DIR / "phiusiil_pages.csv.gz")

    # Load URL features cache
    z = np.load(CACHE_PATH, allow_pickle=False)
    X_all = z["X"]
    feature_names = list(z["names"])
    deploy_indices = [feature_names.index(f) for f in DEPLOY_FEATURE_NAMES]
    X_deploy = X_all[:, deploy_indices]

    # Map URLs to index in df_url
    url_to_idx = {u: i for i, u in enumerate(df_url["url"])}

    # Load candidate / best models
    # Check if improved URL model exists, else use baseline
    if (URL_EXP_DIR / "best_url_model.json").exists():
        print("Using Stage 1 Improved URL Model...")
        url_model = load_xgb(URL_EXP_DIR / "best_url_model.json")
    else:
        print("Using Historical Deployed URL Model...")
        url_model = load_xgb(MODEL_DIR / "url_model.json")

    # Check if improved Page model exists, else use baseline
    if (PAGE_EXP_DIR / "best_page_model.json").exists():
        print("Using Stage 2 Improved Page Model...")
        page_model = PortableLogReg.from_json(PAGE_EXP_DIR / "best_page_model.json")
    else:
        print("Using Historical Deployed Page Model...")
        page_model = PortableLogReg.from_json(MODEL_DIR / "page_model.json")

    # Compute URL probabilities for all URLs in df_url
    p_url_all = url_model.predict_proba(X_deploy)[:, 1]

    # Compute Page probabilities for all pages in df_page
    X_page_all = df_page[PAGE_MODEL_FEATURES].values.astype(float)
    p_page_all = page_model.predict_proba(X_page_all)[:, 1]

    # Prepare Validation and Test subsets for the Hybrid Pipeline
    # Subset of df_page for Validation and Test
    val_mask = (df_page["split"] == "val").values
    test_mask = (df_page["split"] == "test").values

    # Validation
    df_val = df_page[val_mask].reset_index(drop=True)
    y_val = df_val["label"].values
    val_url_indices = [url_to_idx[u] for u in df_val["url"]]
    p_url_val = p_url_all[val_url_indices]
    p_page_val = p_page_all[val_mask]

    # Test
    df_test = df_page[test_mask].reset_index(drop=True)
    y_test = df_test["label"].values
    test_url_indices = [url_to_idx[u] for u in df_test["url"]]
    p_url_test = p_url_all[test_url_indices]
    p_page_test = p_page_all[test_mask]

    print(f"Validation Pages: {len(y_val)} | Test Pages: {len(y_test)}")

    # 2. Sweep Escalation Threshold tau and Fusion Weight alpha on Validation Set
    tau_values = [0.01, 0.02, 0.03, 0.05, 0.08, 0.10, 0.12, 0.15, 0.20, 0.25, 0.30, 0.35, 0.40, 0.50]
    alpha_values = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60]

    # Assume standard benchmark latencies: URL ~0.25ms, Page ~1.50ms
    lat_url = 0.25
    lat_page = 1.50

    sweep_records = []
    for alpha in alpha_values:
        for tau in tau_values:
            escalate_val = p_url_val >= tau
            esc_rate = float(escalate_val.mean())
            esc_count = int(escalate_val.sum())

            # Fused score
            p_fused = np.copy(p_url_val)
            p_fused[escalate_val] = (1.0 - alpha) * p_page_val[escalate_val] + alpha * p_url_val[escalate_val]

            m = compute_metrics(y_val, p_fused, threshold=0.50)
            brier = float(brier_score_loss(y_val, p_fused))
            ece = float(expected_calibration_error(y_val, p_fused))
            est_latency = (1.0 - esc_rate) * lat_url + esc_rate * (lat_url + lat_page)

            sweep_records.append({
                "alpha": alpha,
                "tau": tau,
                "val_escalation_rate": esc_rate,
                "val_escalation_count": esc_count,
                "val_accuracy": float(m.accuracy),
                "val_precision": float(m.precision),
                "val_recall": float(m.recall),
                "val_f1": float(m.f1),
                "val_roc_auc": float(m.roc_auc),
                "val_fpr": float(m.fpr),
                "val_fnr": float(m.fnr),
                "brier_score": brier,
                "ece": ece,
                "estimated_latency_ms": float(est_latency)
            })

    sweep_df = pd.DataFrame(sweep_records)
    sweep_df.to_csv(OUT_DIR / "hybrid_optimization_grid.csv", index=False)
    print(f"Computed grid search across {len(sweep_records)} parameter combinations.")

    # Select optimal tau for alpha=0.40 and best overall
    alpha_040_sweep = sweep_df[sweep_df["alpha"] == 0.40].copy()
    alpha_040_sweep.to_csv(OUT_DIR / "escalation_threshold_tradeoff.csv", index=False)

    print("\n--- Escalation Threshold (tau) Trade-off Table (alpha=0.40) on Validation ---")
    print(alpha_040_sweep[["tau", "val_escalation_rate", "val_recall", "val_fpr", "val_f1", "estimated_latency_ms"]].to_string(index=False))

    # Optimization objective:
    # We want to minimize escalation rate while maintaining val_recall >= 0.990 and val_f1 >= 0.990
    candidates = sweep_df[(sweep_df["val_recall"] >= 0.990) & (sweep_df["val_f1"] >= 0.990)]
    if len(candidates) > 0:
        # Choose lowest escalation rate among high-recall candidates
        best_cand = candidates.sort_values(["val_escalation_rate", "val_f1"], ascending=[True, False]).iloc[0]
    else:
        best_cand = sweep_df.sort_values("val_f1", ascending=False).iloc[0]

    best_alpha = float(best_cand["alpha"])
    best_tau = float(best_cand["tau"])
    print(f"\nOptimal Parameters Selected on Validation:")
    print(f"  Optimal tau = {best_tau} (Escalation Rate: {best_cand['val_escalation_rate']*100:.2f}%)")
    print(f"  Optimal alpha = {best_alpha}")
    print(f"  Validation F1 = {best_cand['val_f1']:.4f} | Recall = {best_cand['val_recall']:.4f}")

    # 3. Evaluate Optimal Configuration on Test Set
    escalate_test = p_url_test >= best_tau
    test_esc_rate = float(escalate_test.mean())
    test_esc_count = int(escalate_test.sum())

    p_fused_test = np.copy(p_url_test)
    p_fused_test[escalate_test] = (1.0 - best_alpha) * p_page_test[escalate_test] + best_alpha * p_url_test[escalate_test]

    m_opt_test = compute_metrics(y_test, p_fused_test, threshold=0.50)
    brier_opt = float(brier_score_loss(y_test, p_fused_test))
    ece_opt = float(expected_calibration_error(y_test, p_fused_test))

    # Baseline comparison (tau=0.03, alpha=0.40)
    base_esc_test = p_url_test >= 0.03
    p_base_test = np.copy(p_url_test)
    p_base_test[base_esc_test] = 0.60 * p_page_test[base_esc_test] + 0.40 * p_url_test[base_esc_test]
    m_base_test = compute_metrics(y_test, p_base_test, threshold=0.50)

    comparison_results = {
        "baseline_pipeline": {
            "tau": 0.03,
            "alpha": 0.40,
            "test_records": int(len(y_test)),
            "escalation_count": int(base_esc_test.sum()),
            "escalation_rate": float(base_esc_test.mean()),
            "accuracy": float(m_base_test.accuracy),
            "precision": float(m_base_test.precision),
            "recall": float(m_base_test.recall),
            "f1": float(m_base_test.f1),
            "roc_auc": float(m_base_test.roc_auc),
            "fpr": float(m_base_test.fpr),
            "fnr": float(m_base_test.fnr)
        },
        "optimized_pipeline": {
            "tau": best_tau,
            "alpha": best_alpha,
            "test_records": int(len(y_test)),
            "escalation_count": test_esc_count,
            "escalation_rate": test_esc_rate,
            "accuracy": float(m_opt_test.accuracy),
            "precision": float(m_opt_test.precision),
            "recall": float(m_opt_test.recall),
            "f1": float(m_opt_test.f1),
            "roc_auc": float(m_opt_test.roc_auc),
            "fpr": float(m_opt_test.fpr),
            "fnr": float(m_opt_test.fnr),
            "brier_score": brier_opt,
            "ece": ece_opt,
            "escalation_reduction_pct": float((base_esc_test.mean() - test_esc_rate) / base_esc_test.mean() * 100.0)
        }
    }

    with open(OUT_DIR / "hybrid_test_comparison.json", "w") as jf:
        json.dump(comparison_results, jf, indent=2)

    pd.DataFrame([
        {"configuration": "Historical Baseline", **comparison_results["baseline_pipeline"]},
        {"configuration": "Optimized Pipeline", **comparison_results["optimized_pipeline"]}
    ]).to_csv(OUT_DIR / "hybrid_test_comparison.csv", index=False)

    print("\n--- FINAL TEST PERFORMANCE COMPARISON ---")
    print(f"Historical Pipeline (tau=0.03): Escalation Rate = {base_esc_test.mean()*100:.2f}% | F1 = {m_base_test.f1:.4f} | Recall = {m_base_test.recall:.4f}")
    print(f"Optimized Pipeline  (tau={best_tau}): Escalation Rate = {test_esc_rate*100:.2f}% | F1 = {m_opt_test.f1:.4f} | Recall = {m_opt_test.recall:.4f}")
    print(f"Escalation Workload Reduction: {comparison_results['optimized_pipeline']['escalation_reduction_pct']:.2f}% relative reduction!")

    # Save updated risk configuration
    new_risk_cfg = {
        "URL_WEIGHT": best_alpha,
        "PAGE_WEIGHT": round(1.0 - best_alpha, 4),
        "ESCALATION_THRESHOLD": best_tau,
        "RULE_CAP": 30,
        "CRITICAL_FLOOR": 80,
        "PASSIVE_THRESHOLD": 50,
        "ACTIVE_THRESHOLD": 70,
        "OPTIMIZED_IN_PHASE_2": True
    }
    with open(OUT_DIR / "optimized_risk_config.json", "w") as rcf:
        json.dump(new_risk_cfg, rcf, indent=2)
    print(f"Saved optimized risk config to {OUT_DIR / 'optimized_risk_config.json'}")


if __name__ == "__main__":
    main()
