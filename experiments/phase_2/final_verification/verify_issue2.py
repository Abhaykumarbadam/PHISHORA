"""Independent Verification of Issue 2: Page Model Selection & Metrics.

Strictly read-only evaluation: loads existing page models and evaluates on the
persisted canonical test split of phiusiil_pages.csv.gz (47,048 pages).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT / "2 Source Code" / "phishora_ai"))

import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, average_precision_score,
                             brier_score_loss, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score)

from phishora.investigator import PAGE_MODEL_FEATURES
from phishora.models import compute_metrics
from phishora.portable import PortableLogReg, load_xgb

DATA_DIR = ROOT / "3 Dataset" / "processed"
FINAL_DIR = ROOT / "experiments" / "phase_2" / "final_models"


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
    print("=" * 70)
    print("ISSUE 2 INDEPENDENT VERIFICATION")
    print("=" * 70)

    # Load canonical page dataset
    pg_df = pd.read_csv(DATA_DIR / "phiusiil_pages.csv.gz")
    test_mask = (pg_df["split"] == "test").values
    test_df = pg_df[test_mask].reset_index(drop=True)

    y_test = test_df["label"].values
    X_test = test_df[PAGE_MODEL_FEATURES].values.astype(float)

    print(f"Canonical Test Page Count: {len(y_test)} records")
    print(f"Active Features Used: {len(PAGE_MODEL_FEATURES)} features")

    # 1. Evaluate PortableLogReg (page_model.json)
    m_lr = PortableLogReg.from_json(FINAL_DIR / "page_model.json")
    p_lr = m_lr.predict_proba(X_test)[:, 1]
    met_lr = compute_metrics(y_test, p_lr, threshold=0.50)
    brier_lr = brier_score_loss(y_test, p_lr)
    ece_lr = expected_calibration_error(y_test, p_lr)
    cm_lr = confusion_matrix(y_test, (p_lr >= 0.50).astype(int))

    # 2. Evaluate XGBoost (page_model_xgb.json)
    m_xgb = load_xgb(FINAL_DIR / "page_model_xgb.json")
    p_xgb = m_xgb.predict_proba(X_test)[:, 1]
    met_xgb = compute_metrics(y_test, p_xgb, threshold=0.50)
    brier_xgb = brier_score_loss(y_test, p_xgb)
    ece_xgb = expected_calibration_error(y_test, p_xgb)
    cm_xgb = confusion_matrix(y_test, (p_xgb >= 0.50).astype(int))

    # Compare
    print("\n--- CONFUSION MATRICES (Canonical Test Split: 47,048 Pages) ---")
    print("Logistic Regression (C=5.0):")
    print(f"  TN={cm_lr[0,0]}, FP={cm_lr[0,1]} (FPR={met_lr.fpr:.4f})")
    print(f"  FN={cm_lr[1,0]}, TP={cm_lr[1,1]} (FNR={met_lr.fnr:.4f})")

    print("\nXGBoost Page Model:")
    print(f"  TN={cm_xgb[0,0]}, FP={cm_xgb[0,1]} (FPR={met_xgb.fpr:.4f})")
    print(f"  FN={cm_xgb[1,0]}, TP={cm_xgb[1,1]} (FNR={met_xgb.fnr:.4f})")

    fp_reduction = cm_lr[0,1] - cm_xgb[0,1]
    fp_reduction_pct = (fp_reduction / cm_lr[0,1]) * 100.0
    print(f"\nFalse Positive Reduction: from {cm_lr[0,1]} down to {cm_xgb[0,1]} (-{fp_reduction} false positives, -{fp_reduction_pct:.2f}%)")

    metrics_comp = {
        "metric": [
            "Accuracy", "Precision", "Recall", "F1 Score", "ROC-AUC", "PR-AUC",
            "FPR", "FNR", "False Positives (count)", "False Negatives (count)",
            "Brier Score", "ECE"
        ],
        "PortableLogReg (page_model.json)": [
            float(met_lr.accuracy), float(met_lr.precision), float(met_lr.recall),
            float(met_lr.f1), float(met_lr.roc_auc), float(met_lr.pr_auc),
            float(met_lr.fpr), float(met_lr.fnr), int(cm_lr[0,1]), int(cm_lr[1,0]),
            float(brier_lr), float(ece_lr)
        ],
        "XGBoost Page Model (page_model_xgb.json)": [
            float(met_xgb.accuracy), float(met_xgb.precision), float(met_xgb.recall),
            float(met_xgb.f1), float(met_xgb.roc_auc), float(met_xgb.pr_auc),
            float(met_xgb.fpr), float(met_xgb.fnr), int(cm_xgb[0,1]), int(cm_xgb[1,0]),
            float(brier_xgb), float(ece_xgb)
        ]
    }
    df_metrics = pd.DataFrame(metrics_comp)
    print("\n--- SIDE-BY-SIDE PAGE MODEL VERIFICATION ---")
    print(df_metrics.to_string(index=False))

    out_path = ROOT / "experiments" / "phase_2" / "final_verification" / "issue2_page_verification.json"
    with open(out_path, "w") as f:
        json.dump(metrics_comp, f, indent=2)
    print(f"\nSaved Issue 2 verification to {out_path}")


if __name__ == "__main__":
    main()
