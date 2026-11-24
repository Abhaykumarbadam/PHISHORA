"""Independent Verification of Issue 1: URL Baseline and Candidate 2B Metrics.

Strictly read-only evaluation: loads existing models and evaluates on the
persisted canonical test split (61,106 URLs) and external holdout (10,000 URLs).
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

from phishora.features import DEPLOY_FEATURE_NAMES
from phishora.models import compute_metrics
from phishora.portable import load_xgb

DATA_DIR = ROOT / "3 Dataset" / "processed"
MODEL_HIST = ROOT / "2 Source Code" / "phishora_ai" / "models" / "url_model.json"
MODEL_FINAL = ROOT / "experiments" / "phase_2" / "final_models" / "url_model.json"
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
    print("=" * 70)
    print("ISSUE 1 INDEPENDENT VERIFICATION")
    print("=" * 70)

    # Load canonical datasets
    df = pd.read_csv(DATA_DIR / "urls.csv.gz")
    ext_df = pd.read_csv(DATA_DIR / "external_phishdb.csv.gz")

    z = np.load(CACHE_PATH, allow_pickle=False)
    feature_names = list(z["names"])
    dep_idx = [feature_names.index(f) for f in DEPLOY_FEATURE_NAMES]

    te_mask = (df["split"] == "test").values
    y_te = df["label"].values[te_mask]
    X_te = z["X"][te_mask][:, dep_idx]

    y_ext = ext_df["label"].values
    X_ext = z["Xe"][:, dep_idx]

    print(f"Canonical Test Split Count: {len(y_te)} records")
    print(f"External Holdout Count: {len(y_ext)} records")

    # 1. Evaluate Historical Shipped Model (url_model.json)
    m_hist = load_xgb(MODEL_HIST)
    p_hist = m_hist.predict_proba(X_te)[:, 1]
    p_hist_ext = m_hist.predict_proba(X_ext)[:, 1]

    met_hist = compute_metrics(y_te, p_hist, threshold=0.50)
    brier_hist = brier_score_loss(y_te, p_hist)
    ece_hist = expected_calibration_error(y_te, p_hist)
    ext_rec_hist = (p_hist_ext >= 0.50).mean()

    # 2. Evaluate Final Phase 2 Model (Candidate 2B)
    m_final = load_xgb(MODEL_FINAL)
    p_final = m_final.predict_proba(X_te)[:, 1]
    p_final_ext = m_final.predict_proba(X_ext)[:, 1]

    met_final = compute_metrics(y_te, p_final, threshold=0.50)
    brier_final = brier_score_loss(y_te, p_final)
    ece_final = expected_calibration_error(y_te, p_final)
    ext_rec_final = (p_final_ext >= 0.50).mean()

    # Comparison summary
    res = {
        "metric": [
            "Accuracy", "Precision", "Recall", "F1 Score", "ROC-AUC", "PR-AUC",
            "FPR", "FNR", "Brier Score", "ECE", "External Recall (2026)"
        ],
        "Historical Shipped Model (300 trees, depth 6)": [
            float(met_hist.accuracy), float(met_hist.precision), float(met_hist.recall),
            float(met_hist.f1), float(met_hist.roc_auc), float(met_hist.pr_auc),
            float(met_hist.fpr), float(met_hist.fnr), float(brier_hist),
            float(ece_hist), float(ext_rec_hist)
        ],
        "Phase 2 Model (Candidate 2B, 450 trees, depth 8)": [
            float(met_final.accuracy), float(met_final.precision), float(met_final.recall),
            float(met_final.f1), float(met_final.roc_auc), float(met_final.pr_auc),
            float(met_final.fpr), float(met_final.fnr), float(brier_final),
            float(ece_final), float(ext_rec_final)
        ]
    }
    comp_df = pd.DataFrame(res)
    comp_df["Diff (Final - Hist)"] = comp_df["Phase 2 Model (Candidate 2B, 450 trees, depth 8)"] - comp_df["Historical Shipped Model (300 trees, depth 6)"]
    print("\n--- SIDE-BY-SIDE VERIFICATION TABLE ---")
    print(comp_df.to_string(index=False))

    out_path = ROOT / "experiments" / "phase_2" / "final_verification" / "issue1_url_verification.json"
    with open(out_path, "w") as f:
        json.dump(res, f, indent=2)
    print(f"\nSaved Issue 1 verification to {out_path}")


if __name__ == "__main__":
    main()
