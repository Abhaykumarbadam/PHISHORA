"""Independent Verification of Issue 4: Hybrid Pipeline Configurations & Escalation.

Strictly read-only evaluation: evaluates the 4 hybrid pipeline configurations
on the canonical Validation set (23,676 pages) and canonical Test set (47,048 pages).
Computes exact confusion matrices, escalation counts, missed phishing cases before
escalation, and legitimate cases escalated.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT / "2 Source Code" / "phishora_ai"))

import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix

from phishora.features import DEPLOY_FEATURE_NAMES
from phishora.investigator import PAGE_MODEL_FEATURES
from phishora.models import compute_metrics
from phishora.portable import PortableLogReg, load_xgb

DATA_DIR = ROOT / "3 Dataset" / "processed"
FINAL_DIR = ROOT / "experiments" / "phase_2" / "final_models"
CACHE_PATH = ROOT / "experiments" / "phase_2" / "url_features_cache.npz"


def evaluate_pipeline_config(p_url, p_page, y_true, tau, alpha, name):
    # Gating decision
    escalate = p_url >= tau
    esc_count = int(escalate.sum())
    esc_rate = float(escalate.mean())

    # Deconstruct escalation by ground truth label
    # Phishing missed before escalation: label == 1 and NOT escalated (p_url < tau)
    phish_missed_before_esc = int(((y_true == 1) & (~escalate)).sum())
    # Phishing escalated: label == 1 and escalated (p_url >= tau)
    phish_escalated = int(((y_true == 1) & escalate).sum())
    # Legitimate escalated: label == 0 and escalated (p_url >= tau)
    legit_escalated = int(((y_true == 0) & escalate).sum())
    # Legitimate filtered early: label == 0 and NOT escalated (p_url < tau)
    legit_filtered_early = int(((y_true == 0) & (~escalate)).sum())

    # Fused prediction score (0-1 probability scale)
    p_fused = np.copy(p_url)
    p_fused[escalate] = (1.0 - alpha) * p_page[escalate] + alpha * p_url[escalate]

    # Metrics at decision threshold 0.50
    m = compute_metrics(y_true, p_fused, threshold=0.50)
    cm = confusion_matrix(y_true, (p_fused >= 0.50).astype(int))

    return {
        "configuration": name,
        "tau": tau,
        "alpha": alpha,
        "n_samples": len(y_true),
        "escalation_count": esc_count,
        "escalation_rate": esc_rate,
        "legit_escalated (FP early stage)": legit_escalated,
        "legit_filtered_early (TN early stage)": legit_filtered_early,
        "phish_escalated (TP early stage)": phish_escalated,
        "phish_missed_before_esc (FN early stage)": phish_missed_before_esc,
        "accuracy": float(m.accuracy),
        "precision": float(m.precision),
        "recall": float(m.recall),
        "f1": float(m.f1),
        "roc_auc": float(m.roc_auc),
        "fpr": float(m.fpr),
        "fnr": float(m.fnr),
        "tn": int(cm[0, 0]),
        "fp": int(cm[0, 1]),
        "fn": int(cm[1, 0]),
        "tp": int(cm[1, 1])
    }


def main():
    print("=" * 70)
    print("ISSUE 4 INDEPENDENT VERIFICATION: HYBRID PIPELINE")
    print("=" * 70)

    # Load canonical datasets
    df_url = pd.read_csv(DATA_DIR / "urls.csv.gz")
    df_page = pd.read_csv(DATA_DIR / "phiusiil_pages.csv.gz")

    z = np.load(CACHE_PATH, allow_pickle=False)
    feature_names = list(z["names"])
    dep_idx = [feature_names.index(f) for f in DEPLOY_FEATURE_NAMES]
    X_deploy = z["X"][:, dep_idx]

    # Map URLs to row indices
    url_to_idx = {u: i for i, u in enumerate(df_url["url"])}

    # Models
    url_m = load_xgb(FINAL_DIR / "url_model.json")
    page_m_lr = PortableLogReg.from_json(FINAL_DIR / "page_model.json")
    page_m_xgb = load_xgb(FINAL_DIR / "page_model_xgb.json")

    # Predict URL probabilities for all URLs
    p_url_all = url_m.predict_proba(X_deploy)[:, 1]

    # Predict Page probabilities for all pages
    X_page_all = df_page[PAGE_MODEL_FEATURES].values.astype(float)
    p_page_lr_all = page_m_lr.predict_proba(X_page_all)[:, 1]
    p_page_xgb_all = page_m_xgb.predict_proba(X_page_all)[:, 1]

    # Split masks
    val_mask = (df_page["split"] == "val").values
    test_mask = (df_page["split"] == "test").values

    # Validation subsets
    df_val = df_page[val_mask].reset_index(drop=True)
    y_val = df_val["label"].values
    val_url_idx = [url_to_idx[u] for u in df_val["url"]]
    p_url_val = p_url_all[val_url_idx]
    p_page_lr_val = p_page_lr_all[val_mask]
    p_page_xgb_val = p_page_xgb_all[val_mask]

    # Test subsets
    df_test = df_page[test_mask].reset_index(drop=True)
    y_test = df_test["label"].values
    test_url_idx = [url_to_idx[u] for u in df_test["url"]]
    p_url_test = p_url_all[test_url_idx]
    p_page_lr_test = p_page_lr_all[test_mask]
    p_page_xgb_test = p_page_xgb_all[test_mask]

    print(f"Validation Records: {len(y_val)} | Test Records: {len(y_test)}")

    # Configurations to evaluate on TEST set
    configs_test = [
        ("Historical Baseline (tau=0.03, alpha=0.40, LogReg)", p_page_lr_test, 0.03, 0.40),
        ("Balanced Default (tau=0.05, alpha=0.40, LogReg)", p_page_lr_test, 0.05, 0.40),
        ("High-Precision (tau=0.03, alpha=0.40, XGBoost Page)", p_page_xgb_test, 0.03, 0.40),
        ("High-Throughput (tau=0.15, alpha=0.40, LogReg)", p_page_lr_test, 0.15, 0.40),
    ]

    results_test = []
    for name, p_pg, tau, alpha in configs_test:
        r = evaluate_pipeline_config(p_url_test, p_pg, y_test, tau, alpha, name)
        results_test.append(r)

    df_res_test = pd.DataFrame(results_test)
    print("\n--- TEST SET HYBRID PIPELINE VERIFICATION (47,048 Canonical Test Pages) ---")
    cols_show = [
        "configuration", "tau", "escalation_count", "escalation_rate",
        "phish_missed_before_esc (FN early stage)", "legit_escalated (FP early stage)",
        "accuracy", "precision", "recall", "f1", "fpr", "tn", "fp", "fn", "tp"
    ]
    print(df_res_test[cols_show].to_string(index=False))

    # Also evaluate on VALIDATION set to confirm test set was NOT used for parameter selection
    results_val = []
    configs_val = [
        ("Val Baseline (tau=0.03, alpha=0.40, LogReg)", p_page_lr_val, 0.03, 0.40),
        ("Val Balanced (tau=0.05, alpha=0.40, LogReg)", p_page_lr_val, 0.05, 0.40),
        ("Val High-Precision (tau=0.03, alpha=0.40, XGBoost Page)", p_page_xgb_val, 0.03, 0.40),
        ("Val High-Throughput (tau=0.15, alpha=0.40, LogReg)", p_page_lr_val, 0.15, 0.40),
    ]
    for name, p_pg, tau, alpha in configs_val:
        results_val.append(evaluate_pipeline_config(p_url_val, p_pg, y_val, tau, alpha, name))
    df_res_val = pd.DataFrame(results_val)
    print("\n--- VALIDATION SET HYBRID PIPELINE VERIFICATION (23,676 Validation Pages) ---")
    print(df_res_val[cols_show].to_string(index=False))

    out_file = ROOT / "experiments" / "phase_2" / "final_verification" / "issue4_hybrid_verification.json"
    with open(out_file, "w") as f:
        json.dump({"test": results_test, "val": results_val}, f, indent=2)
    print(f"\nSaved Issue 4 verification to {out_file}")


if __name__ == "__main__":
    main()
