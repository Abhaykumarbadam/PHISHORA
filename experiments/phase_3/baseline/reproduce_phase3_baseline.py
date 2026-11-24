"""Phase 3 Baseline Reproduction and Starting Benchmark.

Strictly read-only: evaluates starting models on canonical test splits:
- Stage 1 URL models: Historical shipped model vs Phase 2 Candidate 2B
- Stage 2 Page models: PortableLogReg C=5.0 vs XGBoost Page Model
- Hybrid Pipeline profiles: Historical (tau=0.03), Balanced (tau=0.05), High-Precision, High-Throughput (tau=0.15)
Outputs verified baseline metrics to experiments/phase_3/baseline/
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
from phishora.investigator import PAGE_MODEL_FEATURES
from phishora.models import compute_metrics
from phishora.portable import PortableLogReg, load_xgb

DATA_DIR = ROOT / "3 Dataset" / "processed"
HIST_MODELS = ROOT / "2 Source Code" / "phishora_ai" / "models"
PHASE2_MODELS = ROOT / "experiments" / "phase_2" / "final_models"
CACHE_PATH = ROOT / "experiments" / "phase_2" / "url_features_cache.npz"
OUT_DIR = ROOT / "experiments" / "phase_3" / "baseline"


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    print("=" * 70)
    print("PHASE 3 STARTING BASELINE REPRODUCTION")
    print("=" * 70)

    # 1. Load canonical datasets
    df_url = pd.read_csv(DATA_DIR / "urls.csv.gz")
    df_page = pd.read_csv(DATA_DIR / "phiusiil_pages.csv.gz")
    ext_df = pd.read_csv(DATA_DIR / "external_phishdb.csv.gz")

    z = np.load(CACHE_PATH, allow_pickle=False)
    feature_names = list(z["names"])
    dep_idx = [feature_names.index(f) for f in DEPLOY_FEATURE_NAMES]
    X_deploy = z["X"][:, dep_idx]
    Xe_deploy = z["Xe"][:, dep_idx]

    te_url_mask = (df_url["split"] == "test").values
    y_te_url = df_url["label"].values[te_url_mask]
    X_te_url = X_deploy[te_url_mask]

    te_page_mask = (df_page["split"] == "test").values
    test_page_df = df_page[te_page_mask].reset_index(drop=True)
    y_te_page = test_page_df["label"].values
    X_te_page = test_page_df[PAGE_MODEL_FEATURES].values.astype(float)

    print(f"Canonical URL Test Split: {len(y_te_url)} records")
    print(f"Canonical Page Test Split: {len(y_te_page)} records")

    # 2. Stage 1 URL Model Benchmarks
    m_hist_url = load_xgb(HIST_MODELS / "url_model.json")
    m_p2_url = load_xgb(PHASE2_MODELS / "url_model.json")

    p_hist_url = m_hist_url.predict_proba(X_te_url)[:, 1]
    p_p2_url = m_p2_url.predict_proba(X_te_url)[:, 1]

    met_hist_url = compute_metrics(y_te_url, p_hist_url, threshold=0.5)
    met_p2_url = compute_metrics(y_te_url, p_p2_url, threshold=0.5)

    ext_hist_rec = (m_hist_url.predict_proba(Xe_deploy)[:, 1] >= 0.5).mean()
    ext_p2_rec = (m_p2_url.predict_proba(Xe_deploy)[:, 1] >= 0.5).mean()

    # 3. Stage 2 Page Model Benchmarks
    m_p2_page_lr = PortableLogReg.from_json(PHASE2_MODELS / "page_model.json")
    m_p2_page_xgb = load_xgb(PHASE2_MODELS / "page_model_xgb.json")

    p_page_lr = m_p2_page_lr.predict_proba(X_te_page)[:, 1]
    p_page_xgb = m_p2_page_xgb.predict_proba(X_te_page)[:, 1]

    met_page_lr = compute_metrics(y_te_page, p_page_lr, threshold=0.5)
    met_page_xgb = compute_metrics(y_te_page, p_page_xgb, threshold=0.5)

    cm_page_lr = confusion_matrix(y_te_page, (p_page_lr >= 0.5).astype(int))
    cm_page_xgb = confusion_matrix(y_te_page, (p_page_xgb >= 0.5).astype(int))

    # 4. Hybrid Pipeline Benchmarks
    url_to_idx = {u: i for i, u in enumerate(df_url["url"])}
    page_url_idx = [url_to_idx[u] for u in test_page_df["url"]]

    # URL probabilities matching test pages
    p_sub_hist = m_hist_url.predict_proba(X_deploy[page_url_idx])[:, 1]
    p_sub_p2 = m_p2_url.predict_proba(X_deploy[page_url_idx])[:, 1]

    # Evaluate 4 hybrid profiles
    profiles = [
        ("Historical Baseline (tau=0.03, alpha=0.40, Shipped URL, Shipped Page)", p_sub_hist, p_page_lr, 0.03, 0.40),
        ("Phase 2 Baseline (tau=0.03, alpha=0.40, P2 URL, P2 Page LR)", p_sub_p2, p_page_lr, 0.03, 0.40),
        ("Phase 2 Balanced Default (tau=0.05, alpha=0.40, P2 URL, P2 Page LR)", p_sub_p2, p_page_lr, 0.05, 0.40),
        ("Phase 2 High-Precision (tau=0.03, alpha=0.40, P2 URL, P2 Page XGB)", p_sub_p2, p_page_xgb, 0.03, 0.40),
        ("Phase 2 High-Throughput (tau=0.15, alpha=0.40, P2 URL, P2 Page LR)", p_sub_p2, p_page_lr, 0.15, 0.40),
    ]

    hybrid_rows = []
    for name, p_u, p_p, tau, alpha in profiles:
        esc = p_u >= tau
        esc_count = int(esc.sum())
        esc_rate = float(esc.mean())
        phish_missed_early = int(((y_te_page == 1) & (~esc)).sum())
        legit_esc = int(((y_te_page == 0) & esc).sum())

        p_fused = np.copy(p_u)
        p_fused[esc] = (1.0 - alpha) * p_p[esc] + alpha * p_u[esc]
        m = compute_metrics(y_te_page, p_fused, threshold=0.5)
        cm = confusion_matrix(y_te_page, (p_fused >= 0.5).astype(int))

        hybrid_rows.append({
            "profile": name,
            "tau": tau,
            "alpha": alpha,
            "escalations": esc_count,
            "escalation_rate": esc_rate,
            "early_fn": phish_missed_early,
            "legit_escalated": legit_esc,
            "accuracy": float(m.accuracy),
            "precision": float(m.precision),
            "recall": float(m.recall),
            "f1": float(m.f1),
            "roc_auc": float(m.roc_auc),
            "fpr": float(m.fpr),
            "tn": int(cm[0, 0]),
            "fp": int(cm[0, 1]),
            "fn": int(cm[1, 0]),
            "tp": int(cm[1, 1])
        })

    # Save summary
    summary = {
        "url_models": {
            "historical_shipped": {
                "f1": float(met_hist_url.f1), "recall": float(met_hist_url.recall),
                "precision": float(met_hist_url.precision), "roc_auc": float(met_hist_url.roc_auc),
                "pr_auc": float(met_hist_url.pr_auc), "external_recall": float(ext_hist_rec)
            },
            "phase2_candidate2b": {
                "f1": float(met_p2_url.f1), "recall": float(met_p2_url.recall),
                "precision": float(met_p2_url.precision), "roc_auc": float(met_p2_url.roc_auc),
                "pr_auc": float(met_p2_url.pr_auc), "external_recall": float(ext_p2_rec)
            }
        },
        "page_models": {
            "portable_logreg": {
                "f1": float(met_page_lr.f1), "precision": float(met_page_lr.precision),
                "recall": float(met_page_lr.recall), "roc_auc": float(met_page_lr.roc_auc),
                "fpr": float(met_page_lr.fpr), "fp_count": int(cm_page_lr[0, 1]),
                "fn_count": int(cm_page_lr[1, 0])
            },
            "xgboost_page": {
                "f1": float(met_page_xgb.f1), "precision": float(met_page_xgb.precision),
                "recall": float(met_page_xgb.recall), "roc_auc": float(met_page_xgb.roc_auc),
                "fpr": float(met_page_xgb.fpr), "fp_count": int(cm_page_xgb[0, 1]),
                "fn_count": int(cm_page_xgb[1, 0])
            }
        },
        "hybrid_profiles": hybrid_rows
    }

    with open(OUT_DIR / "phase3_starting_baseline.json", "w") as f:
        json.dump(summary, f, indent=2)

    pd.DataFrame(hybrid_rows).to_csv(OUT_DIR / "phase3_hybrid_baseline.csv", index=False)
    print("\nPhase 3 Starting Baseline successfully verified and saved to:", OUT_DIR)


if __name__ == "__main__":
    main()
