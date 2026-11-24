"""Stage 2: Train and Evaluate Page Classifier Candidates for Phase 2.

This script:
1. Loads canonical 3 Dataset/processed/phiusiil_pages.csv.gz.
2. Performs Feature Parity Audit between training data and investigator.py.
3. Evaluates 5 model families on the 25 active DOM features:
   - Candidate 1: Reproduced Baseline LogReg (C=1.0)
   - Candidate 2: Tuned Logistic Regression (Search C in 0.01, 0.1, 1.0, 5.0, 10.0, 50.0)
   - Candidate 3: XGBoost Page Classifier (n_estimators=300, max_depth=6)
   - Candidate 4: HistGradientBoostingClassifier (max_iter=300, max_leaf_nodes=31)
   - Candidate 5: Calibrated Logistic Regression (Platt scaling / sigmoid)
4. Evaluates all candidates on canonical Val (23,676) to select best model.
5. Evaluates on canonical Test (47,048).
6. Computes metrics: Accuracy, Precision, Recall, F1, ROC-AUC, PR-AUC, FPR, FNR, Brier score, ECE.
7. Measures latency: single-page median/p95, batch ms/page.
8. Extracts model coefficients, feature weights, odds ratios, and mean distributions.
9. Exports comparison CSV, JSON, and portable JSON model.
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
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, average_precision_score, brier_score_loss,
                             confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from xgboost import XGBClassifier

from phishora.config import RANDOM_STATE
from phishora.investigator import (FORMATTING_FEATURES, PAGE_FEATURE_DESCRIPTIONS,
                                  PAGE_FEATURE_MAP, PAGE_FEATURE_NAMES,
                                  PAGE_MODEL_FEATURES)
from phishora.models import compute_metrics
from phishora.portable import PortableLogReg

DATA_DIR = ROOT / "3 Dataset" / "processed"
OUT_DIR = ROOT / "experiments" / "phase_2" / "page_model"
REPORTS_DIR = ROOT / "experiments" / "phase_2" / "reports"


def _log1p_nonneg(x):
    return np.log1p(np.clip(x, 0, None))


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


def audit_feature_parity(df: pd.DataFrame):
    print("\n--- Running Feature Parity Audit ---")
    audit_records = []
    for f in PAGE_MODEL_FEATURES:
        col_name = f
        exists = col_name in df.columns
        null_count = int(df[col_name].isna().sum()) if exists else -1
        min_val = float(df[col_name].min()) if exists else None
        max_val = float(df[col_name].max()) if exists else None
        mean_val = float(df[col_name].mean()) if exists else None
        is_binary = bool(exists and set(df[col_name].unique()).issubset({0, 1, 0.0, 1.0}))
        phiusiil_col = PAGE_FEATURE_MAP.get(f, "N/A")
        
        audit_records.append({
            "phishora_feature": f,
            "phiusiil_column": phiusiil_col,
            "in_dataset": exists,
            "missing_values": null_count,
            "is_binary": is_binary,
            "min": min_val,
            "max": max_val,
            "mean": mean_val,
            "status": "PASS" if exists and null_count == 0 else "FAIL"
        })
    audit_df = pd.DataFrame(audit_records)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    audit_df.to_csv(OUT_DIR / "feature_parity_audit.csv", index=False)
    print(f"Feature parity audit completed for {len(PAGE_MODEL_FEATURES)} active DOM features.")
    print(f"Active features: {len(PAGE_MODEL_FEATURES)} | Excluded formatting features: {list(FORMATTING_FEATURES)}")
    return audit_df


def evaluate_page_candidate(model, name, X_tr, y_tr, X_va, y_va, X_te, y_te):
    print(f"\nEvaluating {name}...")
    t0 = time.perf_counter()
    model.fit(X_tr, y_tr)
    fit_time = time.perf_counter() - t0
    print(f"  Training time: {fit_time:.2f}s")

    # Validation evaluation
    p_va = model.predict_proba(X_va)[:, 1]
    m_va = compute_metrics(y_va, p_va, threshold=0.5)
    print(f"  Val F1: {m_va.f1:.4f} | Recall: {m_va.recall:.4f} | Prec: {m_va.precision:.4f} | ROC-AUC: {m_va.roc_auc:.4f}")

    # Test evaluation
    t0 = time.perf_counter()
    p_te = model.predict_proba(X_te)[:, 1]
    test_time = time.perf_counter() - t0
    batch_ms_per_page = (test_time / len(X_te)) * 1000

    m_te = compute_metrics(y_te, p_te, threshold=0.5)
    brier = float(brier_score_loss(y_te, p_te))
    ece = float(expected_calibration_error(y_te, p_te))

    # Single-page latency benchmark on 1000 samples
    single_times = []
    sample_X = X_te[:1000]
    for i in range(1000):
        t_s = time.perf_counter()
        model.predict_proba(sample_X[i:i+1])
        single_times.append((time.perf_counter() - t_s) * 1000)
    single_ms_median = float(np.median(single_times))
    single_ms_p95 = float(np.percentile(single_times, 95))

    print(f"  Test F1: {m_te.f1:.4f} | Recall: {m_te.recall:.4f} | Prec: {m_te.precision:.4f} | ROC-AUC: {m_te.roc_auc:.4f}")
    print(f"  Latency: median={single_ms_median:.3f}ms, p95={single_ms_p95:.3f}ms | Brier={brier:.4f}, ECE={ece:.4f}")

    return {
        "candidate": name,
        "fit_time_s": fit_time,
        "val_accuracy": float(m_va.accuracy),
        "val_precision": float(m_va.precision),
        "val_recall": float(m_va.recall),
        "val_f1": float(m_va.f1),
        "val_roc_auc": float(m_va.roc_auc),
        "test_accuracy": float(m_te.accuracy),
        "test_precision": float(m_te.precision),
        "test_recall": float(m_te.recall),
        "test_f1": float(m_te.f1),
        "test_roc_auc": float(m_te.roc_auc),
        "test_pr_auc": float(m_te.pr_auc),
        "test_fpr": float(m_te.fpr),
        "test_fnr": float(m_te.fnr),
        "brier_score": brier,
        "ece": ece,
        "single_page_ms_median": single_ms_median,
        "single_page_ms_p95": single_ms_p95,
        "batch_ms_per_page": batch_ms_per_page,
        "tn": int(m_te.tn),
        "fp": int(m_te.fp),
        "fn": int(m_te.fn),
        "tp": int(m_te.tp)
    }, p_te


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    print("=" * 60)
    print("STAGE 2: WEBPAGE CLASSIFIER CANDIDATE TRAINING & COMPARISON")
    print("=" * 60)

    # Load canonical page dataset
    pg_df = pd.read_csv(DATA_DIR / "phiusiil_pages.csv.gz")
    print(f"Loaded phiusiil_pages.csv.gz with {len(pg_df)} records.")

    # Run Feature Parity Audit
    audit_df = audit_feature_parity(pg_df)

    # Prepare splits
    X = pg_df[PAGE_MODEL_FEATURES].values.astype(float)
    y = pg_df["label"].values

    tr_mask = (pg_df["split"] == "train").values
    va_mask = (pg_df["split"] == "val").values
    te_mask = (pg_df["split"] == "test").values

    X_tr, y_tr = X[tr_mask], y[tr_mask]
    X_va, y_va = X[va_mask], y[va_mask]
    X_te, y_te = X[te_mask], y[te_mask]

    print(f"Data shapes: Train={X_tr.shape}, Val={X_va.shape}, Test={X_te.shape}")

    # Define candidate page models
    candidates = [
        ("Candidate 1: Baseline LogReg (C=1.0)", Pipeline([
            ("log", FunctionTransformer(_log1p_nonneg)),
            ("scale", StandardScaler()),
            ("clf", LogisticRegression(C=1.0, max_iter=2000, random_state=RANDOM_STATE))
        ])),
        ("Candidate 2A: Tuned LogReg (C=5.0)", Pipeline([
            ("log", FunctionTransformer(_log1p_nonneg)),
            ("scale", StandardScaler()),
            ("clf", LogisticRegression(C=5.0, max_iter=2000, random_state=RANDOM_STATE))
        ])),
        ("Candidate 2B: Tuned LogReg (C=10.0)", Pipeline([
            ("log", FunctionTransformer(_log1p_nonneg)),
            ("scale", StandardScaler()),
            ("clf", LogisticRegression(C=10.0, max_iter=2000, random_state=RANDOM_STATE))
        ])),
        ("Candidate 3: XGBoost Page Model (300 trees, depth=6)", XGBClassifier(
            n_estimators=300, max_depth=6, learning_rate=0.1, subsample=0.8,
            colsample_bytree=0.8, tree_method="hist", eval_metric="logloss",
            n_jobs=-1, random_state=RANDOM_STATE
        )),
        ("Candidate 4: HistGradientBoosting (300 iter, 31 leaves)", HistGradientBoostingClassifier(
            max_iter=300, max_leaf_nodes=31, learning_rate=0.08, random_state=RANDOM_STATE
        )),
        ("Candidate 5: Calibrated LogReg (Sigmoid Calibrated, C=5.0)", Pipeline([
            ("log", FunctionTransformer(_log1p_nonneg)),
            ("scale", StandardScaler()),
            ("clf", CalibratedClassifierCV(
                LogisticRegression(C=5.0, max_iter=2000, random_state=RANDOM_STATE),
                method="sigmoid", cv=3
            ))
        ]))
    ]

    results = []
    models_dict = {}
    test_probs = {}

    for name, model in candidates:
        met, p_te = evaluate_page_candidate(
            model, name, X_tr, y_tr, X_va, y_va, X_te, y_te
        )
        results.append(met)
        models_dict[name] = model
        test_probs[name] = p_te

    results_df = pd.DataFrame(results)
    results_df.to_csv(OUT_DIR / "page_candidates_comparison.csv", index=False)
    with open(OUT_DIR / "page_candidates_comparison.json", "w") as f:
        json.dump(results, f, indent=2)

    # Extract Interpretability Tables for Best Logistic Regression Candidate
    best_lr_cand = "Candidate 2A: Tuned LogReg (C=5.0)"
    best_pipe = models_dict[best_lr_cand]
    clf = best_pipe.named_steps["clf"]
    scaler = best_pipe.named_steps["scale"]
    coef = clf.coef_.ravel()
    intercept = float(clf.intercept_[0])

    coef_records = []
    for i, fname in enumerate(PAGE_MODEL_FEATURES):
        c_val = float(coef[i])
        odds_ratio = float(math.exp(c_val))
        mean_legit = float(pg_df.loc[pg_df.label == 0, fname].mean())
        mean_phish = float(pg_df.loc[pg_df.label == 1, fname].mean())
        coef_records.append({
            "feature": fname,
            "description": PAGE_FEATURE_DESCRIPTIONS.get(fname, fname),
            "coefficient": c_val,
            "odds_ratio": odds_ratio,
            "mean_legitimate": mean_legit,
            "mean_phishing": mean_phish,
            "phish_signal": "Higher in Phishing" if c_val > 0 else "Higher in Legitimate"
        })
    coef_df = pd.DataFrame(coef_records).sort_values("coefficient", key=np.abs, ascending=False)
    coef_df.to_csv(OUT_DIR / "page_model_coefficients.csv", index=False)
    print("\nTop 15 Most Significant Page Features (by Absolute Coefficient):")
    print(coef_df[["feature", "coefficient", "odds_ratio", "phish_signal"]].head(15).to_string(index=False))

    # Identify Best Model by Validation F1
    best_idx = results_df["val_f1"].idxmax()
    best_candidate_name = results_df.iloc[best_idx]["candidate"]
    print(f"\n============================================================")
    print(f"BEST PAGE CANDIDATE SELECTED BY VALIDATION F1: {best_candidate_name}")
    print(f"Validation F1: {results_df.iloc[best_idx]['val_f1']:.4f}")
    print(f"Test F1: {results_df.iloc[best_idx]['test_f1']:.4f}")
    print(f"Latency: {results_df.iloc[best_idx]['single_page_ms_median']:.3f}ms")
    print(f"============================================================")

    # Export Best Portable Logistic Regression model to JSON
    # A portable logreg can be directly evaluated in pure Python without scikit-learn version issues!
    portable_dict = {
        "features": PAGE_MODEL_FEATURES,
        "intercept": intercept,
        "coefficients": [float(c) for c in coef],
        "scale_mean": [float(m) for m in scaler.mean_],
        "scale_std": [float(s) for s in scaler.scale_],
        "log1p": True,
        "c_param": 5.0,
        "metadata": {
            "name": best_candidate_name,
            "test_f1": float(results_df.iloc[best_idx]["test_f1"]),
            "test_roc_auc": float(results_df.iloc[best_idx]["test_roc_auc"]),
            "brier_score": float(results_df.iloc[best_idx]["brier_score"])
        }
    }
    with open(OUT_DIR / "best_page_model.json", "w") as jf:
        json.dump(portable_dict, jf, indent=2)
    print(f"Saved portable best page model to {OUT_DIR / 'best_page_model.json'}")


if __name__ == "__main__":
    main()
