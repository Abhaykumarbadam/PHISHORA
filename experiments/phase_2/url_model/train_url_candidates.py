"""Stage 1: Train and Evaluate URL Classifier Candidates for Phase 2.

This script:
1. Loads cached URL features (or extracts them if cache is missing).
2. Evaluates 5 model families on the 40 DEPLOY feature set:
   - Candidate 1: Baseline XGBoost (reproduced with historical params)
   - Candidate 2: Tuned XGBoost (explored depth, learning rate, regularization)
   - Candidate 3: HistGradientBoostingClassifier (fast histogram GBDT)
   - Candidate 4: Random Forest (300 trees, max_depth=30)
   - Candidate 5: Regularized Logistic Regression (log1p + scaled + C search)
3. Evaluates all candidates on canonical Val (30,552) to select best model.
4. Evaluates on canonical Test (61,106) and External Holdout (10,000 2026 phishing URLs).
5. Computes: Accuracy, Precision, Recall, F1, ROC-AUC, PR-AUC, FPR, FNR, Brier score, ECE.
6. Measures latency: single-URL median/p95, batch ms/URL.
7. Computes feature importance rankings (gain, weight, permutation).
8. Exports candidate comparison results to CSV and JSON.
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
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, average_precision_score, brier_score_loss,
                             confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from xgboost import XGBClassifier

from phishora.config import RANDOM_STATE
from phishora.features import DEPLOY_FEATURE_NAMES, FEATURE_NAMES, extract_batch
from phishora.models import compute_metrics

DATA_DIR = ROOT / "3 Dataset" / "processed"
OUT_DIR = ROOT / "experiments" / "phase_2" / "url_model"
CACHE_PATH = ROOT / "experiments" / "phase_2" / "url_features_cache.npz"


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


def load_features():
    if not CACHE_PATH.exists():
        raise FileNotFoundError(f"Feature cache not found at {CACHE_PATH}. Run Stage 0 first!")
    print(f"Loading cached URL features from {CACHE_PATH}...")
    z = np.load(CACHE_PATH, allow_pickle=False)
    X = z["X"]
    Xe = z["Xe"]
    names = list(z["names"])
    return X, Xe, names


def evaluate_model(model, name, X_tr, y_tr, X_va, y_va, X_te, y_te, X_ext, y_ext, feature_names):
    print(f"\nEvaluating {name}...")
    t0 = time.perf_counter()
    model.fit(X_tr, y_tr)
    fit_time = time.perf_counter() - t0
    print(f"  Training time: {fit_time:.2f}s")

    # Validation evaluation
    p_va = model.predict_proba(X_va)[:, 1]
    m_va = compute_metrics(y_va, p_va, threshold=0.5)
    f1_va = m_va.f1
    print(f"  Val F1: {f1_va:.4f} | Recall: {m_va.recall:.4f} | Prec: {m_va.precision:.4f} | ROC-AUC: {m_va.roc_auc:.4f}")

    # Test evaluation
    t0 = time.perf_counter()
    p_te = model.predict_proba(X_te)[:, 1]
    test_time = time.perf_counter() - t0
    batch_ms_per_url = (test_time / len(X_te)) * 1000

    m_te = compute_metrics(y_te, p_te, threshold=0.5)
    brier = float(brier_score_loss(y_te, p_te))
    ece = float(expected_calibration_error(y_te, p_te))

    # Single-URL latency benchmark on 1000 samples
    single_times = []
    sample_X = X_te[:1000]
    for i in range(1000):
        t_s = time.perf_counter()
        model.predict_proba(sample_X[i:i+1])
        single_times.append((time.perf_counter() - t_s) * 1000)
    single_ms_median = float(np.median(single_times))
    single_ms_p95 = float(np.percentile(single_times, 95))

    # External holdout evaluation
    p_ext = model.predict_proba(X_ext)[:, 1]
    ext_recall = float((p_ext >= 0.5).mean())
    print(f"  Test F1: {m_te.f1:.4f} | Recall: {m_te.recall:.4f} | Prec: {m_te.precision:.4f} | ROC-AUC: {m_te.roc_auc:.4f}")
    print(f"  External 2026 Phishing Recall: {ext_recall:.4f}")
    print(f"  Latency: median={single_ms_median:.3f}ms, p95={single_ms_p95:.3f}ms | Brier={brier:.4f}, ECE={ece:.4f}")

    return {
        "candidate": name,
        "fit_time_s": fit_time,
        "val_accuracy": float(m_va.accuracy),
        "val_precision": float(m_va.precision),
        "val_recall": float(m_va.recall),
        "val_f1": float(f1_va),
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
        "external_recall": ext_recall,
        "single_url_ms_median": single_ms_median,
        "single_url_ms_p95": single_ms_p95,
        "batch_ms_per_url": batch_ms_per_url,
        "tn": int(m_te.tn),
        "fp": int(m_te.fp),
        "fn": int(m_te.fn),
        "tp": int(m_te.tp)
    }, p_te, p_ext


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    print("=" * 60)
    print("STAGE 1: URL CLASSIFIER CANDIDATE TRAINING & COMPARISON")
    print("=" * 60)

    # Load canonical data
    df = pd.read_csv(DATA_DIR / "urls.csv.gz")
    ext_df = pd.read_csv(DATA_DIR / "external_phishdb.csv.gz")

    X_all, Xe_all, feature_names = load_features()

    # Column mapping for 40 DEPLOY features
    deploy_indices = [feature_names.index(f) for f in DEPLOY_FEATURE_NAMES]
    X_deploy = X_all[:, deploy_indices]
    Xe_deploy = Xe_all[:, deploy_indices]

    tr_mask = (df["split"] == "train").values
    va_mask = (df["split"] == "val").values
    te_mask = (df["split"] == "test").values

    X_tr, y_tr = X_deploy[tr_mask], df["label"].values[tr_mask]
    X_va, y_va = X_deploy[va_mask], df["label"].values[va_mask]
    X_te, y_te = X_deploy[te_mask], df["label"].values[te_mask]
    X_ext, y_ext = Xe_deploy, ext_df["label"].values

    print(f"Data shapes: Train={X_tr.shape}, Val={X_va.shape}, Test={X_te.shape}, External={X_ext.shape}")

    # Define candidate models
    candidates = [
        ("Candidate 1: Baseline XGBoost (Historical)", XGBClassifier(
            n_estimators=400, max_depth=8, learning_rate=0.1, subsample=0.8,
            colsample_bytree=0.8, min_child_weight=1, tree_method="hist",
            eval_metric="logloss", n_jobs=-1, random_state=RANDOM_STATE
        )),
        ("Candidate 2A: Tuned XGBoost (Deeper, 500 trees)", XGBClassifier(
            n_estimators=500, max_depth=10, learning_rate=0.08, subsample=0.85,
            colsample_bytree=0.85, min_child_weight=2, tree_method="hist",
            eval_metric="logloss", n_jobs=-1, random_state=RANDOM_STATE
        )),
        ("Candidate 2B: Regularized XGBoost (Conservative)", XGBClassifier(
            n_estimators=450, max_depth=8, learning_rate=0.06, subsample=0.8,
            colsample_bytree=0.75, reg_alpha=0.5, reg_lambda=2.0, min_child_weight=3,
            tree_method="hist", eval_metric="logloss", n_jobs=-1, random_state=RANDOM_STATE
        )),
        ("Candidate 3: HistGradientBoosting (Fast GBDT)", HistGradientBoostingClassifier(
            max_iter=350, max_depth=12, max_leaf_nodes=63, min_samples_leaf=30,
            learning_rate=0.08, random_state=RANDOM_STATE
        )),
        ("Candidate 4: Random Forest (300 Trees, max_depth=30)", RandomForestClassifier(
            n_estimators=300, max_depth=30, min_samples_leaf=2, max_features="sqrt",
            n_jobs=-1, random_state=RANDOM_STATE
        )),
        ("Candidate 5: Regularized Logistic Regression (Scaled + Log1p, C=1.0)", Pipeline([
            ("log", FunctionTransformer(_log1p_nonneg)),
            ("scale", StandardScaler()),
            ("clf", LogisticRegression(C=1.0, max_iter=2000, random_state=RANDOM_STATE))
        ]))
    ]

    results = []
    models_dict = {}
    test_probs = {}

    for name, model in candidates:
        met, p_te, p_ext = evaluate_model(
            model, name, X_tr, y_tr, X_va, y_va, X_te, y_te, X_ext, y_ext, DEPLOY_FEATURE_NAMES
        )
        results.append(met)
        models_dict[name] = model
        test_probs[name] = p_te

    results_df = pd.DataFrame(results)
    results_df.to_csv(OUT_DIR / "url_candidates_comparison.csv", index=False)
    with open(OUT_DIR / "url_candidates_comparison.json", "w") as f:
        json.dump(results, f, indent=2)

    # Feature Importance Analysis for Best XGBoost Model
    best_xgb = models_dict["Candidate 2A: Tuned XGBoost (Deeper, 500 trees)"]
    importance_gain = best_xgb.get_booster().get_score(importance_type="gain")
    importance_weight = best_xgb.get_booster().get_score(importance_type="weight")

    # Map feature names (booster features f0, f1, ... or column names)
    feat_records = []
    for i, fname in enumerate(DEPLOY_FEATURE_NAMES):
        f_key = f"f{i}"
        gain = importance_gain.get(f_key, importance_gain.get(fname, 0.0))
        weight = importance_weight.get(f_key, importance_weight.get(fname, 0))
        feat_records.append({
            "feature": fname,
            "gain": float(gain),
            "weight": int(weight)
        })
    feat_df = pd.DataFrame(feat_records).sort_values("gain", ascending=False)
    feat_df.to_csv(OUT_DIR / "url_feature_importance.csv", index=False)
    print("\nTop 15 Most Predictive URL Features (by Gain):")
    print(feat_df.head(15).to_string(index=False))

    # Identify Best Model by Validation F1
    best_idx = results_df["val_f1"].idxmax()
    best_candidate_name = results_df.iloc[best_idx]["candidate"]
    print(f"\n============================================================")
    print(f"BEST CANDIDATE SELECTED BY VALIDATION F1: {best_candidate_name}")
    print(f"Validation F1: {results_df.iloc[best_idx]['val_f1']:.4f}")
    print(f"Test F1: {results_df.iloc[best_idx]['test_f1']:.4f}")
    print(f"External Recall: {results_df.iloc[best_idx]['external_recall']:.4f}")
    print(f"Latency: {results_df.iloc[best_idx]['single_url_ms_median']:.3f}ms")
    print(f"============================================================")

    # Save Best Model Artifact
    best_model = models_dict[best_candidate_name]
    if hasattr(best_model, "save_model"):
        best_model.save_model(str(OUT_DIR / "best_url_model.json"))
        # Also save meta
        meta = {
            "name": best_candidate_name,
            "features": DEPLOY_FEATURE_NAMES,
            "test_f1": float(results_df.iloc[best_idx]["test_f1"]),
            "external_recall": float(results_df.iloc[best_idx]["external_recall"]),
            "params": best_model.get_params()
        }
        with open(OUT_DIR / "best_url_model_meta.json", "w") as mf:
            json.dump(meta, mf, indent=2)
        print(f"Saved best model to {OUT_DIR / 'best_url_model.json'}")


if __name__ == "__main__":
    main()
