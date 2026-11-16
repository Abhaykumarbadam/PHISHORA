"""Stage 1: train, tune and compare the five URL classifiers.

For each feature set (FULL = all 42 features, DEPLOY = without is_https/has_www)
and each algorithm, hyper-parameters are chosen on the validation split by F1,
the model is evaluated once on the untouched test split and on the external
2026 phishing hold-out.  The best DEPLOY model is saved as models/url_model.joblib.
"""
from __future__ import annotations

import time

import numpy as np
import pandas as pd

from common import cols, load_url_features, write_json, RESULTS_DIR
from phishora.config import MODEL_DIR
from phishora.features import DEPLOY_FEATURE_NAMES, FEATURE_NAMES, extract_features
from phishora.models import MODEL_LABELS, PARAM_GRIDS, compute_metrics, make_model, save
from sklearn.metrics import f1_score

ORDER = ["logreg", "dtree", "rf", "svm", "xgb"]


def select_model(res: pd.DataFrame) -> str:
    """Model-selection rule: best validation F1 on the DEPLOY feature set; models
    within 0.1 percentage point of the best are treated as tied and the tie is
    broken by the lower single-URL latency (detection time is an objective)."""
    dep = res[res.feature_set == "DEPLOY"]
    tied = dep[dep.val_f1 >= dep.val_f1.max() - 0.001]
    return tied.sort_values("single_url_ms_median").iloc[0]["model"]


def main():
    df, X, Xe, ext = load_url_features()
    y = df["label"].values
    tr, va, te = (df["split"] == s for s in ("train", "val", "test"))
    MODEL_DIR.mkdir(exist_ok=True)
    rows, best_models = [], {}

    for fs_name, names in (("FULL", FEATURE_NAMES), ("DEPLOY", DEPLOY_FEATURE_NAMES)):
        c = cols(names)
        Xtr, Xva, Xte, Xex = X[tr][:, c], X[va][:, c], X[te][:, c], Xe[:, c]
        for m in ORDER:
            best = (None, -1, None, 0)
            for params in PARAM_GRIDS[m]:
                model = make_model(m, **params)
                t0 = time.perf_counter()
                model.fit(Xtr, y[tr])
                fit_s = time.perf_counter() - t0
                f1v = f1_score(y[va], (model.predict_proba(Xva)[:, 1] >= 0.5).astype(int))
                print(f"[{fs_name}] {m:7s} {params} val-F1={f1v:.4f} ({fit_s:.1f}s)", flush=True)
                if f1v > best[1]:
                    best = (model, f1v, params, fit_s)
            model, f1v, params, fit_s = best
            t0 = time.perf_counter()
            p_te = model.predict_proba(Xte)[:, 1]
            batch_ms = (time.perf_counter() - t0) / len(Xte) * 1000
            p_ex = model.predict_proba(Xex)[:, 1]
            met = compute_metrics(y[te], p_te).as_dict()
            # single-URL latency (feature extraction + prediction), median of 200 URLs
            sample = df.loc[te, "url"].sample(200, random_state=1).tolist()
            lat = []
            for u in sample:
                t0 = time.perf_counter()
                f = extract_features(u)
                model.predict_proba(np.array([[f[n] for n in names]], dtype=np.float32))
                lat.append((time.perf_counter() - t0) * 1000)
            per_source = {}
            for src in df.loc[te, "source"].unique():
                msk = (df.loc[te, "source"] == src).values
                sm = compute_metrics(y[te][msk], p_te[msk])
                per_source[src] = {"n": int(msk.sum()), "accuracy": sm.accuracy,
                                   "recall": sm.recall if y[te][msk].max() == 1 else None,
                                   "fpr": sm.fpr if y[te][msk].min() == 0 else None}
            rows.append({"feature_set": fs_name, "model": m, "label": MODEL_LABELS[m], "params": str(params),
                         "val_f1": f1v, **met, "external_recall": float((p_ex >= 0.5).mean()),
                         "train_seconds": fit_s, "batch_ms_per_url": batch_ms,
                         "single_url_ms_median": float(np.median(lat)), "per_source": per_source})
            np.save(RESULTS_DIR / f"proba_test_{fs_name}_{m}.npy", p_te.astype(np.float32))
            np.save(RESULTS_DIR / f"proba_ext_{fs_name}_{m}.npy", p_ex.astype(np.float32))
            best_models[(fs_name, m)] = (model, params)
            print(f"==> [{fs_name}] {m}: test F1={met['f1']:.4f} recall={met['recall']:.4f} "
                  f"FPR={met['fpr']:.4f} ext-recall={(p_ex >= 0.5).mean():.4f}", flush=True)

    res = pd.DataFrame(rows)
    res.drop(columns=["per_source"]).to_csv(RESULTS_DIR / "stage1_results.csv", index=False)
    write_json(rows, "stage1_results.json")

    chosen = select_model(res)
    model, params = best_models[("DEPLOY", chosen)]
    save({"model": model, "name": chosen, "features": DEPLOY_FEATURE_NAMES, "params": params},
         MODEL_DIR / "url_model.joblib")
    full_model, full_params = best_models[("FULL", chosen)]
    save({"model": full_model, "name": chosen, "features": FEATURE_NAMES, "params": full_params},
         MODEL_DIR / "url_model_full.joblib")
    write_json({"chosen_model": chosen, "params": params}, "chosen_model.json")
    print(f"Deployed Stage-1 model: {MODEL_LABELS[chosen]} {params}")


if __name__ == "__main__":
    main()
