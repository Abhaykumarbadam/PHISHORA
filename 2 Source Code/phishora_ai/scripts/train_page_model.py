"""Stage 2: learn the weight of each piece of page evidence.

The PhiUSIIL dataset records, for every URL, page-level observations that the
Phishora investigator also collects (password field, external form action,
iframes, redirects, links ...).  A logistic-regression model on these 27
features gives an interpretable weight per indicator; an XGBoost model is
trained for comparison only.
"""
from __future__ import annotations

import time

import numpy as np
import pandas as pd
from sklearn.metrics import f1_score

from common import write_json, RESULTS_DIR
from phishora.config import MODEL_DIR, PROCESSED_DIR
from phishora.investigator import PAGE_FEATURE_DESCRIPTIONS, PAGE_MODEL_FEATURES as PAGE_FEATURE_NAMES
from phishora.models import compute_metrics, make_model, save


def main():
    pg = pd.read_csv(PROCESSED_DIR / "phiusiil_pages.csv.gz")
    X = pg[PAGE_FEATURE_NAMES].values.astype(float)
    y = pg["label"].values
    tr, va, te = (pg["split"] == s for s in ("train", "val", "test"))
    out = {}

    best = (None, -1, None)
    for C in (0.01, 0.1, 1.0, 10.0):
        m = make_model("logreg", C=C).fit(X[tr], y[tr])
        f1v = f1_score(y[va], m.predict(X[va]))
        print(f"page LR C={C}: val F1={f1v:.4f}")
        if f1v > best[1]:
            best = (m, f1v, C)
    lr, f1v, C = best
    t0 = time.perf_counter()
    p = lr.predict_proba(X[te])[:, 1]
    out["page_lr"] = {"C": C, "val_f1": f1v, **compute_metrics(y[te], p).as_dict(),
                      "batch_ms_per_page": (time.perf_counter() - t0) / te.sum() * 1000}

    xgbm = make_model("xgb", n_estimators=300, max_depth=6).fit(X[tr], y[tr])
    px = xgbm.predict_proba(X[te])[:, 1]
    out["page_xgb"] = {"val_f1": f1_score(y[va], xgbm.predict(X[va])), **compute_metrics(y[te], px).as_dict()}

    coef = lr.named_steps["clf"].coef_.ravel()
    ctab = pd.DataFrame({"feature": PAGE_FEATURE_NAMES,
                         "description": [PAGE_FEATURE_DESCRIPTIONS[f] for f in PAGE_FEATURE_NAMES],
                         "coefficient": coef,
                         "mean_legit": pg.loc[pg.label == 0, PAGE_FEATURE_NAMES].mean().values,
                         "mean_phish": pg.loc[pg.label == 1, PAGE_FEATURE_NAMES].mean().values})
    ctab.sort_values("coefficient", key=np.abs, ascending=False).to_csv(RESULTS_DIR / "page_model_coefficients.csv", index=False)
    save({"model": lr, "name": "page_lr", "features": PAGE_FEATURE_NAMES, "C": C}, MODEL_DIR / "page_model.joblib")
    write_json(out, "stage2_page_model.json")
    print(out)


if __name__ == "__main__":
    main()
