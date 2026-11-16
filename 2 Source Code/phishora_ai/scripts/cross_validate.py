"""5-fold domain-grouped stratified cross-validation of the tuned Stage-1 models
(DEPLOY feature set) on the train + validation portion. Reports mean and
standard deviation, demonstrating that the comparison is stable."""
from __future__ import annotations

import ast
import json

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

from common import cols, load_url_features, RESULTS_DIR
from phishora.config import RANDOM_STATE
from phishora.features import DEPLOY_FEATURE_NAMES
from phishora.models import MODEL_LABELS, compute_metrics, make_model


def main():
    df, X, _, _ = load_url_features()
    res = pd.read_csv(RESULTS_DIR / "stage1_results.csv")
    keep = (df["split"] != "test").values
    Xd, y, g = X[keep][:, cols(DEPLOY_FEATURE_NAMES)], df.loc[keep, "label"].values, df.loc[keep, "reg_domain"].values
    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=RANDOM_STATE)
    out = []
    for _, r in res[res.feature_set == "DEPLOY"].iterrows():
        params = ast.literal_eval(r["params"])
        scores = []
        for k, (a, b) in enumerate(cv.split(Xd, y, g)):
            m = make_model(r["model"], **params).fit(Xd[a], y[a])
            met = compute_metrics(y[b], m.predict_proba(Xd[b])[:, 1])
            scores.append([met.accuracy, met.precision, met.recall, met.f1, met.roc_auc])
            print(r["model"], k, [round(s, 4) for s in scores[-1]], flush=True)
        s = np.array(scores)
        out.append({"model": r["model"], "label": MODEL_LABELS[r["model"]],
                    **{f"{n}_mean": float(s[:, i].mean()) for i, n in enumerate(["accuracy", "precision", "recall", "f1", "roc_auc"])},
                    **{f"{n}_std": float(s[:, i].std(ddof=1)) for i, n in enumerate(["accuracy", "precision", "recall", "f1", "roc_auc"])}})
    pd.DataFrame(out).to_csv(RESULTS_DIR / "cv_results.csv", index=False)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
