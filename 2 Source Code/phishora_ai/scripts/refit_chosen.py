"""Re-fit and save the selected Stage-1 model without repeating the whole grid search
(uses the hyper-parameters recorded in results/stage1_results.csv)."""
import ast

import pandas as pd

from common import cols, load_url_features, write_json, RESULTS_DIR
from phishora.config import MODEL_DIR
from phishora.features import DEPLOY_FEATURE_NAMES, FEATURE_NAMES
from phishora.models import compute_metrics, make_model, save
from train_url_models import select_model


def main():
    df, X, _, _ = load_url_features()
    res = pd.read_csv(RESULTS_DIR / "stage1_results.csv")
    chosen = select_model(res)
    tr, te = (df.split == "train").values, (df.split == "test").values
    y = df.label.values
    for fs, names, fname in (("DEPLOY", DEPLOY_FEATURE_NAMES, "url_model.joblib"), ("FULL", FEATURE_NAMES, "url_model_full.joblib")):
        params = ast.literal_eval(res[(res.feature_set == fs) & (res.model == chosen)].iloc[0]["params"])
        m = make_model(chosen, **params).fit(X[tr][:, cols(names)], y[tr])
        f1 = compute_metrics(y[te], m.predict_proba(X[te][:, cols(names)])[:, 1]).f1
        print(fs, chosen, params, "test F1", round(f1, 4))
        save({"model": m, "name": chosen, "features": names, "params": params}, MODEL_DIR / fname)
    write_json({"chosen_model": chosen, "params": params}, "chosen_model.json")


if __name__ == "__main__":
    main()
