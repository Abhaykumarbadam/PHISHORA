"""Export the trained models to portable JSON files used by the application."""
from __future__ import annotations

import json

import numpy as np

from common import ROOT  # noqa: F401  (sets sys.path)
from phishora.config import MODEL_DIR
from phishora.models import load
from phishora.portable import PortableLogReg, load_xgb, save_xgb


def main():
    art = load(MODEL_DIR / "url_model.joblib")
    if art["name"] == "xgb":
        save_xgb(art["model"], MODEL_DIR / "url_model.json")
        json.dump({"name": art["name"], "features": art["features"], "params": art["params"]},
                  open(MODEL_DIR / "url_model_meta.json", "w"), indent=1)
        # self-check: identical probabilities
        x = np.random.default_rng(0).random((50, len(art["features"]))) * 10
        a = art["model"].predict_proba(x)[:, 1]
        b = load_xgb(MODEL_DIR / "url_model.json").predict_proba(x)[:, 1]
        assert np.allclose(a, b, atol=1e-6), "XGBoost export mismatch"
        print("exported models/url_model.json")
    else:
        print("chosen URL model is not XGBoost - the application will load url_model.joblib")
    page = load(MODEL_DIR / "page_model.joblib")
    pl = PortableLogReg.from_pipeline(page["model"], page["features"])
    x = np.random.default_rng(1).random((50, len(page["features"]))) * 20
    assert np.allclose(pl.predict_proba(x)[:, 1], page["model"].predict_proba(x)[:, 1], atol=1e-9)
    pl.to_json(MODEL_DIR / "page_model.json")
    print("exported models/page_model.json")


if __name__ == "__main__":
    main()
