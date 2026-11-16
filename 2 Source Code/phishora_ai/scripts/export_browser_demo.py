"""Export the deployed URL model and constants for the browser demo, plus a
Python reference set for browser_demo/parity_test.js."""
import json

import numpy as np
import pandas as pd

from common import ROOT
from phishora import brand, explain, features
from phishora.config import MODEL_DIR, PROCESSED_DIR
from phishora.explain import tree_shap_xgb
from phishora.portable import load_xgb
from phishora.url_utils import _load_psl

OUT = ROOT / "browser_demo"


def main():
    rules, wild, exc = _load_psl()
    meta = json.load(open(MODEL_DIR / "url_model_meta.json"))
    rc = json.load(open(MODEL_DIR / "risk_config.json"))
    data = {
        "psl": {"rules": sorted(rules), "wildcards": sorted(wild), "exceptions": sorted(exc)},
        "brands": {k: list(v) for k, v in brand.BRANDS.items()}, "brand_order": list(brand.BRANDS),
        "short_brands": sorted(brand._SHORT), "shorteners": sorted(features.SHORTENERS),
        "suspicious_tlds": sorted(features.SUSPICIOUS_TLDS), "suspicious_keywords": list(features.SUSPICIOUS_KEYWORDS),
        "suspicious_extensions": list(features.SUSPICIOUS_EXTENSIONS), "features": features.FEATURES,
        "model_features": meta["features"], "templates": explain._TEMPLATES, "neg_templates": explain._NEG_TEMPLATES,
        "risk": {"safe_upper": 35, "phishing_lower": 65, **rc},
    }
    json.dump(data, open(OUT / "phishora_data.json", "w"), separators=(",", ":"))
    xj = json.load(open(MODEL_DIR / "url_model.json"))
    L = xj["learner"]
    bs = float(L["learner_model_param"]["base_score"])
    f32 = lambda v: float(np.float32(v))
    model = {"base_margin": float(np.log(bs / (1 - bs))),
             "trees": [{"l": t["left_children"], "r": t["right_children"], "f": t["split_indices"],
                        "c": [f32(v) for v in t["split_conditions"]], "h": t["sum_hessian"]}
                       for t in L["gradient_booster"]["model"]["trees"]]}
    json.dump(model, open(OUT / "model.json", "w"), separators=(",", ":"))

    m = load_xgb(MODEL_DIR / "url_model.json")
    urls = list(pd.read_csv(PROCESSED_DIR / "urls.csv.gz").sample(1500, random_state=3).url)
    urls += list(pd.read_csv(PROCESSED_DIR / "external_phishdb.csv.gz").sample(300, random_state=3).url)
    ref = []
    for u in urls:
        f = features.extract_features(u)
        x = np.array([[f[n] for n in meta["features"]]], dtype=np.float32)
        ref.append({"url": u, "f": f, "p": float(m.predict_proba(x)[0, 1]), "c": tree_shap_xgb(m, x)[0, :-1].tolist()})
    json.dump(ref, open(OUT / "parity_ref.json", "w"))
    print(f"exported browser demo files and {len(ref)} reference URLs")


if __name__ == "__main__":
    main()
