"""Phase C: Isolated tests for experimental Stage 2 XGBoost model (page_model_xgb.json)."""
from __future__ import annotations

import json
import math
import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "2 Source Code" / "phishora_ai"))

from phishora.explain import tree_shap_xgb  # noqa: E402
from phishora.investigator import (FORMATTING_FEATURES, PAGE_MODEL_FEATURES,  # noqa: E402
                                   Indicator, analyse_html, page_vector)
from phishora.portable import PortableLogReg, load_xgb  # noqa: E402
from phishora.risk_engine import fuse  # noqa: E402

PROD_LR_PATH = ROOT / "2 Source Code" / "phishora_ai" / "models" / "page_model.json"
CAND_XGB_PATH = ROOT / "experiments" / "phase_2" / "final_models" / "page_model_xgb.json"
DEMO_PAGES = ROOT / "2 Source Code" / "phishora_ai" / "demo_site" / "pages"


def _page_vec(html: str, url: str) -> np.ndarray:
    feats, _, _, _ = analyse_html(html, url)
    return np.array([page_vector(feats, PAGE_MODEL_FEATURES)], dtype=np.float32)


def test_stage2_xgb_model_loads():
    assert CAND_XGB_PATH.exists()
    model = load_xgb(CAND_XGB_PATH)
    assert model.get_booster() is not None


def test_stage2_xgb_feature_compatibility_with_logreg():
    lr = PortableLogReg.from_json(PROD_LR_PATH)
    raw = json.loads(CAND_XGB_PATH.read_text(encoding="utf-8"))
    assert len(PAGE_MODEL_FEATURES) == 25
    assert lr.features == PAGE_MODEL_FEATURES
    assert int(raw["learner"]["learner_model_param"]["num_feature"]) == 25
    for ff in FORMATTING_FEATURES:
        assert ff not in PAGE_MODEL_FEATURES


def test_stage2_xgb_probability_validity():
    model = load_xgb(CAND_XGB_PATH)
    X = np.vstack([
        _page_vec((DEMO_PAGES / "library.html").read_text(encoding="utf-8"), "http://www.campuslibrary.org/"),
        _page_vec((DEMO_PAGES / "brand_login.html").read_text(encoding="utf-8"), "http://secure-paypa1-login.xyz/signin/verify.php"),
    ])
    proba = model.predict_proba(X)
    assert proba.shape == (2, 2)
    assert np.all(np.isfinite(proba))
    assert np.all((proba >= 0.0) & (proba <= 1.0))
    assert np.allclose(proba.sum(axis=1), 1.0, atol=1e-6)


def test_stage2_xgb_class_label_consistency():
    model = load_xgb(CAND_XGB_PATH)
    lr = PortableLogReg.from_json(PROD_LR_PATH)
    x_benign = _page_vec((DEMO_PAGES / "library.html").read_text(encoding="utf-8"), "http://www.campuslibrary.org/")
    x_phish = _page_vec((DEMO_PAGES / "brand_login.html").read_text(encoding="utf-8"), "http://secure-paypa1-login.xyz/signin/verify.php")

    p_xgb_b = float(model.predict_proba(x_benign)[0, 1])
    p_xgb_p = float(model.predict_proba(x_phish)[0, 1])
    p_lr_b = float(lr.predict_proba(x_benign)[0, 1])
    p_lr_p = float(lr.predict_proba(x_phish)[0, 1])

    assert p_xgb_b < 0.5 and p_lr_b < 0.5
    assert p_xgb_p >= 0.5 and p_lr_p >= 0.5


def test_stage2_xgb_edge_cases_and_missing_features():
    model = load_xgb(CAND_XGB_PATH)
    # Empty HTML
    x_empty = _page_vec("", "http://example.com/")
    assert x_empty.shape == (1, 25)
    p_empty = float(model.predict_proba(x_empty)[0, 1])
    assert 0.0 <= p_empty <= 1.0

    # Missing / partial feature dict via page_vector()
    vec_missing = np.array([page_vector({"has_password_field": 1}, PAGE_MODEL_FEATURES)], dtype=np.float32)
    assert vec_missing.shape == (1, 25)
    p_miss = float(model.predict_proba(vec_missing)[0, 1])
    assert 0.0 <= p_miss <= 1.0

    # Extreme count values
    extreme = np.full((1, 25), 10000.0, dtype=np.float32)
    p_ext = float(model.predict_proba(extreme)[0, 1])
    assert np.isfinite(p_ext) and 0.0 <= p_ext <= 1.0


def test_stage2_xgb_deterministic_inference_and_treeshap():
    model = load_xgb(CAND_XGB_PATH)
    x = _page_vec((DEMO_PAGES / "clean_url_bad_page.html").read_text(encoding="utf-8"), "http://www.northwind-traders.com/account/")
    p1 = model.predict_proba(x)
    p2 = model.predict_proba(x)
    assert np.array_equal(p1, p2)

    sh1 = tree_shap_xgb(model, x)
    sh2 = tree_shap_xgb(model, x)
    assert sh1.shape == (1, 26)
    assert np.array_equal(sh1, sh2)
    p_from_shap = 1.0 / (1.0 + math.exp(-float(np.sum(sh1[0]))))
    assert abs(float(p1[0, 1]) - p_from_shap) < 1e-4


def test_stage2_xgb_risk_engine_interface_compatibility():
    model = load_xgb(CAND_XGB_PATH)
    x_phish = _page_vec((DEMO_PAGES / "clean_url_bad_page.html").read_text(encoding="utf-8"), "http://www.northwind-traders.com/account/")
    p_page = float(model.predict_proba(x_phish)[0, 1])
    res = fuse(p_url=0.10, p_page=p_page, indicators=[Indicator("CREDENTIALS_TO_OTHER_DOMAIN", "critical", "msg", 20.0)], alpha=0.40)
    assert res.stage2_run is True
    assert 0.0 <= res.score <= 100.0
    assert res.verdict == "Phishing"


def test_stage2_xgb_base_score_bracket_hazard_documented():
    raw = json.loads(CAND_XGB_PATH.read_text(encoding="utf-8"))
    bs_raw = str(raw["learner"]["learner_model_param"]["base_score"])
    assert bs_raw.startswith("[") and bs_raw.endswith("]")
    val = float(bs_raw.strip("[]"))
    assert 0.0 < val < 1.0
