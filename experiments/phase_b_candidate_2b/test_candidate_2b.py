"""Phase B: Focused verification tests for Candidate 2B URL model."""
from __future__ import annotations

import json
import math
import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "2 Source Code" / "phishora_ai"))

from phishora.explain import top_reasons, tree_shap_xgb  # noqa: E402
from phishora.features import DEPLOY_FEATURE_NAMES, extract_features  # noqa: E402
from phishora.portable import load_xgb  # noqa: E402
from phishora.url_utils import InvalidURLError  # noqa: E402

CAND_DIR = ROOT / "experiments" / "phase_2" / "final_models"
CAND_MODEL_PATH = CAND_DIR / "url_model.json"
CAND_META_PATH = CAND_DIR / "url_model_meta.json"


def _vectorize(url: str) -> np.ndarray:
    feats = extract_features(url)
    return np.array([[feats[k] for k in DEPLOY_FEATURE_NAMES]], dtype=np.float32)


def test_candidate_2b_model_loads():
    assert CAND_MODEL_PATH.exists()
    assert CAND_META_PATH.exists()
    model = load_xgb(CAND_MODEL_PATH)
    assert model.get_booster() is not None


def test_candidate_2b_feature_compatibility():
    meta = json.loads(CAND_META_PATH.read_text(encoding="utf-8"))
    raw = json.loads(CAND_MODEL_PATH.read_text(encoding="utf-8"))
    assert len(DEPLOY_FEATURE_NAMES) == 40
    assert meta["features"] == DEPLOY_FEATURE_NAMES
    assert int(raw["learner"]["learner_model_param"]["num_feature"]) == 40
    assert "is_https" not in meta["features"]
    assert "has_www" not in meta["features"]


def test_candidate_2b_probability_and_prediction_output():
    model = load_xgb(CAND_MODEL_PATH)
    X = np.vstack([
        _vectorize("https://www.wikipedia.org/wiki/Phishing"),
        _vectorize("http://paypal.com.account-verify.secure-login.tk/webscr/login.php?cmd=_login"),
    ])
    proba = model.predict_proba(X)
    assert proba.shape == (2, 2)
    assert np.all(np.isfinite(proba))
    assert np.all((proba >= 0.0) & (proba <= 1.0))
    assert np.allclose(proba.sum(axis=1), 1.0, atol=1e-6)


def test_candidate_2b_class_label_consistency():
    model = load_xgb(CAND_MODEL_PATH)
    p_legit = float(model.predict_proba(_vectorize("https://www.wikipedia.org/"))[0, 1])
    p_phish = float(model.predict_proba(_vectorize("http://paypal.com.account-verify.secure-login.tk/webscr/login.php?cmd=_login"))[0, 1])
    assert p_legit < 0.5
    assert p_phish >= 0.5


def test_candidate_2b_treeshap_compatibility_and_additivity():
    model = load_xgb(CAND_MODEL_PATH)
    x = _vectorize("http://secure-paypa1-login.xyz/signin/verify.php")
    p = float(model.predict_proba(x)[0, 1])
    contribs = tree_shap_xgb(model, x)
    assert contribs.shape == (1, len(DEPLOY_FEATURE_NAMES) + 1)
    p_from_shap = 1.0 / (1.0 + math.exp(-float(np.sum(contribs[0]))))
    assert abs(p - p_from_shap) < 1e-4

    reasons = top_reasons(DEPLOY_FEATURE_NAMES, x[0], contribs[0, :-1], k=6)
    assert reasons
    assert all({"feature", "value", "contribution", "direction", "text"} <= set(r) for r in reasons)


def test_candidate_2b_deterministic_inference():
    model = load_xgb(CAND_MODEL_PATH)
    x = _vectorize("https://github.com/explore")
    p1 = model.predict_proba(x)
    p2 = model.predict_proba(x)
    s1 = tree_shap_xgb(model, x)
    s2 = tree_shap_xgb(model, x)
    assert np.array_equal(p1, p2)
    assert np.array_equal(s1, s2)


@pytest.mark.parametrize("url", [
    "http://exämple.com/login",
    "http://203.0.113.9:8080/a//b",
    "http://[2001:db8::1]/signin",
    "HTTPS://WWW.GOOGLE.COM/search?q=phishing&hl=en",
    "  'https://example.com/'  ",
])
def test_candidate_2b_edge_case_urls(url):
    model = load_xgb(CAND_MODEL_PATH)
    x = _vectorize(url)
    assert x.shape == (1, 40)
    assert np.all(np.isfinite(x))
    p = float(model.predict_proba(x)[0, 1])
    assert 0.0 <= p <= 1.0


@pytest.mark.parametrize("bad_url", [
    "",
    "   ",
    "ftp://example.com/file.zip",
    "javascript:alert(1)",
    "http://",
    "not a valid url",
])
def test_candidate_2b_rejects_invalid_inputs(bad_url):
    with pytest.raises(InvalidURLError):
        extract_features(bad_url)


def test_candidate_2b_base_score_bracket_format_documented():
    raw = json.loads(CAND_MODEL_PATH.read_text(encoding="utf-8"))
    bs_raw = str(raw["learner"]["learner_model_param"]["base_score"])
    # XGBoost 3.x serializes scalar base_score in brackets (e.g. "[3.7479484E-1]"),
    # which requires stripping brackets before float() in export_browser_demo.py / JS.
    cleaned = bs_raw.strip("[]")
    bs_val = float(cleaned)
    assert 0.0 < bs_val < 1.0
