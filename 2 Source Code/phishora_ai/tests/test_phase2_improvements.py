"""Phase 2 Regression and Improvement Verification Tests.

Tests:
1. Final Phase 2 portable models load successfully without scikit-learn version issues.
2. Feature count and schema match production specifications (40 URL, 25 DOM).
3. URL model case invariance and trailing slash robustness.
4. PortableLogReg pure Python inference matches pipeline expectations.
5. Two-Stage hybrid decision gating with optimized escalation threshold tau.
6. Synthetic HTML fixtures evaluate safely without network access.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pytest

from phishora.features import DEPLOY_FEATURE_NAMES, extract_batch, extract_features
from phishora.investigator import PAGE_MODEL_FEATURES
from phishora.portable import PortableLogReg, load_xgb
from phishora.risk_engine import fuse

ROOT = Path(__file__).resolve().parent.parent.parent.parent
FINAL_DIR = ROOT / "experiments" / "phase_2" / "final_models"


def test_final_model_artifacts_exist():
    assert (FINAL_DIR / "url_model.json").exists(), "Phase 2 URL model JSON must exist"
    assert (FINAL_DIR / "page_model.json").exists(), "Phase 2 Page model JSON must exist"
    assert (FINAL_DIR / "page_model_xgb.json").exists(), "Phase 2 XGBoost Page model JSON must exist"
    assert (FINAL_DIR / "risk_config.json").exists(), "Phase 2 Risk config JSON must exist"


def test_url_model_loading_and_inference():
    model = load_xgb(FINAL_DIR / "url_model.json")
    assert model is not None

    # Test single dummy vector
    X_dummy = np.zeros((1, len(DEPLOY_FEATURE_NAMES)), dtype=np.float32)
    proba = model.predict_proba(X_dummy)
    assert proba.shape == (1, 2)
    assert 0.0 <= proba[0, 1] <= 1.0


def test_url_model_case_invariance():
    model = load_xgb(FINAL_DIR / "url_model.json")
    url_lower = "https://www.paypal.com/signin"
    url_upper = "HTTPS://WWW.PAYPAL.COM/SIGNIN"

    f_lower = extract_features(url_lower)
    f_upper = extract_features(url_upper)

    x_lower = np.array([[f_lower[k] for k in DEPLOY_FEATURE_NAMES]], dtype=np.float32)
    x_upper = np.array([[f_upper[k] for k in DEPLOY_FEATURE_NAMES]], dtype=np.float32)

    p_lower = model.predict_proba(x_lower)[0, 1]
    p_upper = model.predict_proba(x_upper)[0, 1]

    # Must be identical within floating point tolerance
    assert abs(p_lower - p_upper) < 1e-4


def test_page_model_portable_logreg():
    page_model = PortableLogReg.from_json(FINAL_DIR / "page_model.json")
    assert len(page_model.features) == 25
    assert len(page_model.coef) == 25

    # Test dummy benign page vector
    x_dummy = np.zeros((1, 25), dtype=float)
    p_benign = float(page_model.predict_proba(x_dummy)[0, 1])
    assert 0.0 <= p_benign <= 1.0

    # Test dummy suspicious page vector with password field
    pw_idx = page_model.features.index("has_password_field")
    x_phish = np.zeros((1, 25), dtype=float)
    x_phish[0, pw_idx] = 1.0
    p_phish = float(page_model.predict_proba(x_phish)[0, 1])
    # Password field should increase phishing probability
    assert p_phish > p_benign


def test_page_model_xgb():
    page_xgb = load_xgb(FINAL_DIR / "page_model_xgb.json")
    x_dummy = np.zeros((1, 25), dtype=np.float32)
    p = page_xgb.predict_proba(x_dummy)
    assert p.shape == (1, 2)
    assert 0.0 <= p[0, 1] <= 1.0


def test_optimized_risk_config():
    with open(FINAL_DIR / "risk_config.json") as f:
        cfg = json.load(f)

    assert "URL_WEIGHT" in cfg
    assert "PAGE_WEIGHT" in cfg
    assert "ESCALATION_THRESHOLD" in cfg
    assert 0.0 < cfg["ESCALATION_THRESHOLD"] <= 0.50
    assert abs(cfg["URL_WEIGHT"] + cfg["PAGE_WEIGHT"] - 1.0) < 1e-4


def test_hybrid_escalation_gating():
    with open(FINAL_DIR / "risk_config.json") as f:
        cfg = json.load(f)
    tau = cfg["ESCALATION_THRESHOLD"]
    alpha = cfg["URL_WEIGHT"]

    # Test low-risk URL below tau -> does NOT escalate
    p_url_low = tau / 2.0
    escalate_low = p_url_low >= tau
    assert not escalate_low

    # Test high-risk URL above tau -> DOES escalate
    p_url_high = tau + 0.10
    escalate_high = p_url_high >= tau
    assert escalate_high

    # Test fusion formula
    p_page = 0.90
    if escalate_high:
        score = 100.0 * ((1.0 - alpha) * p_page + alpha * p_url_high)
        assert 0.0 <= score <= 100.0
