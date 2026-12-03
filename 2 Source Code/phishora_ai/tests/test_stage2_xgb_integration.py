"""Phase C2: Production integration tests for Stage 2 XGBoost (page_model_xgb.json)."""
from __future__ import annotations

import json
import math
import shutil
import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = ROOT.parent.parent
MODELS = ROOT / "models"
DEMO_PAGES = ROOT / "demo_site" / "pages"
REF_XGB_PATH = REPO_ROOT / "experiments" / "phase_2" / "final_models" / "page_model_xgb.json"

from phishora import config, explain, investigator  # noqa: E402
from phishora.investigator import PAGE_MODEL_FEATURES, Indicator, analyse_html, page_vector  # noqa: E402
from phishora.pipeline import PhishoraAnalyzer  # noqa: E402
from phishora.portable import PortableLogReg, PortableXGB, load_xgb  # noqa: E402
from phishora.risk_engine import fuse  # noqa: E402


def _page_vec(html_file: str, url: str) -> np.ndarray:
    feats, _, _, _ = analyse_html((DEMO_PAGES / html_file).read_text(encoding="utf-8"), url)
    return np.array([page_vector(feats, PAGE_MODEL_FEATURES)], dtype=np.float32)


def test_corrected_stage2_xgb_loads_and_has_scalar_base_score():
    xgb_path = MODELS / "page_model_xgb.json"
    assert xgb_path.exists()
    raw = json.loads(xgb_path.read_text(encoding="utf-8"))
    bs = str(raw["learner"]["learner_model_param"]["base_score"])
    assert not bs.startswith("[") and not bs.endswith("]")
    assert 0.40 < float(bs) < 0.45

    an = PhishoraAnalyzer()
    assert isinstance(an.page_model, PortableXGB)
    assert an.page_model_name == "page_xgb"
    assert an.page_features == PAGE_MODEL_FEATURES
    assert an.page_model.get_booster().num_features() == 25


def test_logreg_fallback_and_env_rollback(monkeypatch):
    an_arg = PhishoraAnalyzer(page_model_type="logreg")
    assert isinstance(an_arg.page_model, PortableLogReg)
    assert an_arg.page_model_name == "page_lr"
    assert an_arg.page_features == PAGE_MODEL_FEATURES

    monkeypatch.setenv("PHISHORA_PAGE_MODEL", "logreg")
    an_env = PhishoraAnalyzer()
    assert isinstance(an_env.page_model, PortableLogReg)
    assert an_env.page_model_name == "page_lr"


def test_stage2_xgb_matches_reference_predictions_and_is_deterministic():
    prod_xgb = load_xgb(MODELS / "page_model_xgb.json", features=PAGE_MODEL_FEATURES)
    X = np.vstack([
        _page_vec("library.html", "http://www.campuslibrary.org/"),
        _page_vec("brand_login.html", "http://secure-paypa1-login.xyz/signin/verify.php"),
        _page_vec("clean_url_bad_page.html", "http://www.northwind-traders.com/account/"),
        _page_vec("obfuscated.html", "http://account-verify-update.top/"),
    ])
    p1 = prod_xgb.predict_proba(X)
    p2 = prod_xgb.predict_proba(X)
    assert np.array_equal(p1, p2)
    assert p1.shape == (4, 2)
    assert np.all((p1 >= 0.0) & (p1 <= 1.0))
    assert np.allclose(p1.sum(axis=1), 1.0, atol=1e-6)
    assert p1[0, 1] < 0.05
    assert all(p1[i, 1] > 0.99 for i in (1, 2, 3))

    if REF_XGB_PATH.exists():
        import tempfile
        raw = json.loads(REF_XGB_PATH.read_text(encoding="utf-8"))
        raw["learner"]["learner_model_param"]["base_score"] = str(raw["learner"]["learner_model_param"]["base_score"]).strip("[]")
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(raw, tf)
            ref_tmp = Path(tf.name)
        try:
            ref_xgb = load_xgb(ref_tmp)
            p_ref = ref_xgb.predict_proba(X)
            assert np.allclose(p1, p_ref, atol=1e-6)
        finally:
            ref_tmp.unlink(missing_ok=True)


def test_treeshap_compatibility_additivity_and_explain_api():
    model = load_xgb(MODELS / "page_model_xgb.json", features=PAGE_MODEL_FEATURES)
    x = _page_vec("clean_url_bad_page.html", "http://www.northwind-traders.com/account/")

    p = float(model.predict_proba(x)[0, 1])
    raw_contribs = explain.tree_shap_xgb(model, x)[0]
    assert raw_contribs.shape == (26,)
    assert abs(float(raw_contribs[-1]) - (-0.36389416)) < 1e-4

    p_from_shap = 1.0 / (1.0 + math.exp(-float(np.sum(raw_contribs))))
    assert abs(p - p_from_shap) < 1e-4

    c_method = model.contributions(x)[0]
    c_api = explain.contributions(model, "page_xgb", x[0])
    assert c_api is not None and c_api.shape == (25,)
    assert np.allclose(c_method, raw_contribs[:-1], atol=1e-6)
    assert np.allclose(c_api, raw_contribs[:-1], atol=1e-6)

    reasons = explain.top_reasons(PAGE_MODEL_FEATURES, x[0], c_api, k=6)
    assert reasons and all("feature" in r and "contribution" in r for r in reasons)

    # Safe handling of invalid inputs to explain.contributions()
    assert explain.contributions(None, "page_xgb", x[0]) is None
    assert explain.contributions(model, "page_xgb", np.zeros((1, 5))) is None
    assert explain.contributions(model, "page_xgb", np.array([np.nan] * 25)) is None


def test_risk_engine_and_hybrid_pipeline_with_stage2_xgb(monkeypatch):
    html = (DEMO_PAGES / "clean_url_bad_page.html").read_text(encoding="utf-8")

    def fake_fetch(url, session=None):
        rep = investigator.PageReport(requested_url=url, final_url=url, status_code=200,
                                      redirect_chain=[url], fetched=True, elapsed_ms=1.0)
        return html, rep

    monkeypatch.setattr(investigator, "safe_fetch", fake_fetch)
    an = PhishoraAnalyzer()
    assert an.escalation == pytest.approx(0.03)
    assert config.get("URL_WEIGHT") == pytest.approx(0.40)

    res = an.analyze("http://www.northwind-traders.com/account/", deep="always")
    assert res["ok"]
    assert res["page_model"] == "page_xgb"
    assert res["stage2_run"] and res["stage2_fetched"]
    assert res["p_page"] is not None and res["p_page"] > 0.99
    assert res["page_reasons"]
    assert res["verdict"] == "Phishing" and res["score"] >= 80.0

    # Verify fuse directly preserves alpha=0.40
    rr = fuse(0.20, res["p_page"], [])
    assert rr.score == pytest.approx(round(100.0 * (0.40 * 0.20 + 0.60 * res["p_page"]), 1))


def test_invalid_model_artifacts_fail_explicitly_without_silent_fallback(tmp_path):
    for fn in ("url_model.json", "url_model_meta.json", "page_model.json"):
        shutil.copy(MODELS / fn, tmp_path / fn)
    (tmp_path / "risk_config.json").write_text('{"URL_WEIGHT": 0.4, "ESCALATION_THRESHOLD": 0.03, "PAGE_MODEL_TYPE": "xgb"}', encoding="utf-8")

    # Missing page_model_xgb.json must raise FileNotFoundError, NOT silently fall back to page_model.json
    with pytest.raises(FileNotFoundError):
        PhishoraAnalyzer(model_dir=tmp_path)

    # Corrupt page_model_xgb.json must raise an error
    (tmp_path / "page_model_xgb.json").write_text("{corrupt json", encoding="utf-8")
    with pytest.raises(Exception):
        PhishoraAnalyzer(model_dir=tmp_path)

    # Unsupported PAGE_MODEL_TYPE must raise ValueError
    with pytest.raises(ValueError):
        PhishoraAnalyzer(model_dir=tmp_path, page_model_type="svm")


def test_stage1_model_preserved_unchanged():
    an = PhishoraAnalyzer()
    assert an.url_model_name == "xgb"
    assert len(an.url_features) == 40
    assert an.url_model.get_booster().num_features() == 40
    raw_u = json.loads((MODELS / "url_model.json").read_text(encoding="utf-8"))
    assert len(raw_u["learner"]["gradient_booster"]["model"]["trees"]) == 300
