import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
MODELS = ROOT / "models"
pytestmark = pytest.mark.skipif(not (MODELS / "url_model.joblib").exists(),
                                reason="trained models not present - run scripts/train_url_models.py first")


@pytest.fixture(scope="module")
def analyzer():
    from phishora.pipeline import PhishoraAnalyzer
    return PhishoraAnalyzer()


def test_known_benign_low_risk(analyzer):
    r = analyzer.analyze("https://www.wikipedia.org/", deep="never")
    assert r["ok"] and r["verdict"] == "Safe" and r["score"] < 35


def test_obvious_phishing_high_risk(analyzer):
    r = analyzer.analyze("http://paypal.com.account-verify.secure-login.tk/webscr/login.php?cmd=_login", deep="never")
    assert r["ok"] and r["verdict"] in ("Phishing", "Suspicious") and r["p_url"] > 0.5
    assert r["url_reasons"], "an explanation must be produced"


def test_invalid_input(analyzer):
    r = analyzer.analyze("ftp://files.example.com/x")
    assert not r["ok"] and "scheme" in r["error"]


def test_stage1_is_fast(analyzer):
    r = analyzer.analyze("https://github.com/explore", deep="never")
    assert r["stage1_ms"] < 100


def test_unreachable_page_falls_back(analyzer):
    r = analyzer.analyze("http://unreachable-host-for-phishora-tests.invalid/login", deep="always")
    assert r["ok"] and r["stage2_run"] and not r["stage2_fetched"]
    assert any("could not be fetched" in n for n in r["notes"])


@pytest.fixture()
def client(tmp_path, monkeypatch):
    sys.path.insert(0, str(ROOT / "webapp"))
    from phishora import db
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.sqlite3")
    import app as webapp
    webapp.app.config["TESTING"] = True
    return webapp.app.test_client()


def test_home_page(client):
    r = client.get("/")
    assert r.status_code == 200 and b"Check link" in r.data


def test_form_submission_and_history(client):
    r = client.post("/", data={"url": "https://www.wikipedia.org/", "deep": "never"})
    assert r.status_code == 200 and b"Safe" in r.data
    h = client.get("/history")
    assert b"wikipedia.org" in h.data


def test_api_errors_and_success(client):
    assert client.post("/api/analyze", json={"url": ""}).status_code == 400
    r = client.post("/api/analyze", json={"url": "example.com", "deep": "never"})
    assert r.status_code == 200 and r.get_json()["verdict"] in ("Safe", "Suspicious", "Phishing")


def test_health(client):
    assert client.get("/health").get_json()["status"] == "ok"


# ---------------------------------------------------------------- public deployment mode
@pytest.fixture()
def public_client(tmp_path, monkeypatch):
    sys.path.insert(0, str(ROOT / "webapp"))
    from phishora import db
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "p.sqlite3")
    import app as webapp
    monkeypatch.setattr(webapp, "PUBLIC", True)
    monkeypatch.setattr(webapp, "RATE_LIMIT", 3)
    webapp._hits.clear()
    webapp.app.config["TESTING"] = True
    return webapp


def test_public_rate_limit(public_client):
    c = public_client.app.test_client()
    codes = [c.post("/api/analyze", json={"url": "example.com", "deep": "never"}).status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429]


def test_public_history_is_per_visitor(public_client):
    a, b = public_client.app.test_client(), public_client.app.test_client()
    a.post("/", data={"url": "https://www.wikipedia.org/", "deep": "never"})
    assert b"wikipedia.org" in a.get("/history").data
    assert b"wikipedia.org" not in b.get("/history").data
    assert b.get("/api/history").status_code == 404


def test_security_headers(client):
    r = client.get("/")
    assert r.headers["X-Frame-Options"] == "DENY" and "default-src 'self'" in r.headers["Content-Security-Policy"]


def test_public_rate_limit_ignores_forged_forwarded_for(public_client, monkeypatch):
    monkeypatch.setattr(public_client, "TRUST_PROXY", True)
    c = public_client.app.test_client()
    codes = [c.post("/api/analyze", json={"url": "example.com", "deep": "never"},
                    headers={"X-Forwarded-For": f"10.0.0.{i}, 203.0.113.7"}).status_code for i in range(4)]
    assert codes[-1] == 429


def test_public_mode_requires_secret_key():
    import subprocess
    env = {**__import__("os").environ, "PHISHORA_PUBLIC": "1", "PHISHORA_SECRET_KEY": ""}
    r = subprocess.run([sys.executable, "-c", "import app"], cwd=ROOT / "webapp", env=env, capture_output=True, text=True)
    assert r.returncode != 0 and "PHISHORA_SECRET_KEY" in r.stderr


def test_client_ip_with_two_proxies(public_client, monkeypatch):
    monkeypatch.setattr(public_client, "TRUST_PROXY", True)
    monkeypatch.setattr(public_client, "PROXY_HOPS", 2)
    with public_client.app.test_request_context(headers={"X-Forwarded-For": "6.6.6.6, 198.51.100.4, 10.1.2.3"}):
        assert public_client.client_ip() == "198.51.100.4"
