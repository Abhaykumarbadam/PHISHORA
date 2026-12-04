"""Focused tests for strict Flask CORS origin controls and static frontend build."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WEBAPP_DIR = ROOT / "webapp"
SCRIPTS_DIR = ROOT / "scripts"
if str(WEBAPP_DIR) not in sys.path:
    sys.path.insert(0, str(WEBAPP_DIR))
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


@pytest.fixture()
def cors_app(tmp_path, monkeypatch):
    from phishora import db
    import app as webapp

    monkeypatch.setattr(db, "DB_PATH", tmp_path / "cors_test.sqlite3")
    monkeypatch.setattr(webapp, "PUBLIC", True)
    monkeypatch.setattr(webapp, "RATE_LIMIT", 20)
    monkeypatch.setattr(
        webapp,
        "CORS_ORIGINS",
        frozenset({"https://abhaykumarbadam.github.io"}),
    )
    webapp._hits.clear()
    webapp.app.config["TESTING"] = True
    return webapp.app.test_client()


def test_cors_preflight_allows_configured_github_pages_origin(cors_app):
    r = cors_app.options(
        "/api/analyze",
        headers={
            "Origin": "https://abhaykumarbadam.github.io",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "Content-Type",
        },
    )
    assert r.status_code == 204
    assert r.headers.get("Access-Control-Allow-Origin") == "https://abhaykumarbadam.github.io"
    assert "POST" in r.headers.get("Access-Control-Allow-Methods", "")
    assert "Content-Type" in r.headers.get("Access-Control-Allow-Headers", "")
    assert r.headers.get("Access-Control-Allow-Credentials") is None


def test_cors_blocks_unlisted_origin_and_wildcard(cors_app):
    r = cors_app.options(
        "/api/analyze",
        headers={
            "Origin": "https://attacker.example",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert "Access-Control-Allow-Origin" not in r.headers

    r_post = cors_app.post(
        "/api/analyze",
        json={"url": "https://www.wikipedia.org/", "deep": "never"},
        headers={"Origin": "https://attacker.example"},
    )
    assert r_post.status_code == 200
    assert "Access-Control-Allow-Origin" not in r_post.headers


def test_cors_post_and_health_return_allowed_origin(cors_app):
    r_health = cors_app.get("/health", headers={"Origin": "https://abhaykumarbadam.github.io"})
    assert r_health.status_code == 200
    assert r_health.headers.get("Access-Control-Allow-Origin") == "https://abhaykumarbadam.github.io"

    r_post = cors_app.post(
        "/api/analyze",
        json={"url": "https://www.wikipedia.org/", "deep": "never"},
        headers={"Origin": "https://abhaykumarbadam.github.io"},
    )
    assert r_post.status_code == 200
    assert r_post.get_json()["verdict"] == "Safe"
    assert r_post.headers.get("Access-Control-Allow-Origin") == "https://abhaykumarbadam.github.io"
    assert cors_app.get("/api/history").status_code == 404


def test_build_static_frontend_subpath_safe(tmp_path):
    import build_static_frontend

    out_dir = tmp_path / "frontend-dist"
    build_static_bundle = build_static_frontend.build_static_bundle
    build_static_bundle(out_dir, "https://phishora-ai-backend.onrender.com/")

    index_html = (out_dir / "index.html").read_text(encoding="utf-8")
    assert "./static/style.css" in index_html
    assert "./static/js/main.js" in index_html
    assert 'href="/static/' not in index_html and 'src="/static/' not in index_html
    assert "Enter a URL to check for phishing..." in index_html

    api_cfg = (out_dir / "static" / "js" / "apiConfig.js").read_text(encoding="utf-8")
    assert 'PHISHORA_API_BASE_URL = "https://phishora-ai-backend.onrender.com"' in api_cfg
    assert (out_dir / ".nojekyll").exists()
