"""Phase A baseline stabilization tests."""
from __future__ import annotations

import importlib.util
import sys
import threading
import time
from pathlib import Path

import pytest
import requests

from phishora import config, db, investigator

ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = ROOT.parent.parent


# ---------------------------------------------------------------------------
# Task 1: SQLite connection lifecycle
# ---------------------------------------------------------------------------
def _sample_result(url: str = "https://example.com/") -> dict:
    return {
        "url": url,
        "verdict": "Safe",
        "score": 10.0,
        "p_url": 0.1,
        "p_page": None,
        "stage2_run": False,
        "total_ms": 2.5,
    }


def test_db_closes_connections_after_operations(tmp_path):
    db_file = tmp_path / "lifecycle.sqlite3"
    scan_id = db.save_scan(_sample_result(), path=db_file)
    assert db.get_scan(scan_id, path=db_file)["url"] == "https://example.com/"
    assert len(db.recent(10, path=db_file)) == 1
    assert db.stats(path=db_file) == {"Safe": 1}
    # On Windows, unclosed sqlite3 handles cause PermissionError on unlink.
    db_file.unlink()
    assert not db_file.exists()


def test_db_closes_connection_and_rolls_back_on_exception(tmp_path):
    db_file = tmp_path / "rollback.sqlite3"
    db.save_scan(_sample_result("https://initial.example/"), path=db_file)

    with pytest.raises(RuntimeError):
        with db._managed_connection(db_file) as con:
            con.execute(
                "INSERT INTO scans (created_at, url, verdict, score, p_url, p_page, stage2_run, total_ms, result_json)"
                " VALUES ('2026-01-01T00:00:00+00:00', 'https://rolledback.example/', 'Safe', 0.0, 0.0, NULL, 0, 1.0, '{}')"
            )
            raise RuntimeError("simulated failure")

    rows = db.recent(10, path=db_file)
    assert [r["url"] for r in rows] == ["https://initial.example/"]
    db_file.unlink()
    assert not db_file.exists()


# ---------------------------------------------------------------------------
# Task 2 & 3: Flask API input validation & thread-safe analyzer init
# ---------------------------------------------------------------------------
def _load_webapp(tmp_path, monkeypatch):
    sys.path.insert(0, str(ROOT / "webapp"))
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "api.sqlite3")
    import app as webapp
    webapp.app.config["TESTING"] = True
    return webapp


@pytest.mark.parametrize("kwargs", [
    {"json": ["https://example.com"]},
    {"json": "https://example.com"},
    {"json": 123},
    {"data": "null", "content_type": "application/json"},
    {"data": "{bad", "content_type": "application/json"},
    {"json": {}},
    {"json": {"url": 123}},
    {"json": {"url": ["https://example.com"]}},
    {"json": {"url": None}},
    {"json": {"url": "https://example.com", "deep": ["auto"]}},
    {"data": "plain text", "content_type": "text/plain"},
])
def test_api_rejects_invalid_json_payloads(tmp_path, monkeypatch, kwargs):
    webapp = _load_webapp(tmp_path, monkeypatch)
    c = webapp.app.test_client()
    r = c.post("/api/analyze", **kwargs)
    assert r.status_code == 400
    body = r.get_json()
    assert body is not None and body.get("ok") is False and body.get("error")


def test_concurrent_analyzer_initialization(tmp_path, monkeypatch):
    webapp = _load_webapp(tmp_path, monkeypatch)
    monkeypatch.setattr(webapp, "_analyzer", None)
    calls = 0
    call_lock = threading.Lock()

    class DummyAnalyzer:
        def __init__(self):
            nonlocal calls
            time.sleep(0.05)
            with call_lock:
                calls += 1

    monkeypatch.setattr(webapp, "PhishoraAnalyzer", DummyAnalyzer)
    n_threads = 12
    barrier = threading.Barrier(n_threads)
    results = []
    res_lock = threading.Lock()

    def worker():
        barrier.wait(timeout=5)
        inst = webapp.analyzer()
        with res_lock:
            results.append(inst)

    threads = [threading.Thread(target=worker) for _ in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)

    assert len(results) == n_threads
    assert calls == 1
    assert len({id(x) for x in results}) == 1


def test_analyzer_initialization_failure_recovers(tmp_path, monkeypatch):
    webapp = _load_webapp(tmp_path, monkeypatch)
    monkeypatch.setattr(webapp, "_analyzer", None)
    state = {"fail": True}

    class FlakyAnalyzer:
        def __init__(self):
            if state["fail"]:
                raise RuntimeError("model load error")

    monkeypatch.setattr(webapp, "PhishoraAnalyzer", FlakyAnalyzer)
    with pytest.raises(RuntimeError):
        webapp.analyzer()
    assert webapp._analyzer is None

    state["fail"] = False
    inst = webapp.analyzer()
    assert isinstance(inst, FlakyAnalyzer)


# ---------------------------------------------------------------------------
# Task 4: Total redirect and fetch deadlines
# ---------------------------------------------------------------------------
def test_safe_fetch_enforces_total_redirect_deadline(monkeypatch):
    monkeypatch.setattr(config, "ALLOW_PRIVATE_HOSTS", True)
    monkeypatch.setattr(config, "FETCH_TIMEOUT", 0.30)
    monkeypatch.setattr(config, "MAX_REDIRECTS", 8)

    class SlowRedirectResp:
        is_redirect = True
        status_code = 302
        headers = {"Location": "http://127.0.0.1/hop"}

        def close(self):
            pass

    seen_timeouts = []

    class FakeSession:
        trust_env = True

        def get(self, url, headers=None, timeout=None, allow_redirects=False, stream=True, verify=True):
            seen_timeouts.append(timeout)
            time.sleep(0.14)
            return SlowRedirectResp()

    _, rep = investigator.safe_fetch("http://127.0.0.1/start", session=FakeSession())
    assert not rep.fetched
    assert "deadline" in rep.error.lower()
    assert len(seen_timeouts) <= 3
    assert all(t <= 0.31 for t in seen_timeouts)
    assert seen_timeouts[-1] < seen_timeouts[0]
    assert rep.elapsed_ms < 1000


def test_safe_fetch_enforces_streaming_body_deadline(monkeypatch):
    monkeypatch.setattr(config, "ALLOW_PRIVATE_HOSTS", True)
    monkeypatch.setattr(config, "FETCH_TIMEOUT", 0.25)

    class SlowBodyResp:
        is_redirect = False
        status_code = 200
        headers = {"Content-Type": "text/html"}

        def iter_content(self, chunk_size=65536):
            for _ in range(10):
                time.sleep(0.10)
                yield b"<html>chunk</html>"

        def close(self):
            pass

    class FakeSession:
        trust_env = True

        def get(self, url, headers=None, timeout=None, allow_redirects=False, stream=True, verify=True):
            return SlowBodyResp()

    _, rep = investigator.safe_fetch("http://127.0.0.1/slow", session=FakeSession())
    assert not rep.fetched
    assert "deadline" in rep.error.lower()
    assert rep.elapsed_ms < 1000


def test_safe_fetch_preserves_ssrf_on_redirect(monkeypatch):
    monkeypatch.setattr(config, "ALLOW_PRIVATE_HOSTS", False)
    monkeypatch.setattr(investigator, "_host_is_public", lambda host: host != "127.0.0.1")

    class RedirectToPrivateResp:
        is_redirect = True
        status_code = 302
        headers = {"Location": "http://127.0.0.1/admin"}

        def close(self):
            pass

    class FakeSession:
        trust_env = True

        def get(self, url, headers=None, timeout=None, allow_redirects=False, stream=True, verify=True):
            return RedirectToPrivateResp()

    _, rep = investigator.safe_fetch("http://public.example/", session=FakeSession())
    assert not rep.fetched
    assert "SSRF" in rep.error


def test_safe_fetch_dns_timeout_bounded(monkeypatch):
    monkeypatch.setattr(config, "ALLOW_PRIVATE_HOSTS", False)
    monkeypatch.setattr(config, "FETCH_TIMEOUT", 0.20)

    def slow_getaddrinfo(*args, **kwargs):
        time.sleep(1.5)
        return []

    monkeypatch.setattr(investigator.socket, "getaddrinfo", slow_getaddrinfo)
    _, rep = investigator.safe_fetch("http://slow-dns.example/")
    assert not rep.fetched
    assert "deadline" in rep.error.lower()
    assert rep.elapsed_ms < 1000


# ---------------------------------------------------------------------------
# Task 5: E2E benchmark import validation
# ---------------------------------------------------------------------------
def test_e2e_latency_benchmark_imports_cleanly():
    bench_path = REPO_ROOT / "experiments" / "phase_3" / "latency" / "benchmark_e2e_latency.py"
    spec = importlib.util.spec_from_file_location("benchmark_e2e_latency", bench_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert callable(mod.main)
    assert callable(mod.render_with_headless_chrome)
    assert callable(mod.analyse_html)
