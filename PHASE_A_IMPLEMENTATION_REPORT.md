# Phishora AI — Phase A: Baseline Stabilization Implementation Report

**Date:** December 3, 2026  
**Scope:** Baseline stabilization of `2 Source Code/phishora_ai/` and repair of `experiments/phase_3/latency/benchmark_e2e_latency.py` without modifying ML models, training pipelines, frontend templates, or SSRF security guarantees.

---

## 1. Summary of Changes

Phase A resolved five baseline reliability, security-input, concurrency, and script-compatibility defects across the existing application:

1. **SQLite connection lifecycle (`phishora/db.py`):** Added guaranteed connection closure (`_managed_connection`) with transaction commit/rollback preservation and a 5.0-second SQLite busy timeout, eliminating Windows file-handle leaks.
2. **Flask API input validation (`webapp/app.py`):** Hardened `POST /api/analyze` (`api_analyze()`) to reject non-object JSON payloads, malformed JSON, missing/non-string `url`, non-string `deep`, and unsupported non-form bodies with structured HTTP `400` JSON errors instead of HTTP `500`.
3. **Thread-safe analyzer initialization (`webapp/app.py`):** Added double-checked locking (`_analyzer_lock`) in `analyzer()` so concurrent requests share a single `PhishoraAnalyzer` initialization without locking steady-state requests.
4. **Total redirect and fetch deadline (`phishora/investigator.py`):** Enforced a single cumulative fetch deadline (`config.FETCH_TIMEOUT`, default `8.0s`) across DNS resolution, redirect hops, TLS retries, and chunked body streaming in `safe_fetch()`, `_host_is_public()`, `_guarded_create_connection()`, and `_resolve_addrinfo()`, keeping `safe_fetch()` well below Gunicorn's `30s` worker timeout.
5. **E2E benchmark import repair (`experiments/phase_3/latency/benchmark_e2e_latency.py`):** Removed invalid imports of `find_chrome` and `render_with_headless_chrome` from `phishora.investigator` and imported `render_with_headless_chrome` from `experiments/phase_3/dynamic_rendering/evaluate_dynamic_rendering.py`.
6. **Reproducible testing & Phase A test suite (`tests/test_phase_a_stabilization.py`):** Added 20 focused test cases (10 test functions including 11 parametrized invalid-payload cases) and verified 79/79 total test cases pass.

---

## 2. Problems Identified

1. **Unclosed SQLite Connections (`phishora/db.py`):** `with connect(path) as con:` in Python's `sqlite3` only commits or rolls back transactions—it does not close the underlying connection. Handles remained open until garbage collection, causing `PermissionError: [WinError 32]` on Windows when deleting temporary/rotated databases.
2. **Unhandled Non-Dictionary JSON Crashes (`webapp/app.py`):** `api_analyze()` executed `payload = request.get_json(silent=True) or {}` followed by `payload.get(...)`. Passing valid non-object JSON (`[]`, `"str"`, `123`) raised `AttributeError` (`500 Internal Server Error`), and non-string `url` values (e.g., `123`, `["..."]`) were coerced via `str(raw)`.
3. **Race Condition on `_analyzer` Initialization (`webapp/app.py`):** `analyzer()` checked `if _analyzer is None:` without synchronization, allowing concurrent Gunicorn worker threads to instantiate `PhishoraAnalyzer` multiple times simultaneously.
4. **Unbounded Cumulative Fetch Time (`phishora/investigator.py`):** `safe_fetch()` passed `timeout=config.FETCH_TIMEOUT` (`8.0s`) separately to each redirect hop (`MAX_REDIRECTS + 1 = 9` hops), TLS fallback retry, and per-chunk read, plus unbounded `socket.getaddrinfo()` calls—allowing slow servers or tarpit redirect chains to exceed Gunicorn's `30s` worker timeout.
5. **Broken E2E Benchmark Import (`experiments/phase_3/latency/benchmark_e2e_latency.py`):** Lines 38–39 attempted `from phishora.investigator import (analyse_html, find_chrome, page_vector, render_with_headless_chrome, PAGE_MODEL_FEATURES)`, raising `ImportError` because `find_chrome` and `render_with_headless_chrome` are not in `phishora/investigator.py`.
6. **Missing `pytest` in Global Python 3.12 Environment:** `pytest>=7.4` is declared in `2 Source Code/phishora_ai/requirements.txt` (line 15, targeting Python `3.10–3.13`), but is not installed in the active global Python `3.12.8` interpreter and no `.venv` exists yet in `2 Source Code/phishora_ai/`.

---

## 3. Files Modified

| File | Action | Purpose |
| :--- | :--- | :--- |
| [db.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/db.py) | Modified | Connection lifecycle context manager, cleanup on init error, `timeout=5.0` |
| [app.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/webapp/app.py) | Modified | Double-checked locking in `analyzer()`, strict JSON/form validation in `api_analyze()` |
| [investigator.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/investigator.py) | Modified | Cumulative fetch deadline across DNS, redirects, TLS retries, and streaming body |
| [benchmark_e2e_latency.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_3/latency/benchmark_e2e_latency.py) | Modified | Fixed `render_with_headless_chrome` import path; removed unused `find_chrome` |
| [test_phase_a_stabilization.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/tests/test_phase_a_stabilization.py) | Created | 20 new test cases covering Tasks 1–5 |
| [PHASE_A_IMPLEMENTATION_REPORT.md](file:///C:/Users/Madhu/Documents/PHISHORA/PHASE_A_IMPLEMENTATION_REPORT.md) | Created | This implementation report |

---

## 4. Exact Technical Changes Made

### 4.1 `2 Source Code/phishora_ai/phishora/db.py`
- **`connect(path)`:** Added `timeout=5.0` to `sqlite3.connect(...)` and wrapped `row_factory`/`executescript(SCHEMA)` in `try ... except Exception: con.close(); raise`.
- **`_managed_connection(path)` (new `@contextmanager`):** Opens `con = connect(path)`, executes `with con: yield con` (preserving automatic commit on success and rollback on exception), and always executes `con.close()` in `finally`.
- **`save_scan()`, `recent()`, `get_scan()`, `stats()`:** Switched from `with connect(path) as con:` to `with _managed_connection(path) as con:`.

### 4.2 `2 Source Code/phishora_ai/webapp/app.py`
- **Module globals & `analyzer()`:** Added `_analyzer_lock = threading.Lock()` and implemented double-checked locking:
  ```python
  if _analyzer is None:
      with _analyzer_lock:
          if _analyzer is None:
              _analyzer = PhishoraAnalyzer()
  return _analyzer
  ```
  Wait-free on steady-state requests; releases lock cleanly if `PhishoraAnalyzer()` raises.
- **`api_analyze()`:**
  - When `request.is_json`: parses `payload = request.get_json(silent=True)`; rejects non-`dict` payloads (including `None`, `list`, `str`, `int`, malformed JSON) with `400 {"ok": False, "error": "Request body must be a valid JSON object"}`. Validates `raw = payload.get("url")` is a `str` (`400 {"ok": False, "error": "Field 'url' is required and must be a string"}`) and optional `deep` is a `str` (`400 {"ok": False, "error": "Field 'deep' must be a string"}`).
  - When `request.form` is populated: preserves form-encoded `url` and `deep` support.
  - Otherwise (unsupported/non-JSON body without form data): returns `400 {"ok": False, "error": "Request body must be a valid JSON object"}`.

### 4.3 `2 Source Code/phishora_ai/phishora/investigator.py`
- **`_deadline_state`, `_remaining_timeout()`:** Thread-local deadline tracker initialized in `safe_fetch()` to `t0 + float(config.FETCH_TIMEOUT)`, raising `InvestigationError("Fetch deadline exceeded")` whenever remaining time `<= 0`.
- **`_resolve_addrinfo(host, port, socktype, timeout)`:** Bounds `socket.getaddrinfo(...)` via a daemon thread `join(timeout=timeout)` so stalled OS DNS lookups cannot hang past the deadline while remaining compatible with `monkeypatch.setattr(investigator.socket, "getaddrinfo", ...)`.
- **`_host_is_public(host)`:** Preserved its 1-argument signature (required by existing tests) while enforcing remaining deadline via `_deadline_state` and `_resolve_addrinfo()`.
- **`_guarded_create_connection(address, *args, **kwargs)`:** Enforces remaining deadline on DNS resolution and clamps socket `timeout` passed to `_original_create_connection(...)`, preserving full SSRF validation on every IP.
- **`safe_fetch(url, session=None)`:** Checks `_remaining_timeout()` before `_check_target(current)` on every redirect hop, passes `_remaining_timeout()` to `sess.get(...)` and any `SSLError` retry, and checks `time.perf_counter() >= deadline` inside the `resp.iter_content(...)` streaming loop, catching deadline errors gracefully in the existing handler and clearing `_deadline_state.deadline` in `finally`.

### 4.4 `experiments/phase_3/latency/benchmark_e2e_latency.py`
- Added `ROOT / "experiments" / "phase_3" / "dynamic_rendering"` to `sys.path`.
- Removed `find_chrome` (unused) and `render_with_headless_chrome` from `from phishora.investigator import ...`.
- Added `from evaluate_dynamic_rendering import render_with_headless_chrome`.

---

## 5. Tests Added (`2 Source Code/phishora_ai/tests/test_phase_a_stabilization.py`)

20 new test cases across 10 test functions:
1. `test_db_closes_connections_after_operations`: Verifies `save_scan`, `get_scan`, `recent`, `stats`, followed by immediate `db_file.unlink()` on Windows.
2. `test_db_closes_connection_and_rolls_back_on_exception`: Verifies transaction rollback and immediate `db_file.unlink()` after a simulated exception inside `_managed_connection`.
3. `test_api_rejects_invalid_json_payloads` (11 parametrized cases): Verifies HTTP `400` + `{"ok": False, "error": ...}` for JSON array, string, integer, `null`, malformed JSON, `{}`, `{"url": 123}`, `{"url": ["..."]}`, `{"url": None}`, `{"url": "...", "deep": ["auto"]}`, and `text/plain`.
4. `test_concurrent_analyzer_initialization`: Launches 12 threads behind a `threading.Barrier` calling `webapp.analyzer()`, asserting `PhishoraAnalyzer` is instantiated exactly once and all threads receive the identical instance.
5. `test_analyzer_initialization_failure_recovers`: Verifies lock release and clean recovery after an initial `PhishoraAnalyzer()` failure.
6. `test_safe_fetch_enforces_total_redirect_deadline`: Simulates slow `0.14s` redirect hops under `FETCH_TIMEOUT=0.30` and verifies bounded total time (`< 1000 ms`), shrinking per-hop timeouts, and graceful failure.
7. `test_safe_fetch_enforces_streaming_body_deadline`: Simulates slow chunked body streaming under `FETCH_TIMEOUT=0.25` and verifies graceful deadline abort.
8. `test_safe_fetch_preserves_ssrf_on_redirect`: Verifies redirects targeting `127.0.0.1` are blocked by SSRF checks.
9. `test_safe_fetch_dns_timeout_bounded`: Simulates a `1.5s` `getaddrinfo` stall under `FETCH_TIMEOUT=0.20` and verifies bounded graceful failure (`< 1000 ms`).
10. `test_e2e_latency_benchmark_imports_cleanly`: Loads `experiments/phase_3/latency/benchmark_e2e_latency.py` via `importlib` without executing `main()` and verifies `main`, `render_with_headless_chrome`, and `analyse_html` are callable.

---

## 6. Tests Executed and Actual Results

| Suite / Check | Environment / Runner | Result | Notes |
| :--- | :--- | :--- | :--- |
| `test_url_and_features.py` | Python `3.12.8` (pytest shim) | **24 passed, 0 failed** | Executed after final edits |
| `test_investigator_and_risk.py` | Python `3.12.8` (pytest shim) | **13 passed, 0 failed** | Executed after final edits |
| `test_pipeline_and_app.py` | Python `3.12.8` (pytest shim, strict `TemporaryDirectory()` cleanup) | **15 passed, 0 failed** | `TemporaryDirectory` cleanup succeeded on Windows with zero handle leaks |
| `test_phase2_improvements.py` | Python `3.12.8` (pytest shim) | **7 passed, 0 failed** | Executed after final edits |
| `test_phase_a_stabilization.py` | Python `3.12.8` (pytest shim) | **20 passed, 0 failed** | Executed after final edits |
| **Total Automated Cases** | **All 5 test modules** | **79 passed, 0 failed** | `pytest` CLI not installed globally; verified via shim matching `@pytest.mark.parametrize`, `raises`, `approx`, `monkeypatch`, `tmp_path` |
| Synthetic Lab (`demo_site/lab_server.py`) | Python `3.12.8` (`PhishoraAnalyzer`) | **5/5 passed** | `campuslibrary.org` (`Safe 5.5`), `secure-paypa1-login.xyz` (`100.0`), `northwind-traders.com` (`100.0`), `account-verify-update.top` (`100.0`), `go-short.link/x7Kp2` (`100.0`) |
| Browser Demo JS Parity | Node `v22.15.0` (`phishora-core.js`) | **50/50 sampled passed** | `featBad: 0`, `probBad: 0`, `shapBad: 0`, `maxP: 1.41e-7`, `maxS: 2.22e-6` |

*(Not executed: `benchmark_e2e_latency.py` `main()` was not run to avoid overwriting existing `experiments/phase_3/latency/` artifacts and invoking headless Chrome 10x; native `pytest` CLI was not run because `pytest` is not installed in global Python 3.12.8.)*

---

## 7. Before-Versus-After Behavior

| Area | Before Phase A | After Phase A |
| :--- | :--- | :--- |
| **SQLite (`db.py`)** | `with connect()` committed transactions but left handles open until GC (`PermissionError` on Windows temp cleanup). | `_managed_connection()` commits/rolls back AND always closes connections in `finally` with `timeout=5.0`. |
| **`POST /api/analyze`** | Non-dict JSON (`[]`, `"x"`, `123`) threw `500 AttributeError`; non-string `url` coerced via `str()`. | Rejects invalid JSON structures, non-dict payloads, missing/non-string `url`, and non-string `deep` with HTTP `400 {"ok": False, "error": ...}`. |
| **`webapp.analyzer()`** | Unsynchronized lazy init race under concurrent threads. | Double-checked locking with `_analyzer_lock`; single instance created, clean recovery on error. |
| **`investigator.safe_fetch()`** | `8.0s` timeout applied per hop (`>72s` possible over 8 redirects) + unbounded `getaddrinfo` + unbounded trickle body. | Cumulative `config.FETCH_TIMEOUT` (`8.0s`) deadline across DNS, all redirect hops, TLS retries, and streaming body. |
| **`benchmark_e2e_latency.py`** | Crashed with `ImportError: cannot import name 'find_chrome' from 'phishora.investigator'`. | Imports cleanly using `evaluate_dynamic_rendering.render_with_headless_chrome`. |

---

## 8. Remaining Issues or Limitations

1. **Uninstalled `pytest` in Global Environment:** Running native `pytest` requires creating a `.venv` and installing `requirements.txt` (or `pip install pytest>=7.4`).
2. **Thread-per-DNS Lookup Trade-off:** `_resolve_addrinfo()` bounds blocked OS `socket.getaddrinfo()` calls via a daemon thread; if an OS resolver stalls indefinitely, the daemon thread remains alive in the background until the OS resolver returns (standard Python limitation since `getaddrinfo` is not interruptible).
3. **Out-of-Scope Items Intentionally Deferred (Per Strict Rules):** Phase 2/3 model promotion (`Candidate 2B`, `page_model_xgb.json`), Headless Chrome SPA integration into `investigator.py`, `db.by_ids()` public-mode pagination, and `config.load_tuned()` caching remain for subsequent phases.

---

## 9. Commands to Reproduce the Tests

Supported Python versions (per `requirements.txt` and `Dockerfile`): **Python 3.10 – 3.13** (`pytest>=7.4` is declared in `2 Source Code/phishora_ai/requirements.txt`).

From `2 Source Code/phishora_ai/` (recommended isolated virtual environment):

```powershell
cd "2 Source Code\phishora_ai"
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m pytest -v
```

*(Linux/macOS: `source .venv/bin/activate` instead of `.venv\Scripts\Activate.ps1`.)*

To verify the synthetic lab and JS browser parity (first 50 URLs read-only, or full parity check):

```powershell
python scripts\run_lab_demo.py
node browser_demo\parity_test.js
```

---

## 10. Preservation Confirmation

- **Models:** No files in `2 Source Code/phishora_ai/models/` were modified (`url_model.json`, `page_model.json`, `risk_config.json` unchanged).
- **Training & Evaluation Pipelines:** No scripts in `2 Source Code/phishora_ai/scripts/` were modified.
- **Detection Logic & SSRF:** Stage 1 features (`40` DEPLOY), Stage 1 XGBoost + TreeSHAP, Stage 2 `25` DOM features + PortableLogReg, heuristic rule indicators, risk fusion formula, and SSRF IP/DNS-rebinding protections remain intact (`5/5` lab cases, `50/50` JS parity, `79/79` automated test cases passing).
- **Frontend:** No HTML templates or CSS files in `webapp/` or `browser_demo/` were modified.
