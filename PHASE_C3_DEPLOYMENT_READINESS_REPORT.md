# Phishora AI — Phase C3: Deployment Readiness Audit Report

**Audit Date:** 2026-12-03  
**Scope:** Read-only deployment-readiness audit of the Phase C2 Stage 2 XGBoost production integration (`2 Source Code/phishora_ai/`). No application source files, models, configurations, or existing tests were modified during this audit.  
**Final Readiness Decision:** **READY WITH CONDITIONS**

---

## Executive Summary

The Phase C2 integration of Stage 2 XGBoost (`models/page_model_xgb.json`) into Phishora AI passed all functional, model-selection, rollback, clean-environment test suite (`86 passed in 10.42s`), and live Flask HTTP smoke checks. However, deploying with full operational safety requires addressing **one documentation gap (`DEPLOYMENT.md` manual upload file list)** and respecting **three operational conditions** around HTTPS reverse-proxy termination (`SESSION_COOKIE_SECURE`), container image build verification in CI/CD, and Gunicorn worker-local rate-limiting/history window behavior.

| Audit Area | Result | Notes |
| --- | --- | --- |
| 1. Dependency Compatibility | **Verified (Boundary + Latest)** | `xgboost>=2.0` floor verified at `2.0.3` and `3.4.1` (plus `3.0.5` from Phase C/C2); intermediate releases untested. |
| 2. Model Selection Precedence & Single Load | **Verified** | Strict 4-tier precedence (`page_model_type` arg > `PHISHORA_PAGE_MODEL` > `models/risk_config.json` > default `"logreg"`), explicit failure on invalid input, single Stage 2 model loaded. |
| 3. Rollback & Packaging Verification | **Verified with Finding** | `PHISHORA_PAGE_MODEL=logreg` rolls back cleanly to `page_model.json` / `page_lr`; `Dockerfile` includes all 5 model/config files, **but `DEPLOYMENT.md` manual Hugging Face upload instructions omit `page_model_xgb.json`**. |
| 4. Clean Environment & Standard `pytest` | **Passed (86 / 86)** | Clean Python `3.12.8` venv installed `requirements.txt`; `pytest` passed `86/86` (`0` failed, `0` skipped) in `10.42s`. |
| 5. Live Flask HTTP Production Smoke Tests | **Passed** | Verified fail-fast startup guards, `/health`, `GET /`, `POST /api/analyze` (safe, phishing, SSRF block, invalid payloads `400`), `POST /` form + cookie flags, `/history`, `/api/history`, and HTTP rollback to `page_lr`. |

---

## 1. Dependency Compatibility & Model Artifact Audit

### Declared Requirements & Container Base
Inspected [requirements.txt](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/requirements.txt), [requirements-deploy.txt](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/requirements-deploy.txt), and [Dockerfile](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/Dockerfile):
- Supported Python range declared in `requirements.txt`: `3.10 - 3.13`.
- Minimum declared XGBoost version: `xgboost>=2.0`.
- Core runtime requirements: `numpy>=1.24`, `scikit-learn>=1.3`, `joblib>=1.3`, `xgboost>=2.0`, `flask>=3.0`, `requests>=2.31`, `beautifulsoup4>=4.12`, `lxml>=4.9`, `pandas>=2.0`, `matplotlib>=3.7`, `pytest>=7.4`.
- Deployment server extension (`requirements-deploy.txt`): `-r requirements.txt` and `gunicorn>=22.0`.
- Docker base image (`Dockerfile`): `FROM python:3.12-slim`.

### Serialized Model Artifacts
- Stage 1 URL model ([url_model.json](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/models/url_model.json)): `1,560,058` bytes, serialized XGBoost version `[2, 1, 4]`, `base_score: "3.7734786E-1"`, `300` trees, max depth `6`, `40` features.
- Stage 2 XGBoost model ([page_model_xgb.json](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/models/page_model_xgb.json)): `1,365,039` bytes, serialized XGBoost version `[3, 0, 5]`, scalar `base_score: "4.235754E-1"`, `300` trees, `22,122` nodes, `25` features.
- Stage 2 Logistic Regression fallback ([page_model.json](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/models/page_model.json)): `2,426` bytes (`PortableLogReg`, `C=1.0`, `25` features).
- Production risk configuration ([risk_config.json](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/models/risk_config.json)): `{"URL_WEIGHT": 0.4, "ESCALATION_THRESHOLD": 0.03, "PAGE_MODEL_TYPE": "xgb"}`.

### Cross-Version XGBoost Verification (`load_xgb` + Prediction + TreeSHAP)
Because `page_model_xgb.json` was saved under XGBoost `3.0.5` while `requirements.txt` declares `xgboost>=2.0`, loading, predicted probabilities, and TreeSHAP additivity were tested directly via `phishora.portable.load_xgb` on the `25`-feature vector extracted from [clean_url_bad_page.html](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/demo_site/pages/clean_url_bad_page.html):

| Runtime Environment | `page_model_xgb.json` `p` | TreeSHAP Bias | Additivity Error `\|p - \sigma(\sum \text{contribs})\|` | Parity vs `3.4.1` | Status |
| --- | --- | --- | --- | --- | --- |
| Clean venv: `xgboost==3.4.1`, `numpy==2.5.5` (Python `3.12.8`) | `0.999988436699` | `-0.363894164562` | `4.068e-08` | Baseline | **Tested & Passed** |
| Floor venv: `xgboost==2.0.3`, `numpy==1.26.4` (Python `3.12.8`) | `0.999988436699` | `-0.363894164562` | `4.069e-08` | `p_diff = 0.000e+00`, `max_contrib_diff = 4.768e-07` | **Tested & Passed** (`url_model.json` zero-vector probe `p0=0.808033` also succeeded) |
| Host Python (Phase C/C2): `xgboost==3.0.5` (Python `3.12.8`) | Full test eval `F1=0.99531` | `-0.36389416456222534` | Verified in `test_stage2_xgb_integration.py` | Baseline serialization version | **Tested & Passed** |
| Intermediate versions (`2.0.0`–`2.0.2`, `2.1.x`, `3.1.x`–`3.3.x`) | — | — | — | — | **Not Tested** (compatibility not claimed beyond tested versions) |

**Exact clean-venv resolved package versions (`pip list --format=freeze` in Python `3.12.8`):**  
`Flask==3.1.3`, `Jinja2==3.1.6`, `MarkupSafe==3.0.4`, `Werkzeug==3.1.9`, `beautifulsoup4==4.15.0`, `blinker==1.9.0`, `certifi==2026.11.20`, `charset-normalizer==3.5.3`, `click==8.5.1`, `cloudpickle==3.1.3`, `colorama==0.4.6`, `contourpy==1.4.0`, `cycler==0.12.1`, `fonttools==4.69.1`, `idna==3.20`, `iniconfig==2.3.1`, `itsdangerous==2.2.0`, `joblib==1.6.0`, `kiwisolver==1.5.1`, `lxml==6.2.1`, `matplotlib==3.11.2`, `narwhals==2.30.0`, `numpy==2.5.5`, `packaging==26.4`, `pandas==3.1.2`, `pillow==13.0.0`, `pluggy==1.7.0`, `Pygments==2.21.0`, `pyparsing==3.3.3`, `pytest==9.2.0`, `python-dateutil==4.0.0`, `requests==2.34.2`, `scikit-learn==1.9.1`, `scipy==1.18.1`, `soupsieve==4.1.4`, `threadpoolctl==3.8.0`, `typing_extensions==4.16.0`, `tzdata==2026.6`, `urllib3==2.8.0`, `xgboost==3.4.1`.

---

## 2. Model Selection Precedence & Single-Load Verification

Verified [config.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/config.py) and [pipeline.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/pipeline.py) (`PhishoraAnalyzer.__init__`) via instrumented loader call counting:

1. **Default (`models/risk_config.json` active `"PAGE_MODEL_TYPE": "xgb"`, no env var, no constructor arg):**  
   Loads `page_xgb` (`PortableXGB`). Call counts: `{'url_xgb': 1, 'page_xgb': 1, 'page_lr': 0}`.
2. **`PHISHORA_PAGE_MODEL=logreg` overrides `models/risk_config.json`:**  
   Loads `page_lr` (`PortableLogReg`). Call counts: `{'url_xgb': 1, 'page_xgb': 0, 'page_lr': 1}`.
3. **Explicit constructor argument `PhishoraAnalyzer(page_model_type="xgb")` overrides `PHISHORA_PAGE_MODEL=logreg`:**  
   Loads `page_xgb` (`PortableXGB`). Call counts: `{'url_xgb': 1, 'page_xgb': 1, 'page_lr': 0}`.
4. **Fallback when `risk_config.json` omits `PAGE_MODEL_TYPE` and env/arg are unset (`config.PAGE_MODEL_TYPE` default):**  
   Loads `page_lr` (`PortableLogReg`). Call counts: `{'url_xgb': 1, 'page_xgb': 0, 'page_lr': 1}`.
5. **Invalid configuration rejection:**  
   - Invalid constructor arg `page_model_type="rf"` -> raises `ValueError: Unsupported Stage-2 PAGE_MODEL_TYPE: ...`
   - Invalid environment variable `PHISHORA_PAGE_MODEL="bad"` -> raises `ValueError: Unsupported Stage-2 PAGE_MODEL_TYPE: ...`

Only **one** Stage 2 model is loaded per `PhishoraAnalyzer` instance. Note that in [app.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/webapp/app.py), `_analyzer` is cached as a process-level singleton behind a double-checked lock, so changing `PHISHORA_PAGE_MODEL` or `models/risk_config.json` takes effect only after restarting/redeploying the server workers.

---

## 3. Rollback & Deployment Packaging Verification

### Rollback Mechanism
- **Env rollback (`PHISHORA_PAGE_MODEL=logreg`):** Verified in both Python unit/precedence checks and live Flask HTTP requests (`POST /api/analyze` returned `"page_model": "page_lr"` while preserving `"model": "xgb"` for Stage 1).
- **Restore XGBoost (`PHISHORA_PAGE_MODEL=xgb` or unset with shipped `models/risk_config.json`):** Verified in both Python and live HTTP (`POST /api/analyze` returned `"page_model": "page_xgb"`).

### Docker & Documentation Packaging Check
- **Dockerfile ([Dockerfile](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/Dockerfile)):** Line 16 explicitly copies all required artifacts:  
  `COPY models/url_model.json models/url_model_meta.json models/page_model.json models/page_model_xgb.json models/risk_config.json ./models/`  
  Both `page_model_xgb.json` and `page_model.json` are included inside the image, enabling instant rollback via the `PHISHORA_PAGE_MODEL=logreg` environment variable without rebuilding the container. Non-root user (`phishora`), `PHISHORA_PUBLIC=1`, `PORT=7860`, SQLite path `PHISHORA_DB=/app/var/phishora_history.sqlite3`, and `gunicorn --chdir webapp app:app --bind 0.0.0.0:${PORT} --workers 2 --threads 4 --timeout 30 --access-logfile -` are configured.
- **Docker Execution Note:** Docker CLI `29.9.3` is installed on the audit host, but the Docker Desktop daemon was not running (`docker info` exited with code `1`), so a full `docker build` / container run test was **not executed** in this audit.
- **Documentation Defect ([DEPLOYMENT.md](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/DEPLOYMENT.md), lines 26–27):** Option A (manual web upload to Hugging Face Spaces) states:  
  > `` `Dockerfile`, `requirements.txt`, `requirements-deploy.txt`, `phishora/`, `webapp/`, and from `models/` the four files `url_model.json`, `url_model_meta.json`, `page_model.json`, `risk_config.json`. ``  
  It **omits `page_model_xgb.json`**. Because `models/risk_config.json` specifies `"PAGE_MODEL_TYPE": "xgb"`, following Option A literally would omit `page_model_xgb.json` from the uploaded Space repo and cause Docker `COPY` (or `PhishoraAnalyzer` initialization) to fail.

---

## 4. Clean Environment Reproducibility & Standard `pytest`

Created a fresh temporary Python `3.12.8` virtual environment, installed dependencies strictly from `2 Source Code\phishora_ai\requirements.txt`, and executed the full suite (then deleted all temporary virtual environments):

```powershell
python -m pytest "2 Source Code\phishora_ai\tests" -p no:cacheprovider -v
```

- **Result:** **`86 passed in 10.42s`** (`0` failed, `0` skipped, exit code `0`).
- Covers:
  - `test_investigator_and_risk.py` (`13` tests, including SSRF protection & DNS rebinding checks)
  - `test_phase2_improvements.py` (`7` tests)
  - `test_phase_a_stabilization.py` (`25` tests, including DB cleanup, invalid JSON handling, concurrent initialization lock recovery, and streaming/redirect deadlines)
  - `test_pipeline_and_app.py` (`10` tests, including security headers, rate limiting, secret-key requirement, per-visitor history)
  - `test_stage2_xgb_integration.py` (`7` tests, including scalar `base_score`, deterministic parity, TreeSHAP additivity, explicit artifact failure, Stage 1 preservation)
  - `test_url_and_features.py` (`24` tests)

---

## 5. Live Flask HTTP Production Smoke Tests

Executed against live Flask server subprocesses (`webapp.app`) backed by isolated temporary SQLite databases inside the clean `Python 3.12.8` / `xgboost==3.4.1` virtual environment:

1. **Startup Security Fail-Fast Checks (`PHISHORA_PUBLIC=1`):**
   - `PHISHORA_PUBLIC=1` without `PHISHORA_SECRET_KEY` -> exited with code `1` (`RuntimeError: Set PHISHORA_SECRET_KEY to a long random string for a public deployment`).
   - `PHISHORA_PUBLIC=1` + `PHISHORA_SECRET_KEY` + `PHISHORA_ALLOW_PRIVATE=1` -> exited with code `1` (`RuntimeError` refusing private hosts in public mode).
2. **Public Mode Default (`PHISHORA_PUBLIC=1`, `PHISHORA_PAGE_MODEL` unset -> `risk_config.json` `"xgb"`):**
   - `GET /health` -> `200`, `{'status': 'ok', 'version': '1.0.0'}`
   - `GET /` -> `200`, HTML UI form present (`<form`)
   - `POST /api/analyze` (`{"url": "https://www.wikipedia.org/", "deep": "never"}`) -> `200`, `verdict: "Safe"`, `score: 15.0`, `model: "xgb"`, `page_model: "page_xgb"`, `stage2_fetched: False`
   - `POST /api/analyze` (`{"url": "http://paypal-secure-login-verify.tk/account/confirm?id=99182", "deep": "never"}`) -> `200`, `verdict: "Phishing"`, `score: 100.0`, `model: "xgb"`, `page_model: "page_xgb"`
   - `POST /api/analyze` SSRF test (`{"url": "http://127.0.0.1/", "deep": "always"}`) -> `200`, `stage2_fetched: False`, `page_model: "page_xgb"`, note `"The page could not be fetched (Refusing to fetch a private/loopback address (SSRF protection)); the decision is based on the URL only."`
   - Invalid payloads (`[]`, malformed JSON `"{bad"`, non-string `{"url": 123}`) -> `400`, `400`, `400`
   - `POST /` form (`url=https://github.com/`, `deep=never`) -> `200`, `Set-Cookie` contains `Secure; HttpOnly; Path=/; SameSite=Lax`
   - `GET /history` -> `200`; `GET /api/history` -> `404` (intentionally disabled in `PUBLIC=1` mode)
3. **Public Mode HTTP Rollback (`PHISHORA_PUBLIC=1`, `PHISHORA_PAGE_MODEL=logreg`):**
   - `POST /api/analyze` (`https://www.wikipedia.org/`, `deep="never"`) -> `200`, `verdict: "Safe"`, `score: 15.0`, `model: "xgb"`, `page_model: "page_lr"`, `stage2_fetched: False`
4. **Local Mode (`PHISHORA_PUBLIC=0`, `PHISHORA_PAGE_MODEL=xgb`):**
   - `POST /api/analyze` (`https://www.wikipedia.org/`, `deep="never"`) -> `200`, `model: "xgb"`, `page_model: "page_xgb"`
   - `POST /` form (`https://github.com/`, `deep="never"`) + `GET /history` -> `200`, rendered history includes `"github.com"`
   - `GET /api/history` -> `200`, JSON array returned (`2` recorded scans)

---

## 6. Unresolved Deployment Risks & Conditions

1. **Documentation Gap (`DEPLOYMENT.md`):** Update Option A manual Hugging Face upload instructions (lines 26–27 of `DEPLOYMENT.md`) to include `models/page_model_xgb.json` alongside `url_model.json`, `url_model_meta.json`, `page_model.json`, and `risk_config.json` before anyone follows the manual UI upload workflow.
2. **HTTPS Required for Public Visitor History Cookies:** In `PHISHORA_PUBLIC=1`, [app.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/webapp/app.py) sets `SESSION_COOKIE_SECURE=True`. Clients accessing the public server over plain `http://` will not send back the session cookie on `GET /history`, so public deployments must terminate TLS in front of Gunicorn (as Render and Hugging Face Spaces do by default).
3. **Gunicorn Worker-Local Rate Limiter & Shared History Window:** As configured in `Dockerfile` (`--workers 2`), in-memory rate-limit counters (`_hits` in `webapp/app.py`) are per-worker (effective `2×` limit across 2 workers, reset on restart). Additionally, `PUBLIC=1` `/history` queries recent rows globally (`db.recent(500)`) before filtering by cookie `session["mine"]`, meaning an individual visitor's older scans drop out of `/history` once more than 500 global scans occur afterward.
4. **Container Image Build Not Executed on Audit Host:** `Dockerfile` was verified by inspection, while `docker build` + container boot remains to be executed on the CI/CD builder or host with an active Docker daemon.
5. **XGBoost Version Pinning Consideration:** While `xgboost==2.0.3`, `3.0.5`, and `3.4.1` all loaded `page_model_xgb.json` cleanly, untested intermediate releases (`2.1.x`, `3.1.x`–`3.3.x`) remain unverified. Deployments should record/pin the exact verified runtime dependency version (e.g., `3.0.5` or `3.4.1`) if reproducible builds are required.

---

## Final Readiness Decision

**Decision: `READY WITH CONDITIONS`**

Phishora AI with Stage 2 XGBoost (`page_model_xgb.json`) is functionally ready for production container deployment (`Dockerfile` / Render / automated builds with TLS and `PHISHORA_SECRET_KEY`), subject to:
1. Updating `DEPLOYMENT.md` Option A to list `page_model_xgb.json` before using manual Hugging Face UI uploads.
2. Running behind HTTPS when `PHISHORA_PUBLIC=1` and performing a container `docker build` + `/health` smoke check in the target Docker runtime.
3. Retaining `PHISHORA_PAGE_MODEL=logreg` + worker restart as the verified single-variable rollback procedure.
