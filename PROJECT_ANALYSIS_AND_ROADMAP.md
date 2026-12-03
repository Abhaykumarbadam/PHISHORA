# Phishora AI — Complete Technical Reverse-Engineering & Handover Report

**Document Purpose:** Senior Technical Handover, Architecture Reverse-Engineering, Implementation Audit, and Roadmap  
**Workspace Root:** `c:\Users\Madhu\Documents\PHISHORA`  
**Git HEAD (`main`):** `4f233967967784ba1204af863575ea95a8376eb3`  
**Inspection Mode:** Strictly read-only investigation of source code, model artifacts, datasets, tests, and execution behavior (zero source files modified).

> [!IMPORTANT]
> **Critical Discovery — Divergent Codebase vs. Phase 2/3 Reports:**  
> A thorough source-level audit reveals that the active production application under `2 Source Code/phishora_ai/` is still at its initial baseline commit (`0ac4f32`). Meanwhile, commit `3253e6c` added standalone research experiments (`experiments/phase_1_dataset_audit/`, `experiments/phase_2/`, `experiments/phase_3/`), acceptance reports (`reports/PHASE_1_FINAL_REPORT.md`, `PHASE_2_FINAL_REPORT.md`, `PHASE_3_FINAL_REPORT.md`), and four orphaned Python 3.10 bytecode files in `2 Source Code/phishora_ai/phishora/__pycache__/`, **without promoting or merging the Phase 2/3 runtime source changes** into `phishora/` or `webapp/`. Consequently, features described as "completed" in `reports/PHASE_3_FINAL_REPORT.md` (Headless Chrome SPA fallback in `phishora/investigator.py`, `XGBoost` Stage-2 page model loading in `phishora/pipeline.py`, Candidate 2B promotion to `models/`, and `tests/test_phase3_improvements.py`) are **not present in the active source code** on `main`, and `experiments/phase_3/latency/benchmark_e2e_latency.py` currently fails with `ImportError` on `find_chrome`.

---

## 1. Project Overview

**Phishora AI** (`__version__ = "1.0.0"`) is a **hybrid, explainable phishing website detection system** originally developed as a B.Tech Computer Science and Engineering final-year project and later extended with three structured R&D audit/optimization phases (`experiments/` and `reports/`).

The repository is simultaneously:
1. **A deployable Flask web application + REST API** (`2 Source Code/phishora_ai/webapp/app.py`) backed by a modular Python ML/investigation library (`2 Source Code/phishora_ai/phishora/`) and SQLite persistence.
2. **A zero-backend client-side JavaScript Stage-1 demo** (`2 Source Code/phishora_ai/browser_demo/` and `5 Demo/Phishora_Demo_offline.html`) that runs exact XGBoost + TreeSHAP URL scoring directly inside the browser.
3. **A reproducible ML research & academic submission archive** (`1 Thesis/`, `3 Dataset/`, `4 Trained Models and Results/`, `6 Seminar and Presentation/`, `7 System Architecture/`, `8 Module/`, `9 Design Diagrams/`, `Demo/`, `experiments/`, `reports/`).

---

## 2. Actual Product Objective

### 2.1 Problem Solved
URL-only phishing detectors miss phishing sites hosted on clean/compromised domains (e.g., `clean_url_bad_page.html`), while full page-crawling scanners incur high network latency, SSRF exposure, and false alarms when sites return bot-challenge walls (HTTP 403/429, Cloudflare) or require JavaScript hydration (SPAs). Furthermore, black-box scores do not tell users *why* a link is dangerous.

Phishora AI solves this via a **two-stage cascaded architecture**:
- **Stage 1 (Fast Lexical/Structural URL Triage):** Evaluates 40 non-shortcut URL features (excluding `is_https` and `has_www` to prevent dataset shortcut evasion) using an XGBoost classifier with zero network access, producing $P_{\text{url}}$ and exact TreeSHAP reasons.
- **Stage 2 (Controlled Passive Webpage Investigation):** Escalates only when $P_{\text{url}} \ge \tau$ (currently $\tau = 0.03$, or forced via `deep="always"`). Fetches the page passively (`GET` only, no form submission, no JS execution in production `investigator.py`, strict SSRF socket guard, $\le 8$ redirects, $\le 2\text{ MB}$, $8\text{ s}$ timeout), checks a **Reliability Gate** (`page_reliability`), extracts 25 formatting-independent DOM features + deterministic security rule `Indicator`s, and scores $P_{\text{page}}$ with Linear SHAP explanations.
- **Evidence Fusion Risk Engine:** Combines $P_{\text{url}}$, $P_{\text{page}}$, and rule points into a $0\text{--}100$ risk score and classifies into `Safe`, `Suspicious`, or `Phishing` with plain-language explanations.

### 2.2 Intended Users
1. **End users / non-technical visitors** checking suspicious links from email, SMS, or chat via the web UI (`/`) or the offline browser demo (`browser_demo/index.html`).
2. **Security integrators / automated tools** querying `POST /api/analyze` programmatically.
3. **Academic evaluators & researchers** reproducing dataset splits, ablation studies, live false-positive audits, and Phase 1–3 model benchmarks.

### 2.3 Expected End-to-End User Journey
1. User submits a URL on `/` (choosing `auto`, `always`, or `never` page inspection) or calls `POST /api/analyze`.
2. Backend normalizes and validates the URL (`http`/`https` only, IDN -> punycode, PSL registered-domain extraction).
3. Stage 1 computes 40 URL features, runs XGBoost, and extracts top 6 TreeSHAP attributions.
4. If escalated (`deep == "always"` or $P_{\text{url}} \ge \tau$), Stage 2 performs SSRF-guarded HTTP fetch + DOM/brand/form/redirect parsing + Reliability Gate filtering.
5. `risk_engine.fuse()` computes final score ($0\text{--}100$) and verdict (`Safe` $< 35$, `Suspicious` $35\text{--}64.9$, `Phishing` $\ge 65$; note documentation discrepancy in Section 10).
6. Result is persisted to SQLite (`scans` table), linked to visitor cookie in public mode, and rendered with URL anatomy dissection ("Where this link really goes"), top SHAP/rule reasons, detected forms, and all 40 URL features.

### 2.4 Confirmed Functionality vs. Assumptions
- **Confirmed (Code + Execution):** Stage 1 XGBoost inference + TreeSHAP, Stage 2 passive `requests` + BeautifulSoup investigation, SSRF DNS-rebinding-safe socket guard, Reliability Gate, PortableLogReg Stage-2 scoring, Risk Engine fusion, SQLite persistence, Flask UI/API, and JS browser Stage-1 parity.
- **Unintegrated / Research-Only (Confirmed in `experiments/` only, absent in runtime `phishora/`):** Headless Chrome SPA rendering, `XGBoost` Stage-2 page model runtime switching, Candidate 2B URL model promotion, and `test_phase3_improvements.py`.

---

## 3. Complete Technology Stack

| Layer | Technology / Library | Version (Requirements / Installed) | Purpose & Evidence |
| :--- | :--- | :--- | :--- |
| **Language (Backend/ML)** | Python | `3.10–3.13` spec; **`3.12.8`** active locally | Core library, Flask server, training/eval scripts (`requirements.txt`, `Dockerfile` uses `python:3.12-slim`) |
| **Web Framework** | Flask | `>=3.0` (`3.1.0` local) | Web UI (`/` `/history` `/about` `/scan/<id>`) and JSON API (`webapp/app.py`) |
| **WSGI Server** | Gunicorn | `>=22.0` (`26.0.0` local) | Production server (`Dockerfile`, `Procfile`: `--workers 2 --threads 4 --timeout 30`) |
| **ML Inference & Training** | XGBoost | `>=2.0` (`3.0.5` local) | Stage-1 URL classifier + native `pred_contribs=True` TreeSHAP (`portable.py`, `explain.py`, `models.py`) |
| **ML / Preprocessing** | scikit-learn, NumPy, pandas, joblib | `sklearn 1.6.1`, `numpy 2.2.6` (via reqs), `pandas 2.2.3`, `joblib 1.4.2` | Model comparison, `StratifiedGroupKFold`, scaling, data prep (`models.py`, `scripts/`) |
| **HTML & Network** | requests, urllib3, BeautifulSoup4, lxml | `requests 2.32.3`, `bs4 4.15.0` | Passive HTTP fetch, manual redirects, SSRF socket hook, DOM extraction (`investigator.py`) |
| **Database** | SQLite (`sqlite3` stdlib) | Built-in | Scan history & full JSON result audit log (`phishora/db.py`) |
| **Frontend (Web App)** | Jinja2, HTML5, Vanilla CSS | Server-rendered | Zero-JS server UI (`script-src 'none'` CSP in `webapp/app.py`) |
| **Client-Side Demo** | Vanilla ES6+ JavaScript | Node `v22.15.0` local | Pure JS Stage-1 port (`browser_demo/phishora-core.js`, `index.html`) |
| **Testing & Figures** | pytest (`>=7.4`, **not installed locally**), Matplotlib (`>=3.7`) | — | Automated tests (`tests/`), thesis plots (`make_figures.py`) |
| **Container / PaaS** | Docker, Render, Hugging Face Spaces | — | `Dockerfile`, `render.yaml`, `deploy/huggingface/README.md` |

---

## 4. Folder and File Structure Explanation

The repository contains **four distinct functional zones** plus duplicated academic distribution mirrors:

```text
PHISHORA/
├── 2 Source Code/
│   ├── RUN_ME_Windows.bat                  # Windows CD-to-%USERPROFILE%\Phishora_AI installer/launcher
│   └── phishora_ai/                        # PRIMARY ENGINEERING ROOT
│       ├── phishora/                       # Core Python package (12 modules + public_suffix_list.dat + 4 stale .pyc)
│       ├── webapp/                         # Flask app (app.py, static/style.css, 4 Jinja2 templates)
│       ├── models/                         # Shipped baseline models (4 active JSON + 3 joblib + 2 archival JSON)
│       ├── browser_demo/                   # Static JS Stage-1 demo + parity harness (7 files)
│       ├── demo_site/                      # Safe synthetic HTTP test lab (lab_server.py + 4 HTML fixtures)
│       ├── scripts/                        # 18 training, eval, data prep, live-test, figure scripts + live_test/
│       ├── tests/                          # 4 pytest files (59 total test cases across 4 files)
│       ├── data/processed/                 # Canonical 305k corpus + 234k pages + 10k external holdout (.csv.gz)
│       ├── data/raw/README.txt             # Points to 3 Dataset/raw/
│       ├── results/                        # Baseline CSV/JSON metrics + 14 PNG figures
│       ├── docs/                           # 21 diagrams (.dot/.mmd/.png) + 11 UI screenshots
│       ├── deploy/huggingface/README.md    # HF Spaces Docker frontmatter
│       └── Dockerfile, Procfile, render.yaml, requirements*.txt, run_all.{sh,bat}, DEPLOYMENT.md, README.md
│
├── 3 Dataset/                              # Raw datasets (5 files) + mirror of data/processed/
├── 4 Trained Models and Results/           # Exact mirror of phishora_ai/models/ & results/ + Phishora_live_test{,2}/
├── 5 Demo/                                 # Single-file Phishora_Demo_offline.html (1.04 MB) + mirrored diagrams/screenshots
├── 1 Thesis/, 6 Seminar.../, 7 System.../, 8 Module/, 9 Design.../, Demo/   # Academic thesis (.docx/.tex/.pdf), PPTX, IEEE paper
│
├── experiments/                            # STANDALONE PHASE 1–3 RESEARCH ARTIFACTS (UNINTEGRATED INTO phishora_ai)
│   ├── phase_1_dataset_audit/              # Raw/domain leakage audits + reconstructed datasets
│   ├── phase_2/                            # Baseline repro, URL/Page candidate search, hybrid grid, robustness, final_models/
│   └── phase_3/                            # Dynamic rendering, TreeSHAP benchmark, hybrid profiles, latency, robustness, final_models/
├── reports/                                # PHASE_1_FINAL_REPORT.md, PHASE_2_FINAL_REPORT.md, PHASE_3_FINAL_REPORT.md
├── PROJECT_INVENTORY.md                    # Earlier Nov 17 audit snapshot (pre-Phase 3)
└── README.txt                              # CD distribution index
```

### Unused, Duplicate, and Legacy Assets Identified
- **Exact Mirrors:** `4 Trained Models and Results/models/` $\equiv$ `2 Source Code/phishora_ai/models/` (verified by SHA-256); `4 Trained Models and Results/results/` $\equiv$ `2 Source Code/phishora_ai/results/`; `3 Dataset/processed/` $\equiv$ `2 Source Code/phishora_ai/data/processed/`; `5 Demo/{diagrams,screenshots}` $\equiv$ `docs/{diagrams,screenshots}`; `Demo/figures/` $\equiv$ `results/figures/`.
- **Duplicate Script:** `scripts/live_test/live_fetch.py` is identical to `scripts/live_fetch.py` (and duplicated again in `4 Trained Models and Results/Phishora_live_test{,2}/`).
- **Archival / Unused Runtime Models:** `models/url_model_full.joblib` (42-feature shortcut ablation), `models/page_model_27feat.json` & `models/risk_config_27feat.json` (used only by `scripts/analyze_live.py` for baseline comparison).
- **Orphaned Bytecode:** `2 Source Code/phishora_ai/phishora/__pycache__/*.cpython-310.pyc` (committed in `3253e6c`; compiled from modified Python 3.10 Phase 3 files that were never committed as `.py`).

---

## 5. System Architecture

### 5.1 End-to-End Request & Pipeline Architecture

```mermaid
flowchart TD
    U["User / API Client"] -->|POST / or /api/analyze| W["Flask App (webapp/app.py)<br/>Rate Limit + Security Headers + Session"]
    W -->|"analyze(raw_url, deep)"| P["PhishoraAnalyzer (phishora/pipeline.py)"]
    P -->|"1. normalize_url + parse_url + PSL"| UU["url_utils.py"]
    UU -->|InvalidURLError| W
    P -->|"2. extract_features (40 DEPLOY)"| F["features.py + brand.py"]
    F -->|"3. predict_proba + TreeSHAP"| S1["PortableXGB (url_model.json)<br/>+ explain.py"]
    S1 -->|"4. Escalation Gate<br/>deep=='always' OR p_url >= tau (0.03)"| G{"Escalate to Stage 2?"}
    G -->|No| RE["risk_engine.fuse()<br/>base = 100 * p_url"]
    G -->|Yes| INV["investigator.investigate()"]
    INV -->|"safe_fetch: SSRF socket guard<br/>GET, <=8 redir, <=2MB, 8s"| NET[("Target Website<br/>or Lab Server")]
    NET -->|HTML| DOM["analyse_html: 25 DOM features<br/>+ Rule Indicators"]
    DOM --> REL{"page_reliability()<br/>HTTP >=400 / WAF / 202?"}
    REL -->|Unreliable| NETIND["Keep NETWORK_INDICATORS only<br/>p_page = None"]
    REL -->|Reliable| S2["PortableLogReg (page_model.json)<br/>+ Linear SHAP"]
    S2 --> RE2["risk_engine.fuse()<br/>base = 100*(0.4*p_url + 0.6*p_page) + rules"]
    NETIND --> RE
    RE --> DB[("SQLite (phishora_history.sqlite3)<br/>phishora/db.py")]
    RE2 --> DB
    DB --> W
```

### 5.2 Architectural Gaps Between Shipped App and Phase 3 Research

```mermaid
flowchart LR
    subgraph Active["Active Production Runtime (2 Source Code/phishora_ai/)"]
        A1["models/url_model.json (300 trees, depth 6)"]
        A2["models/page_model.json (PortableLogReg C=1.0)"]
        A3["investigator.py (Passive requests + BS4 ONLY)"]
        A4["pipeline.py (PortableLogReg / joblib page loader)"]
    end
    subgraph Unintegrated["Experiments Only (experiments/phase_3/)"]
        P1["final_models/url_model.json (Candidate 2B, 450 trees, depth 8)"]
        P2["final_models/page_model_xgb.json (XGBoost Page, 99.53% F1)"]
        P3["dynamic_rendering/evaluate_dynamic_rendering.py (Headless Chrome SPA fallback)"]
        P4["final_models/risk_config.json (PAGE_MODEL_TYPE='xgb', ENABLE_HEADLESS_FALLBACK=true)"]
    end
    P1 -. "Not promoted" .-> A1
    P2 -. "Not supported by pipeline.py" .-> A2
    P3 -. "Not in investigator.py (breaks benchmark_e2e_latency.py)" .-> A3
    P4 -. "Keys ignored by config.py/pipeline.py" .-> A4
```

### 5.3 Key Cross-Cutting Mechanisms
- **SSRF Protection (`investigator.py` lines 178–247):** Monkey-patches `urllib3.util.connection.create_connection` at import time (`_guarded_create_connection`). Resolves DNS once via `socket.getaddrinfo`, rejects any private/loopback/link-local/reserved/multicast/unspecified IP (`_ip_is_public`), and connects directly to the validated IP (`infos[0][4][0]`) to eliminate TOCTOU DNS-rebinding windows, while setting `sess.trust_env = False`. Each redirect hop is manually re-checked via `_check_target()`.
- **Dual-Mode Portability (`portable.py`):** Avoids `scikit-learn`/`xgboost` pickle version lock-in (verified by `joblib` unpickling warnings from sklearn `1.9.1` -> `1.6.1`) by serializing Stage 1 to XGBoost native JSON and Stage 2 to custom `PortableLogReg` JSON.
- **Public vs. Local Deployment Mode (`webapp/app.py`):** `PHISHORA_PUBLIC=1` requires `PHISHORA_SECRET_KEY`, forbids `PHISHORA_ALLOW_PRIVATE=1`, enables `HttpOnly`/`Secure` cookies, enforces sliding-window per-IP rate limiting (`RATE_LIMIT=20/min`), restricts `/history` & `/scan/<id>` to session-stored scan IDs, and returns `404` on `/api/history`.

---

## 6. Module-by-Module Explanation

### Core Package (`2 Source Code/phishora_ai/phishora/`)
1. **`__init__.py` (11 lines):** Defines `__version__ = "1.0.0"`. (Note: `PROJECT_INVENTORY.md` inaccurately claimed it exports `PhishoraAnalyzer`, `safe_parse`, `extract_features`; `__all__` only contains `["__version__"]`.)
2. **`config.py` (72 lines):** Paths (`ROOT`, `MODEL_DIR`, `DB_PATH`, `PSL_PATH`), defaults (`ESCALATION_THRESHOLD=0.03`, `SAFE_UPPER=35.0`, `PHISHING_LOWER=65.0`, `URL_WEIGHT=0.25`), fetch limits (`FETCH_TIMEOUT=8.0`, `MAX_REDIRECTS=8`, `MAX_CONTENT_BYTES=2_000_000`), and `load_tuned()`/`get()` reading `models/risk_config.json` dynamically.
3. **`url_utils.py` (205 lines):** `normalize_url()`, `parse_url()`, `safe_parse()`, `registered_domain()`, `split_host()` (implements Mozilla Public Suffix List rules, wildcards, exceptions with `@lru_cache(200_000)`), `is_ip_address()` (IPv4/IPv6 + hex/decimal IPv4), IDN punycode normalization, and `shannon_entropy()`.
4. **`brand.py` (146 lines):** Dictionary of 57 protected `BRANDS` mapped to official registered domains, homoglyph substitution (`deconfuse()`), `levenshtein()` edit distance, `brands_mentioned()`, and `analyse_url_brands()` returning `BrandFinding(impersonated, lookalike_of, lookalike_distance)`.
5. **`features.py` (178 lines):** Extracts 42 lexical/structural features (`FEATURE_NAMES`) on the URL core (host without `www.` + path + query), and defines `DEPLOY_FEATURE_NAMES` (40 features excluding `is_https`, `has_www`) + `extract_batch()`.
6. **`models.py` (130 lines):** Scikit-learn/XGBoost model factory (`logreg`, `dtree`, `rf`, `svm`, `xgb`), `PARAM_GRIDS`, `compute_metrics()` (`Metrics` dataclass), and `joblib` save/load helpers.
7. **`portable.py` (86 lines):** `PortableLogReg` (log1p + standardization + sigmoid + `contributions()` linear SHAP) and `PortableXGB` (`Booster` JSON wrapper; lacks a `contributions()` method).
8. **`explain.py` (109 lines):** `tree_shap_xgb()` (uses `booster.predict(dm, pred_contribs=True)`), `linear_shap()`, `contributions()`, `describe()`, and `top_reasons()`. Provides natural-language `_TEMPLATES` (18 URL features) and `_NEG_TEMPLATES` (12 URL features); all 25 page features fall back to `"{description} = {value}"`.
9. **`investigator.py` (496 lines):** `safe_fetch()`, `analyse_html()`, `page_reliability()`, `investigate()`, `page_vector()`, `PageReport` and `Indicator` dataclasses. Extracts 27 DOM features (`PAGE_FEATURE_NAMES`), slices to 25 active `PAGE_MODEL_FEATURES` (omitting `line_of_code`, `largest_line_length`), and generates 14 rule `Indicator` codes (`PASSWORD_FORM`, `CREDENTIALS_TO_OTHER_DOMAIN` [critical, 20], `EXTERNAL_FORM_ACTION` [10], `PASSWORD_OVER_HTTP` [10], `HIDDEN_IFRAME` [8], `IFRAME` [1], `PAGE_REDIRECT` [4], `OBFUSCATED_JS` [5], `RIGHT_CLICK_DISABLED` [3], `POPUP` [2], `NO_TITLE` [1], `BRAND_IMPERSONATION` [critical, 20], `BRAND_MENTION` [6], `BRAND_IN_LOGIN_PAGE` [10], `CROSS_DOMAIN_REDIRECT` [6], plus fetch-level `TLS_CERTIFICATE_ERROR` [10], `LONG_REDIRECT_CHAIN` [4], `HTTP_ERROR` [0]).
10. **`risk_engine.py` (57 lines):** `verdict_for()` and `fuse()`: computes $100 \times (\alpha P_{\text{url}} + (1-\alpha) P_{\text{page}})$ when `p_page is not None` else $100 \times P_{\text{url}}$, adds rule points capped at `RULE_POINTS_CAP=30.0`, clamps to `[0, 100]`, and enforces `CRITICAL_FLOOR=80.0` if any indicator has `severity == "critical"`.
11. **`pipeline.py` (106 lines):** `PhishoraAnalyzer` class orchestrating init, `stage1()`, `stage2()`, and `analyze(raw_url, deep="auto")`.
12. **`db.py` (62 lines):** SQLite persistence (`connect()`, `save_scan()`, `recent()`, `get_scan()`, `stats()`).

### Web Application (`2 Source Code/phishora_ai/webapp/`)
- **`app.py` (216 lines):** Flask routes (`/` GET/POST, `/scan/<id>`, `/history`, `/about`, `POST /api/analyze`, `GET /api/history`, `GET /health`), proxy-aware `client_ip()`, in-memory `rate_limited()`, cookie-scoped `remember()`/`visible()`, CSP/security headers, and `url_parts()`.
- **`templates/{base,index,history,about}.html` & `static/style.css`:** Accessible responsive server-rendered UI with zero client-side JavaScript (`script-src 'none'`).

### Client-Side Demo & Synthetic Lab
- **`browser_demo/{phishora-core.js, index.html, phishora_data.json, model.json, parity_test.js, parity_ref.json, parity_result.json}`:** Line-by-line JS port of `url_utils`, `brand`, `features`, XGBoost inference, and recursive TreeSHAP (`treeShap`).
- **`5 Demo/Phishora_Demo_offline.html` (1.04 MB):** Self-contained offline HTML bundle of the browser demo.
- **`demo_site/lab_server.py` + `pages/*.html`:** Host-header-routed synthetic Flask server serving 5 inert test domains (`www.campuslibrary.org`, `secure-paypa1-login.xyz`, `www.northwind-traders.com`, `account-verify-update.top`, `go-short.link` -> 302 redirect).

### Scripts & Experiments
- **`2 Source Code/phishora_ai/scripts/`:** Complete reproducible pipeline (`download_data.py`, `harvest_benign_links.py`, `prepare_data.py`, `train_url_models.py`, `refit_chosen.py`, `train_page_model.py`, `export_models.py`, `evaluate_pipeline.py`, `cross_validate.py`, `sanity_urls.py`, `make_figures.py`, `run_lab_demo.py`, `live_fetch.py`, `analyze_live.py`, `live_fidelity.py`, `export_browser_demo.py`, `take_screenshots.py`).
- **`experiments/phase_1_dataset_audit/`, `phase_2/`, `phase_3/`:** Standalone scripts and JSON/CSV/model outputs for dataset auditing, Candidate 2B URL model (`450` trees, depth `8`, `reg_alpha=0.5`, `reg_lambda=2.0`), `page_model_xgb.json`, Headless Chrome SPA evaluation, hybrid profile benchmarking, external 2026 sensitivity evaluation, and latency profiling.

---

## 7. Database and API Analysis

### 7.1 SQLite Schema (`phishora/db.py`)
Single table `scans` stored at `PHISHORA_DB` (default: `2 Source Code/phishora_ai/phishora_history.sqlite3`; Docker: `/app/var/phishora_history.sqlite3`):

| Column | Type | Purpose |
| :--- | :--- | :--- |
| `id` | `INTEGER PRIMARY KEY AUTOINCREMENT` | Unique scan ID |
| `created_at` | `TEXT NOT NULL` | UTC ISO-8601 timestamp (seconds precision) |
| `url` | `TEXT NOT NULL` | Canonicalized URL |
| `verdict` | `TEXT NOT NULL` | `"Safe"`, `"Suspicious"`, or `"Phishing"` |
| `score` | `REAL NOT NULL` | Final fused risk score ($0.0\text{--}100.0$) |
| `p_url` | `REAL NOT NULL` | Stage-1 probability rounded to 4 decimals |
| `p_page` | `REAL` (nullable) | Stage-2 probability rounded to 4 decimals (`NULL` if skipped/failed/unreliable) |
| `stage2_run` | `INTEGER NOT NULL` | Boolean flag (`0`/`1`) |
| `total_ms` | `REAL NOT NULL` | Total request analysis duration in ms |
| `result_json` | `TEXT NOT NULL` | Complete serialized `analyze()` response dictionary |

Index: `idx_scans_created ON scans(created_at)` (note: `recent()` actually orders by `id DESC`, not `created_at`).

### 7.2 HTTP Routes & REST API (`webapp/app.py`)

| Endpoint | Method(s) | Auth / Visibility | Request / Parameters | Response |
| :--- | :--- | :--- | :--- | :--- |
| `/` | `GET`, `POST` | Public (rate-limited in public mode) | Form: `url` (required), `deep` (`auto` \| `always` \| `never`) | Rendered `index.html`; saves scan + updates session cookie `mine` |
| `/scan/<int:scan_id>` | `GET` | Local: all; Public: only IDs in `session["mine"]` | Path param `scan_id` | Re-renders `index.html` from `result_json`, or redirects to `/history` |
| `/history` | `GET` | Local: last 100; Public: visitor's scans within last 500 global rows | None | Rendered `history.html` with verdict stats |
| `/about` | `GET` | Public | None | Rendered `about.html` showing current `tau` and `alpha` |
| `/api/analyze` | `POST` | Public (rate-limited in public mode) | JSON `{"url": "...", "deep": "auto\|always\|never"}` or form `url` | `200` JSON result (with `id`), `400` on invalid URL, `429` on rate limit |
| `/api/history` | `GET` | Local only (`404` when `PHISHORA_PUBLIC=1`) | Query `?limit=50` (clamped `1..500`) | JSON array of recent scan summaries |
| `/health` | `GET` | Public | None | `{"status": "ok", "version": "1.0.0"}` |

---

## 8. Existing Feature Implementation Status

| Feature / Module | Status | Evidence & Rationale |
| :--- | :--- | :--- |
| **URL Normalization, PSL & IDN Parsing (`url_utils.py`)** | **COMPLETED** | Implemented, 24 unit tests verified, RFC 3986 + PSL + IDN punycode + hex/dec IPv4 working. |
| **Brand Impersonation & Lookalike Engine (`brand.py`)** | **COMPLETED** | Implemented with 57 brands, homoglyph normalization, Levenshtein edit distance; unit-tested. |
| **Stage-1 40-Feature Extractor (`features.py`)** | **COMPLETED** | Implemented without shortcut features (`is_https`, `has_www` excluded from `DEPLOY_FEATURE_NAMES`); verified. |
| **Stage-1 XGBoost + TreeSHAP (`portable.py`, `explain.py`, `models/url_model.json`)** | **COMPLETED** | Works in production (`300` trees, depth `6`, JSON portable, exact `pred_contribs=True`). *(Note: Phase 2/3 Candidate 2B `450` trees is only in `experiments/`.)* |
| **Stage-2 Passive SSRF-Safe Fetcher (`investigator.py`)** | **COMPLETED** | DNS-rebinding-safe `_guarded_create_connection`, manual redirects, 2 MB cap, 8s timeout, `trust_env=False`, Reliability Gate verified. |
| **Stage-2 LogReg DOM Classifier (`page_model.json`, `PortableLogReg`)** | **COMPLETED** | Pure-Python JSON inference + exact Linear SHAP verified on 25 DOM features. |
| **Evidence Fusion Risk Engine (`risk_engine.py`)** | **COMPLETED** | Weighted fusion ($\alpha=0.40, \tau=0.03$), rule cap (`30`), critical floor (`80`), verdict bands (`35`/`65`) verified. |
| **Flask Web UI & REST API (`webapp/app.py`)** | **COMPLETED** | All 7 routes, rate limiting, public cookie isolation, CSP/frame headers verified via `test_client()`. Minor edge-case bugs noted in Section 10. |
| **Client-Side JS Stage-1 Demo (`browser_demo/`)** | **COMPLETED** | `phishora-core.js` verified against Python reference (0 mismatches on 50 sampled URLs; full 1,800-URL reference recorded in `parity_result.json`). |
| **Automated Test Suite (`tests/*.py`)** | **COMPLETED** (for Phase 1–2 scope) | All 59 test cases in 4 test files passed via Python shim; `pytest` package missing in local Python 3.12 env. |
| **Stage-2 XGBoost Page Model Runtime (`page_model_xgb.json` + TreeSHAP)** | **PARTIALLY COMPLETED** | Trained and exported to `experiments/phase_2/final_models/page_model_xgb.json` and `experiments/phase_3/final_models/page_model_xgb.json`, **but `pipeline.py` cannot load `PortableXGB` for `page_model` and hardcodes `"page_lr"` in `explain.contributions()`**. |
| **Phase 2/3 Model Promotion (`Candidate 2B` + `risk_config.json`)** | **PARTIALLY COMPLETED** | Artifacts sit in `experiments/phase_3/final_models/`, while `2 Source Code/phishora_ai/models/` still serves the initial baseline models. |
| **Adaptive Headless Chrome SPA Fallback (`detect_unrendered_spa`)** | **PARTIALLY COMPLETED** | Implemented only in standalone `experiments/phase_3/dynamic_rendering/evaluate_dynamic_rendering.py` (hardcoded Windows Chrome path, `--no-sandbox`, no SSRF isolation); **not integrated into `phishora/investigator.py`**. |
| **Natural-Language Explanations for Stage-2 Page Features** | **PARTIALLY COMPLETED** | `explain.py` has templates only for URL features (`_TEMPLATES`, `_NEG_TEMPLATES`); all 25 page features fall back to raw `"Description = value"` strings. |
| **Phase 3 E2E Latency Benchmark (`benchmark_e2e_latency.py`)** | **BROKEN** | Fails immediately with `ImportError: cannot import name 'find_chrome' from 'phishora.investigator'`. |
| **Phase 3 Test Suite (`tests/test_phase3_improvements.py`)** | **NOT IMPLEMENTED** | Referenced in `reports/PHASE_3_FINAL_REPORT.md` as containing 7 tests (66 total), but the file does not exist anywhere in the repository. |
| **User Authentication / Persistent Multi-User Accounts** | **NOT IMPLEMENTED** | Only anonymous signed-cookie scan ID tracking exists in `PUBLIC` mode (max 50 IDs in cookie; no login/API keys). |

---

## 9. Verified Testing and Execution Results

### 9.1 Verified Through Actual Execution (This Audit)
All checks were executed non-destructively with `PYTHONDONTWRITEBYTECODE=1` and temporary DB paths:

1. **Core Pipeline & Synthetic Lab End-to-End (`PhishoraAnalyzer` + `demo_site/lab_server.py`):**
   - Loaded `models/url_model.json` (`xgb`, 40 features), `models/page_model.json` (`PortableLogReg`, 25 features), `tau=0.03`, `alpha=0.4`, `SAFE_UPPER=35.0`, `PHISHING_LOWER=65.0`.
   - `https://www.wikipedia.org/` (`deep="never"`) $\rightarrow$ `Safe`, score `15.0`, `p_url=0.1495`, `39.85 ms` (cold init).
   - `http://paypal.com.account-verify.secure-login.tk/webscr/login.php?cmd=_login` (`deep="never"`) $\rightarrow$ `Phishing`, score `100.0`, `p_url=1.0`, `6` URL reasons.
   - `http://127.0.0.1/` (`deep="always"`, `ALLOW_PRIVATE_HOSTS=False`) $\rightarrow$ SSRF blocked (`stage2_fetched=False`).
   - Synthetic Lab (`ALLOW_PRIVATE_HOSTS=True`, port `8766`): all 5 test cases (`campuslibrary.org` Safe `5.5`; `secure-paypa1-login.xyz` Phishing `100.0`; `northwind-traders.com` Phishing `100.0`; `account-verify-update.top` Phishing `100.0`; `go-short.link/x7Kp2` 302 redirect $\rightarrow$ Phishing `100.0`) passed **5/5**.
2. **Flask Web Application (`webapp/app.py` via `app.test_client()`):**
   - `GET /` (`200`), `GET /about` (`200`), `GET /history` (`200`), `GET /health` (`200`, `{"status": "ok", "version": "1.0.0"}`), `POST /api/analyze` (`200`), `GET /api/history` (`200`).
3. **Existing Test Suites (`2 Source Code/phishora_ai/tests/` via Python test shim, since `pytest` is not installed in Python 3.12.8):**
   - `test_url_and_features.py`: **24 passed, 0 failed**
   - `test_investigator_and_risk.py`: **13 passed, 0 failed**
   - `test_pipeline_and_app.py`: **15 passed, 0 failed**
   - `test_phase2_improvements.py`: **7 passed, 0 failed**
   - **Total: 59/59 cases passed** (after handling Windows SQLite file-lock cleanup via `ignore_cleanup_errors=True` — exposing a real Windows handle-leak bug in `phishora/db.py`!).
4. **Browser Demo JS Parity (`node v22.15.0` on first 50 URLs of `parity_ref.json`):**
   - **50/50 passed**: `featBad: 0`, `probBad: 0`, `shapBad: 0`, `maxP: 1.41e-7`, `maxS: 2.22e-6`. *(Full 1,800-URL Node loop timed out/was slow >60s due to recursive JS TreeSHAP over 300 trees; `parity_result.json` on disk records 1,800/1,800 passed.)*
5. **Phase 3 Import Gap Verification:**
   - Importing `find_chrome, render_with_headless_chrome` from `phishora.investigator` failed with `ImportError` as expected.
6. **Joblib Cross-Version Load Check:**
   - Loading `models/url_model.joblib` and `models/page_model.joblib` succeeded under `scikit-learn 1.6.1` / `xgboost 3.0.5`, **but emitted scikit-learn `1.9.1 -> 1.6.1` unpickle version warnings and XGBoost pickle warnings**.

### 9.2 Verified Through Source-Code & Artifact Inspection
- Dataset counts (`305,527` URLs, `234,683` pages, `10,000` external holdout, `0` domain overlap), SHA-256 hashes of mirrored `models/` and `results/`, `Dockerfile`/`render.yaml`/`Procfile` deployment specs, and `experiments/` result files.

### 9.3 Not Verified via Execution (And Why)
- **Full `pytest` CLI execution:** `pytest` is not installed in the active Python 3.12.8 environment (`No module named pytest`), and `.venv/` does not exist in `2 Source Code/phishora_ai/`.
- **Training/Reproduction scripts (`run_all.sh` / `run_all.bat`):** Not executed because they take ~30–40 minutes and overwrite `models/` and `results/` (prohibited by read-only rules).
- **Docker container build & Gunicorn multi-worker runtime:** Not executed (no Docker build/run performed).
- **Live Internet URL fetching (`live_fetch.py`) & `experiments/phase_3/` scripts:** Not executed to avoid external network traffic to unknown/phishing URLs and avoid writing experiment outputs.

---

## 10. Bugs, Blockers, and Technical Debt

| ID | Severity | Component / File | Evidence & Root Cause | Consequence |
| :--- | :--- | :--- | :--- | :--- |
| **B1** | **CRITICAL** | `phishora/`, `webapp/`, `models/`, `experiments/phase_3/` | Phase 3 features (`Headless Chrome` SPA fallback, `XGBoost` Stage-2 page model, Candidate 2B URL model, `test_phase3_improvements.py`) were never committed/promoted to `2 Source Code/phishora_ai/`. Only 4 stale `.pyc` files in `phishora/__pycache__/` remain from Python 3.10. | Production app runs older baseline models and lacks SPA rendering; `experiments/phase_3/latency/benchmark_e2e_latency.py` crashes with `ImportError`. |
| **B2** | **HIGH** | `phishora/db.py` (`connect()`, `save_scan()`, `recent()`, `get_scan()`, `stats()`) | Uses `with connect(path) as con:` in `sqlite3`. In Python `sqlite3`, context managers commit/rollback transactions but **do not close the connection**. Also runs `con.executescript(SCHEMA)` on every single query and lacks `WAL` mode / busy timeout. | Leaks open file handles until GC; causes `PermissionError: [WinError 32]` on Windows when deleting/rotating DB files and risks `database is locked` under Gunicorn multi-worker/thread concurrency. |
| **B3** | **HIGH** | `experiments/phase_3/dynamic_rendering/` (if promoted to `investigator.py`) | Experimental `render_with_headless_chrome` hardcodes `C:\Program Files\Google\Chrome\Application\chrome.exe`, passes `--no-sandbox`, and executes `data:text/html` in Chrome **outside Python's `_guarded_create_connection` SSRF guard**. | Any embedded `<img src>`, `<script src>`, or `fetch()` inside malicious HTML could probe internal/cloud metadata IPs (`169.254.169.254`, `127.0.0.1`) if promoted naively, and fails on Linux/Docker containers. |
| **B4** | **HIGH** | `phishora/pipeline.py`, `phishora/explain.py`, `phishora/config.py` | `pipeline.py` only instantiates `PortableLogReg` for JSON page models and hardcodes `contributions(..., "page_lr", ...)` on line 63. `config.py` defines `SAFE_UPPER=35.0`, `PHISHING_LOWER=65.0`, whereas `experiments/phase_3/final_models/risk_config.json` adds `PAGE_MODEL_TYPE`, `ENABLE_HEADLESS_FALLBACK`, and `PROJECT_INVENTORY.md` / `Thesis` reference `40/70` bands (while `phishora_ai/README.md` says `35/65`). | Promoting `page_model_xgb.json` or Phase 3 `risk_config.json` silently breaks or is ignored; verdict threshold documentation across `README.md`, `config.py`, `browser_demo/index.html`, and `PROJECT_INVENTORY.md` is inconsistent. |
| **B5** | **MEDIUM** | `webapp/app.py` (`api_analyze`, `analyzer`, `history`) | 1) `payload = request.get_json(silent=True) or {}` crashes (`500` `AttributeError`) if caller sends a JSON array/primitive (e.g. `["http://..."]`).<br>2) `_analyzer` lazy init has no `threading.Lock()` under `--threads 4`.<br>3) `POST /api/analyze` never calls `remember(result["id"])`.<br>4) `history()` in `PUBLIC` mode queries `db.recent(500)` globally then filters by cookie IDs, dropping older user scans once global scans exceed 500.<br>5) No `CSRF` token on `POST /`. | API crash on non-object JSON; duplicate cold-start model loads; disappearing user history under traffic. |
| **B6** | **MEDIUM** | `phishora/config.py`, `phishora/risk_engine.py`, `webapp/app.py` | `config.get()` calls `load_tuned()` which opens and JSON-parses `models/risk_config.json` from disk on every single call (~5 disk reads per web request). Also `ALLOW_PRIVATE_HOSTS` and `LAB_HOST_MAP` are evaluated once at import time, unlike `config.get()`. | Unnecessary filesystem I/O per request and inconsistent config reload semantics. |
| **B7** | **MEDIUM** | `2 Source Code/phishora_ai/tests/test_pipeline_and_app.py` | Line 8 skips the entire integration test suite if `url_model.joblib` is missing, even though `PhishoraAnalyzer` actually runs on `url_model.json` and `Dockerfile` does **not** copy `.joblib` files. | Integration tests silently skip in clean/containerized deployments without `.joblib` artifacts. |
| **B8** | **MEDIUM** | `2 Source Code/phishora_ai/models/*.joblib` | `url_model.joblib` and `page_model.joblib` were pickled under `scikit-learn 1.9.1` (or incompatible version) and older XGBoost, triggering warnings on `1.6.1`/`3.0.5`. | Training/eval scripts relying on `.joblib` (`sanity_urls.py`, `evaluate_pipeline.py`) risk breakage across library upgrades. |
| **B9** | **LOW** | `2 Source Code/phishora_ai/browser_demo/index.html`, `phishora/explain.py`, `phishora/investigator.py` | `browser_demo/index.html` hardcodes outdated test stats (`99.58%` F1, `0.29%` FPR vs actual `99.39%`/`0.33%` in `pipeline_comparison.csv`). `explain.py` lacks natural-language templates for Stage-2 page features. `investigator.py` caches nothing (`lru_cache` only on `split_host`) and runs BeautifulSoup synchronously on Gunicorn worker threads. | Minor UX polish and documentation drift. |

---

## 11. Security and Performance Observations

### Security Observations
- **Strengths:**
  - Pre-connection + connection-time SSRF protection (`_guarded_create_connection`) prevents DNS rebinding (`TOCTOU`), disables environment proxies (`trust_env=False`), restricts schemes to `http`/`https`, caps redirects (`8`) and payload size (`2 MB`), and disables `PHISHORA_ALLOW_PRIVATE=1` in `PUBLIC` mode.
  - Strict CSP (`script-src 'none'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` (configurable `FRAME_ANCESTORS`), `Referrer-Policy: no-referrer`, `MAX_CONTENT_LENGTH=16 KB`, `HttpOnly`/`Secure` cookies in `PUBLIC` mode, and non-root Docker user `phishora`.
- **Weaknesses / Risks:**
  - **Rate Limiter Bypass Across Workers (`webapp/app.py`):** `_hits` is in-memory per process; with Gunicorn `--workers 2`, effective limit is `2x` (`40/min`), and resetting on worker restart.
  - **JSON Non-Dict Crash (`api_analyze`):** Sending valid non-dict JSON raises unhandled `500` error.
  - **Future Headless Chrome SSRF Exposure:** Do **not** merge `experiments/phase_3/dynamic_rendering/` into `investigator.py` without proxy/network-namespace egress filtering (`--proxy-server` pointing to an SSRF-validating local proxy or isolated network container) and removing `--no-sandbox` (or isolating via container seccomp/user-ns).
  - **TLS Verification Fallback (`investigator.py` line 268):** Retries with `verify=False` on `SSLError` (intentional to inspect phishing sites with broken certs while awarding `TLS_CERTIFICATE_ERROR` +10 points, but must remain strictly passive `GET` with no cookies/credentials).

### Performance Observations
- **Stage 1 Latency:** ~1.8–4 ms for pure URL features + inference (`url_model.json`), ~15–17 ms synchronously when including TreeSHAP (`pred_contribs=True`).
- **Stage 2 Bottleneck:** Network I/O dominates (median ~1.12 s on live sites in `live_batch1_summary.json`; max `8.0 s` per redirect hop $\times$ up to 9 hops = worst-case `>72 s` > Gunicorn `--timeout 30`!). Note: `MAX_REDIRECTS=8` with per-request `FETCH_TIMEOUT=8.0` means a slow tarpit redirect chain can exceed Gunicorn's 30s worker timeout and kill the worker.
- **Escalation Rate Bottleneck:** With `ESCALATION_THRESHOLD=0.03`, ~99.25%–99.56% of test URLs escalate to Stage 2, meaning almost every request pays network fetch cost. Raising $\tau$ to `0.05` or `0.15` (evaluated in `experiments/phase_3/hybrid_optimization/`) trades small recall drops for up to `46%` fetch reduction.
- **SQLite Concurrency:** Calling `executescript(SCHEMA)` and leaking unclosed connections on every request adds unnecessary I/O and locking risk under concurrent traffic.

---

## 12. Missing Features and Incomplete Workflows

1. **Unmerged Phase 2 & Phase 3 Improvements:** Candidate 2B URL model (`url_model.json`), XGBoost Stage-2 page model (`page_model_xgb.json`), and `test_phase3_improvements.py` are absent from `2 Source Code/phishora_ai/`.
2. **Dynamic SPA Rendering Integration:** Legitimate React/Vue/Angular shells still trigger false positives under passive HTTP-only `investigator.py` (`13.1%`–`14.2%` live false-alarm rate in `live_batch1/2` vs Phase 3's experimental Chrome fallback).
3. **Broken Phase 3 Benchmark Script:** `experiments/phase_3/latency/benchmark_e2e_latency.py` cannot run against the current `phishora/investigator.py`.
4. **Inconsistent Threshold/Config Alignment:** `config.py`, `risk_config.json` (in `models/` vs `experiments/phase_2` vs `experiments/phase_3`), `browser_demo/index.html`, `README.md`, and `PROJECT_INVENTORY.md` disagree on `tau` (`0.03` vs `0.05`), `alpha` (`0.40` vs `0.50`), and verdict cutoffs (`35/65` vs `40/70`).
5. **No Per-Request Total Fetch Deadline:** `safe_fetch()` applies `FETCH_TIMEOUT=8.0` per hop instead of an overall deadline across redirect hops.

---

## 13. Prioritized Implementation Roadmap

### Stage 1 – Immediate Fixes (Critical Issues Before Any Feature Work)
1. **Fix SQLite connection leaks and concurrency (`phishora/db.py`):**
   - *What/Why:* Explicitly `close()` connections (use `contextlib.closing(connect(path))`), initialize schema once (or lazily per process) instead of `executescript()` per query, enable `PRAGMA journal_mode=WAL` and `timeout=5.0`.
   - *Files:* `2 Source Code/phishora_ai/phishora/db.py`.
   - *Dependencies:* None. *Priority:* **CRITICAL**.
   - *Outcome & Verification:* Zero leaked file handles; `tempfile.TemporaryDirectory()` cleanup succeeds on Windows; concurrent Gunicorn writes do not lock.
2. **Harden Flask API input validation, thread-safe singleton, and total fetch deadline (`webapp/app.py`, `phishora/investigator.py`):**
   - *What/Why:* Validate `isinstance(payload, dict)` in `api_analyze()` (return `400` instead of `500` on invalid JSON types); add `threading.Lock()` around `_analyzer` initialization; enforce a cumulative fetch deadline (`total_deadline = t0 + config.FETCH_TIMEOUT` or `12s`) across redirects in `safe_fetch()` so tarpits cannot exceed Gunicorn's `30s` timeout.
   - *Files:* `webapp/app.py`, `phishora/investigator.py`.
   - *Dependencies:* None. *Priority:* **HIGH**.
   - *Outcome & Verification:* Unit tests for non-dict JSON payloads (`400`), slow multi-hop timeout cap, and concurrent client calls.
3. **Clean up orphaned bytecode & decide Phase 2/3 promotion baseline (`phishora/__pycache__/`, `models/`, `experiments/`):**
   - *What/Why:* Remove committed `.pyc` files from git tracking (`__pycache__/` should be in `.gitignore`) and make an explicit architectural decision on promoting `experiments/phase_3/final_models/` vs keeping baseline `models/`.
   - *Files:* `.gitignore`, `2 Source Code/phishora_ai/phishora/__pycache__/`, `2 Source Code/phishora_ai/models/`.
   - *Dependencies:* None. *Priority:* **HIGH**.
   - *Outcome & Verification:* Clean git tree with no stale bytecode; clear single source of truth for active models.

### Stage 2 – Completion of Existing Features
4. **Support `PortableXGB` Stage-2 page models and TreeSHAP in runtime (`phishora/portable.py`, `phishora/explain.py`, `phishora/pipeline.py`):**
   - *What/Why:* Add `contributions()` to `PortableXGB` (or handle `isinstance(model, PortableXGB)` in `explain.contributions()`), update `PhishoraAnalyzer.__init__` to respect `PAGE_MODEL_TYPE` (`"xgb"` vs `"logreg"`) from `risk_config.json`, and pass the actual page model name instead of hardcoded `"page_lr"` in `pipeline.py:63`.
   - *Files:* `phishora/portable.py`, `phishora/explain.py`, `phishora/pipeline.py`, `phishora/config.py`.
   - *Dependencies:* Task 3. *Priority:* **HIGH**.
   - *Outcome & Verification:* `PhishoraAnalyzer` runs cleanly with both `page_model.json` and `page_model_xgb.json`, producing valid TreeSHAP `page_reasons`.
5. **Promote validated Phase 2/3 models & unify `risk_config.json` schema (`models/`, `config.py`, `risk_engine.py`, `browser_demo/`):**
   - *What/Why:* Cache `load_tuned()` in `config.py` (with `functools.lru_cache` or mtime check) instead of re-reading JSON 5 times per request; decide final operating profile (`tau=0.03` vs `0.05`, `alpha=0.40`, `SAFE_UPPER=35.0` vs `40.0`); promote `Candidate 2B` + `page_model_xgb.json` if selected, and re-run `scripts/export_browser_demo.py` so `browser_demo/` and `5 Demo/Phishora_Demo_offline.html` match the active Stage-1 model and metrics.
   - *Files:* `phishora/config.py`, `phishora/models/*`, `scripts/export_browser_demo.py`, `browser_demo/index.html`.
   - *Dependencies:* Task 4. *Priority:* **MEDIUM**.
   - *Outcome & Verification:* `node browser_demo/parity_test.js` reports `0` mismatches; `about.html` and `browser_demo/index.html` reflect exact active metrics.
6. **Add Stage-2 page feature explanation templates (`phishora/explain.py`):**
   - *What/Why:* Add human-readable `_TEMPLATES` and `_NEG_TEMPLATES` for the 25 `PAGE_MODEL_FEATURES` so UI reasons read naturally rather than `"Page has a <title> = 1"`.
   - *Files:* `phishora/explain.py`.
   - *Dependencies:* Task 4. *Priority:* **LOW**.
   - *Outcome & Verification:* Inspect `page_reasons` text on synthetic lab pages.

### Stage 3 – Missing Functionalities
7. **Implement SSRF-safe, cross-platform Adaptive Headless Browser Fallback (`phishora/investigator.py`, `Dockerfile`):**
   - *What/Why:* Port `detect_unrendered_spa()` from `experiments/phase_3/dynamic_rendering/evaluate_dynamic_rendering.py` into `phishora/investigator.py` (`find_chrome()` using `shutil.which` + `PHISHORA_CHROME_PATH` env var instead of hardcoded Windows path) so `benchmark_e2e_latency.py` works and SPAs stop false-alarming. **Crucial security requirement:** route Chrome traffic through a local SSRF-enforcing proxy or `--host-resolver-rules` / isolated network namespace and avoid `--no-sandbox` in production, or fetch only static pre-vetted assets offline. Make fallback opt-in via `ENABLE_HEADLESS_FALLBACK`.
   - *Files:* `phishora/investigator.py`, `phishora/config.py`, `Dockerfile`, `experiments/phase_3/latency/benchmark_e2e_latency.py`.
   - *Dependencies:* Task 2, Task 4. *Priority:* **HIGH**.
   - *Outcome & Verification:* `evaluate_dynamic_rendering.py` and `benchmark_e2e_latency.py` pass without `ImportError`; SPA fixtures render dynamically; SSRF subresource probe to `127.0.0.1` is blocked.
8. **Create missing `tests/test_phase3_improvements.py` & fix `test_pipeline_and_app.py` skip guard:**
   - *What/Why:* Author automated tests covering XGBoost page TreeSHAP additivity, SPA detection, headless fallback (mocked/integration), multi-tier `risk_config.json`, and `api_analyze` edge cases; change `test_pipeline_and_app.py` line 8 to check `url_model.json` instead of `url_model.joblib`.
   - *Files:* `tests/test_phase3_improvements.py`, `tests/test_pipeline_and_app.py`.
   - *Dependencies:* Tasks 4, 7. *Priority:* **HIGH**.
   - *Outcome & Verification:* `python -m pytest` passes all tests cleanly without `.joblib` files present.

### Stage 4 – Optimization & Improvements
9. **Fix public-mode `/history` pagination & `remember()` consistency (`webapp/app.py`, `phishora/db.py`):**
   - *What/Why:* Add `db.by_ids(ids)` query instead of `db.recent(500)` + Python filtering so visitor history does not vanish after 500 global scans; decide whether `POST /api/analyze` should also record to session if cookie present.
   - *Files:* `phishora/db.py`, `webapp/app.py`.
   - *Dependencies:* Task 1. *Priority:* **MEDIUM**.
   - *Outcome & Verification:* Test visitor history retrieval when >500 other scans exist in SQLite.
10. **Shared rate-limiting / Gunicorn worker coordination & optional async/cached Stage 1 SHAP:**
    - *What/Why:* Document or back rate limiting with SQLite/Redis if horizontal scaling is needed; optionally allow `stage1(..., explain=False)` in batch/API fast-path to drop Stage-1 CPU from ~16 ms to ~2 ms when explanations are not requested.
    - *Files:* `webapp/app.py`, `phishora/pipeline.py`.
    - *Dependencies:* Tasks 1, 2. *Priority:* **LOW**.
    - *Outcome & Verification:* Micro-benchmark latency and multi-worker rate limit enforcement.

### Stage 5 – Final Testing & Deployment
11. **Consolidate mirrored directories & align documentation (`README.md`, `DEPLOYMENT.md`, `browser_demo/index.html`, `4 Trained Models and Results/`):**
    - *What/Why:* Document or script synchronization between `2 Source Code/phishora_ai/` and archival mirrors (`4 Trained Models...`, `5 Demo/`) and fix metric/threshold contradictions across docs.
    - *Files:* `2 Source Code/phishora_ai/README.md`, `browser_demo/index.html`, `README.txt`.
    - *Dependencies:* Tasks 5, 8. *Priority:* **MEDIUM**.
    - *Outcome & Verification:* All docs match runtime constants and measured test results.
12. **Container & Full Regression Verification:**
    - *What/Why:* Install `pytest` in a clean `.venv`, run full `pytest`, `node browser_demo/parity_test.js`, `scripts/run_lab_demo.py`, `docker build` + `/health` & `/api/analyze` smoke tests.
    - *Files:* `Dockerfile`, `render.yaml`, `requirements*.txt`.
    - *Dependencies:* All Stage 1–4 tasks. *Priority:* **HIGH**.
    - *Outcome & Verification:* Green CI/local verification of container image, API, UI, and parity tests.

---

## 14. Dependencies and Task Execution Order

```text
Task 1 (db.py connection leak) ──────────────────────► Task 9 (public /history by_ids) ──┐
Task 2 (API validation + fetch deadline + lock) ──┬──► Task 7 (SSRF-safe Chrome SPA) ────┼─► Task 8 (Phase 3 tests) ─► Task 11 & 12 (Docs & Docker/Full QA)
Task 3 (clean .pyc + model baseline decision) ────┴──► Task 4 (XGB Page + TreeSHAP) ─────┤
                                                       └─► Task 5 (promote & config cache) ─► Task 6 (page SHAP templates)
```

---

## 15. Important Files to Understand Before Development

Read these files in order before modifying any code:
1. [config.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/config.py) — Runtime paths, thresholds, and env vars.
2. [pipeline.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/pipeline.py) — End-to-end 8-step orchestrator (`PhishoraAnalyzer`).
3. [url_utils.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/url_utils.py) & [features.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/features.py) — Canonicalization, PSL, and 40 DEPLOY features.
4. [investigator.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/investigator.py) — SSRF socket guard, passive fetch, Reliability Gate, 25 DOM features, and rule indicators.
5. [portable.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/portable.py), [explain.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/explain.py), & [risk_engine.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/risk_engine.py) — JSON model wrappers, TreeSHAP/Linear SHAP, and risk fusion.
6. [app.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/webapp/app.py) & [db.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/db.py) — Flask routes, public security controls, and SQLite persistence.
7. [evaluate_dynamic_rendering.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_3/dynamic_rendering/evaluate_dynamic_rendering.py) & [PHASE_3_FINAL_REPORT.md](file:///C:/Users/Madhu/Documents/PHISHORA/reports/PHASE_3_FINAL_REPORT.md) — Unintegrated Phase 3 implementation and security caveats.

---

## 16. Current Project Completion Assessment

- **Baseline Production System (v1.0.0 in `2 Source Code/phishora_ai/`):** **~90% production-ready** for static/passive HTML phishing detection. Core ML pipeline, SSRF-safe passive investigator, Flask UI/API, Docker/Render deployment specs, and JS offline Stage-1 demo all function cleanly and pass 59/59 existing test cases. Remaining gaps are SQLite connection closing, minor API validation hardening, and missing `pytest` in the local global Python environment.
- **Phase 2 & Phase 3 Advancements (`experiments/` vs. Production):** **~35% integrated**. Dataset verification, Candidate 2B URL model, XGBoost Page model, and SPA Dynamic Rendering prototypes exist and have published artifacts in `experiments/`, **but none of these upgrades have been integrated into the shipped `phishora/` package, `models/`, or `webapp/`**, leaving a significant gap between the `reports/PHASE_3_FINAL_REPORT.md` claims and the running application.

---

## 17. Recommended Immediate Next Steps

1. **Install `pytest` in a dedicated `.venv`** inside `2 Source Code/phishora_ai/` (`python -m venv .venv`, `pip install -r requirements.txt`) and run `python -m pytest` natively without touching global Python packages.
2. **Fix `phishora/db.py` connection closing & `webapp/app.py` JSON type guard** (Stage 1 immediate reliability fixes).
3. **Decide whether to keep the shipped baseline models or promote Phase 3's models** (`Candidate 2B` + `page_model_xgb.json`), then implement `PortableXGB` page support in `phishora/pipeline.py` & `phishora/explain.py`.
4. **Integrate `detect_unrendered_spa` + SSRF-isolated headless rendering** into `phishora/investigator.py` (fixing `benchmark_e2e_latency.py` and addressing the Chrome `--no-sandbox`/SSRF boundary before any public cloud deployment), followed by authoring `tests/test_phase3_improvements.py`.
