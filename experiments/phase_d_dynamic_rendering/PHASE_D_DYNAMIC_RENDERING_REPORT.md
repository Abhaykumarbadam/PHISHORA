# Phishora AI — Phase D: Dynamic Rendering Feasibility & Evaluation Report

**Date:** 2026-12-03  
**Scope:** Strictly research and evaluation (`experiments/phase_d_dynamic_rendering/`). **Zero production Python files, models, configurations, Dockerfile, or tests were modified.**  
**Final Recommendation:** **`APPROVE ONLY AFTER SPECIFIC SECURITY/PERFORMANCE FIXES`**

---

## Executive Summary & Distinction of Evidence Categories

To prevent conflating historical claims, new experiments, assumptions, and future proposals, all statements in this report distinguish:
- **Measured Results (Phase D):** Newly executed probes, offline corpus audits, controlled HTTP/browser experiments, `psutil` resource measurements, and `86/86` pytest regression verification from this phase.
- **Existing Historical Results:** Metrics recorded in prior repository artifacts (`live_batch1_summary.json`, `live_batch2_summary.json`, `PHASE_C2_STAGE2_INTEGRATION_REPORT.md`, `PHASE_3_FINAL_REPORT.md`).
- **Engineering Assumptions:** Reasonable deployment/hardware expectations (e.g., Linux container cgroup overhead and WAN network variability outside the local Windows benchmark host).
- **Proposed Future Architecture:** Unimplemented selective fallback design in Section 10.

Across `N = 28` primary controlled evaluation pages (`14` legitimate, `14` phishing; zero domain overlap with `phiusiil_pages.csv.gz` or `urls.csv.gz`) evaluated with the **unmodified production Stage 2 XGBoost model** ([page_model_xgb.json](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/models/page_model_xgb.json)) and exact `25`-feature schema ([investigator.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/investigator.py)):
- On **`js_legitimate` (`N = 8`)**, Stage 2 XGBoost false-positive rate drops from **`100.0%` (`8/8` FP, Brier `0.8639`)** under passive HTTP (**Approach A**) to **`50.0%` (`4/8` FP, Brier `0.4678`)** under the existing Phase 3 `data:text/html` `--dump-dom` CLI prototype (**Approach B1**), and **`0.0%` (`0/8` FP, Brier `0.0058`)** under controlled sandboxed HTTP browser rendering (**Approach B2**).
- On **`js_phishing` (`N = 8`)**, passive HTML already yields `p_page_xgb >= 0.9999` (`8/8` Recall) only because empty/minimal shells trigger Stage 2 XGBoost's sparse-DOM prior, **even though passive HTML misses `4–8` forensic DOM features (`has_password_field`, `external_form_submit`, `has_hidden_fields`, etc.) and fails to surface credential-theft indicators on `7/8` pages**. Controlled browser rendering recovers those `4–8` hidden DOM features and exposes `PASSWORD_FORM` / `CREDENTIALS_TO_OTHER_DOMAIN` evidence on `7/8` JS phishing pages.
- On **`static_legitimate` (`N = 6`)** and **`static_phishing` (`N = 6`)**, `0 / 25` DOM features change after rendering; rendering yields zero detection benefit while multiplying median Stage 2 latency from **`20.43 ms`** to **`872.81 ms`** cold (`42.7×`) / **`638.42 ms`** warm (`31.2×`).
- However, the existing Chrome prototype ([evaluate_dynamic_rendering.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_3/dynamic_rendering/evaluate_dynamic_rendering.py)) exhibits **critical security and reliability blockers**: `--no-sandbox`, unguarded JS/meta redirects hitting local/internal endpoints, `file://` local file reads, silent CLI length truncation above ~32 KB (`WinError 206` affecting `71.1%` of real HTML pages), pipe hangs on infinite JS loops, and orphaned `chrome.exe` processes. Moreover, our probe confirmed that HTTP-level Playwright route hooks (`ctx.route`) do **not** intercept `ws://` WebSockets, making OS/network-namespace and egress-proxy isolation mandatory before integration.

---

## 1. Existing Architecture Analysis (Deliverable 1)

### Production Stage 1 & Stage 2 Execution Flow
1. **Ingress & Validation ([app.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/webapp/app.py), [pipeline.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/pipeline.py)):** `PhishoraAnalyzer.analyze(raw_url, deep="auto")` normalizes and validates the scheme (`http`/`https` only) via `parse_url()`.
2. **Stage 1 URL Triage ([features.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/features.py)):** Extracts `40` offline lexical/structural features (excluding `is_https`/`has_www`), scores $P_{\text{url}}$ using `models/url_model.json` (`PortableXGB`), and computes top-6 TreeSHAP attributions via [explain.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/explain.py).
3. **Escalation Gate:** Escalates to Stage 2 if `deep == "always"` or (`deep == "auto"` and $P_{\text{url}} \ge \tau = 0.03$ from [risk_config.json](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/models/risk_config.json)).
4. **Passive Stage 2 HTTP Fetching ([investigator.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/investigator.py), `safe_fetch`):**
   - `requests.Session` with `trust_env = False`, `GET` only, `allow_redirects=False` (max `8` manual hops, cumulative `FETCH_TIMEOUT` deadline `8.0 s`, `2 MB` HTML streaming cap).
   - Every hop runs `_check_target()` + `_guarded_create_connection()` at TCP socket creation to block private, loopback, link-local (`169.254.0.0/16`), multicast, and reserved IPs against SSRF and DNS rebinding.
   - Rejects non-HTML/text `Content-Type` headers before downloading full bodies; decodes bytes using HTTP charset + `<meta charset>` fallback.
5. **25-Feature DOM Extraction (`analyse_html` & `page_vector`):**
   - `PAGE_FEATURE_MAP` defines `27` structural attributes; `FORMATTING_FEATURES` (`line_of_code`, `largest_line_length`) are excluded, leaving **`25` active `PAGE_MODEL_FEATURES`** (`has_title`, `domain_title_match`, `has_favicon`, `has_robots`, `is_responsive`, `num_url_redirects`, `num_self_redirects`, `has_description`, `num_popups`, `num_iframes`, `external_form_submit`, `has_social_net`, `has_submit_button`, `has_hidden_fields`, `has_password_field`, `bank_keywords`, `pay_keywords`, `crypto_keywords`, `has_copyright`, `num_images`, `num_css`, `num_js`, `num_self_refs`, `num_empty_refs`, `num_external_refs`).
   - Parsed once via `BeautifulSoup(html, "lxml")` (`text[:200_000]`), regex scans over `<script>` body text for `_JS_REDIRECT`, `_POPUP`, `_OBFUSCATION`, `_RIGHT_CLICK`, form target domain matching, and brand title/text impersonation rules.
6. **Reliability Gate (`page_reliability`):**
   - Marks a page **unreliable** (`page_reliable = False`) on HTTP `>= 400`, Cloudflare/WAF/captcha `<title>` matches (`_CHALLENGE_TITLE`), or empty HTTP `202` challenge pages.
   - When `not report.fetched` or `not report.page_reliable`, `pipeline.stage2()` strips content indicators, retains only `NETWORK_INDICATORS` (`TLS_CERTIFICATE_ERROR`, `LONG_REDIRECT_CHAIN`, `CROSS_DOMAIN_REDIRECT`), sets `p_page = None`, and `risk_engine.fuse()` scores solely from $P_{\text{url}}$ plus network rules.
7. **Stage 2 Model Scoring & Fusion ([portable.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/portable.py), [risk_engine.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/risk_engine.py)):**
   - Currently loads exclusively `models/page_model_xgb.json` (`PortableXGB`, `PAGE_MODEL_TYPE="xgb"`), with `PHISHORA_PAGE_MODEL=logreg` rollback to `models/page_model.json`.
   - `fuse()` computes $100 \times (0.40 \cdot P_{\text{url}} + 0.60 \cdot P_{\text{page}}) + \min(30, \text{rule\_points})$ (`CRITICAL_FLOOR = 80.0`, verdict bands `< 35` Safe, `35–64.9` Suspicious, `>= 65` Phishing).

### Where Dynamic Rendering Currently Exists & Why It Is Not Integrated
- Dynamic rendering exists **only** in standalone Phase 3 research files ([evaluate_dynamic_rendering.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_3/dynamic_rendering/evaluate_dynamic_rendering.py) and [test_headless_chrome.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_3/dynamic_rendering/test_headless_chrome.py), plus latency import in `experiments/phase_3/latency/benchmark_e2e_latency.py`).
- Although `reports/PHASE_3_FINAL_REPORT.md` described a Chrome fallback in `investigator.py`, the code was never merged into `2 Source Code/phishora_ai/` (documented in [PROJECT_ANALYSIS_AND_ROADMAP.md](file:///C:/Users/Madhu/Documents/PHISHORA/PROJECT_ANALYSIS_AND_ROADMAP.md)), leaving production free of Chromium dependencies, `--no-sandbox` exposure, and Chrome SSRF/memory liabilities.

---

## 2. Limitations of Passive HTTP Inspection & What Rendering Solves vs. Cannot Solve

### Empirical Audit of Existing Offline Live Legitimate Corpus (`N = 1,000`)
To quantify passive limitations on real sites safely without running untrusted live URLs in Chrome, we audited all `1,000` saved legitimate URLs (`998` unique registered domains) from `Phishora_live_test` + `Phishora_live_test2` ([offline_live_corpus_spa_audit.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/offline_live_corpus_spa_audit.json)):
- **Fetch & Reliability Breakdown:** `879 / 1,000` fetched (`121` failed DNS/network/TLS/timeout); `204 / 879` (`23.2%`) failed the reliability gate (`HTTP 403/429/202` WAF walls); `675 / 879` were `reliable = True`.
- **Passive XGBoost False Alarms (`p_page_xgb >= 0.50`):** `69 / 675` (`10.22%`) reliable legitimate sites received Stage 2 XGBoost phishing probabilities (`LogReg: 73 / 675 = 10.81%`).
- **SPA Prevalence Among Passive False Positives:** `56 / 675` (`8.30%`) triggered Phase 3's `detect_unrendered_spa()`, and **`32 / 56` (`57.1%`) received XGB `p >= 0.50`** — accounting for **`32 / 69` (`46.4%`)** of all passive Stage 2 XGBoost false alarms (e.g., `icloud.com`, `excalidraw.com`, `jamendo.com`, `osquery.io`, `mymatch.tv`).
- **External JS Reliance (`94.6%`):** **`53 / 56` (`94.6%`)** of SPA-flagged real sites load external `<script src="...">` bundles (only `3/56` are inline-only), meaning **HTML-only snapshots (`data:text/html`) cannot hydrate real SPAs unless Chrome resolves and fetches external JS over HTTP(S)**.

### Limitation Mapping Against the 25 DOM Features

| Passive Limitation Scenario | Impact on Existing `25` DOM Features | Improved by `B1` (`data:` CLI)? | Improved by `B2` (HTTP Browser)? |
| --- | --- | --- | --- |
| **Client-side framework mounts (React `#root`, Vue `#app`, Angular `<app-root>`, Next `#__next`, Nuxt `#__nuxt`)** | `num_images=0`, `num_self_refs=0`, `num_external_refs=0`, missing `has_social_net` / `has_copyright` -> `page_model_xgb` spikes `>0.83` (false positive) | Only if inline JS (`2/5` in Phase D) | **Yes (`5/5` in Phase D)** |
| **External `<script src="/bundle.js">` SPAs** | Same missing navigation/image/form evidence | **No** (`data:` opaque origin blocks relative `<script src>`) | **Yes (`3/3` in Phase D)** |
| **JS-injected / `document.createElement` forms & password inputs** | Misses `has_password_field`, `external_form_submit`, `has_submit_button`, `has_hidden_fields`, keyword flags (`CREDENTIALS_TO_OTHER_DOMAIN` hidden) | Only inline immediate scripts | **Yes (`7/8` JS phish recovered `4–8` features)** |
| **Delayed `setTimeout` DOM insertion (`350 ms`)** | Misses entire injected DOM (`0` images/links/forms) | **No** (`--dump-dom` captures at `load` before `350 ms`) | **Yes** (with post-load settle window) |
| **JavaScript redirects (`window.location.replace`)** | `safe_fetch` inspects decoy shell; misses target `final_url`, domain match, forms, images | **No** (relative redirects fail in `data:`) | **Yes** (`js_redirect_legit_locale` & `js_phish_redirect_to_harvest`) |
| **What Dynamic Rendering Does NOT Solve:** | | | |
| - **Minimalist static pages** (`static_legit_city_library`) | Sparse static HTML stays sparse (`0` changed features, `p = 0.5386`) | No | **No** |
| - **HTTP 403/429/500 & Bot/Captcha Interstitials** (`diag_http_403_waf`) | WAF/CDN challenges block Chrome too (`b2_status = 403`, `page_reliable = False`) | No | **No** |
| - **Post-timeout delayed JS (`setTimeout 3000ms` > settle)** (`obfuscated.html`) | Scripts timed beyond render budget remain unexecuted | No | **Bounded by render budget** |
| - **Multi-step interactive login/CAPTCHA gating** | Passive/non-interactive render never fills forms or defeats CAPTCHAs | No | **No** |

---

## 3. Existing Headless Chrome Prototype Assessment

Inspected [evaluate_dynamic_rendering.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_3/dynamic_rendering/evaluate_dynamic_rendering.py) and tested safely against localhost canary endpoints ([security_probe_results.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/security_probe_results.json)):
1. **Hardcoded Local Binary & Disabled Sandbox:** Launches `C:\Program Files\Google\Chrome\Application\chrome.exe` with `--headless=new --no-sandbox --disable-gpu --dump-dom`. Confirmed on Windows Chrome `158.0.8127.37` that headless rendering succeeds with sandbox **enabled** (`1244.4 ms`, exit code `0`).
2. **CLI Argument Truncation (`WinError 206`):** Passes raw HTML inline as a `data:text/html` CLI argument. On a `35,159`-byte HTML test (`4.1 ms`), Chrome launch failed (`large_html_hydrated = false`) and `render_with_headless_chrome` silently returned the unrendered input HTML (`large_html_silent_fallback = true`). Across the `675` reliable saved real websites, **`480 / 675` (`71.1%`)** and **`28 / 56` (`50.0%`)** of SPA-flagged sites exceed `32,000` bytes.
3. **SSRF & Scheme Bypass:** JS redirects (`window.location.href`) and `<meta http-equiv="refresh">` inside rendered HTML reached a localhost canary endpoint (`2` hits each, returning `"canary-secret-internal-admin"` in DOM), and direct `--dump-dom file:///...` read local temp file contents (`leaked_local_file = true`).
4. **Timeout Process Hang & Orphans:** On an infinite `while(true){}` script with `1.5s` timeout, `subprocess.run(..., capture_output=True, timeout=1.5)` left **`2` surviving `chrome.exe` processes** (`renderer --no-sandbox` + `crashpad-handler`), which kept inherited stdout/stderr pipes open and hung Python past `5.0s` (`hung_past_5s_on_orphan_pipes = true`).
5. **Noisy `detect_unrendered_spa` Rule (`#main-content`):** Across the `675` real reliable sites, `#main-content` fired **`13` times**, **all `13` (`100%`)** of which were already-rich SSR websites (`median_self_refs = 88.0`, `median_images = 28.0`, **`0` XGB FPs**). Removing `#main-content` and adding a populated-DOM suppression check cuts trigger volume from `8.30%` (`56/675`) to **`5.19%` (`35/675`)** while increasing targeted XGB FPs from `32/69` to **`34/69`**.

---

## 4. Dataset & Controlled Experimental Design

- **Controlled Dataset Manifest:** [dataset_manifest.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/dataset_manifest.csv) (`32` total URLs; `28` primary evaluation pages + `4` diagnostic edge cases; `0` duplicate URLs; `0` duplicate registered domains; `0` domain overlap verified programmatically against `phiusiil_pages.csv.gz` and `urls.csv.gz`).
- **Sources:** Reused all `4` `demo_site/pages/` fixtures and `4` `experiments/phase_3/dynamic_rendering/fixtures/` HTML files, supplemented by `21` newly constructed inert synthetic HTML fixtures and `7` local `/static/*.{js,svg,css}` bundles covering all `7` required scenarios (static HTML, JS frameworks React/Vue/Angular/Next/Nuxt, CSR legitimate SSO login, `350ms` delayed DOM, dynamic `createElement`/`atob`, CSR `#/verify` hash router, and JS redirects).
- **Subgroups (`N = 28` primary):** `static_legitimate` (`6`), `js_legitimate` (`8`), `static_phishing` (`6`), `js_phishing` (`8`).
- **Diagnostic Exclusions (`N = 4`, reported separately):** `diag_http_403_waf`, `diag_http_500_error`, `diag_ssrf_loopback_blocked` (`http://127.0.0.1/`), `diag_infinite_js_timeout` (`while(true){}`).
- **Approaches Evaluated on Identical Inputs, Labels, `PAGE_MODEL_FEATURES`, and `page_model_xgb.json`:**
  - **Approach A:** Production passive HTTP (`investigator.investigate` routed to isolated local lab server).
  - **Approach B1:** Existing Phase 3 CLI prototype (`data:text/html` via `--headless=new --no-sandbox --dump-dom`).
  - **Approach B2 (Cold & Warm):** Controlled sandboxed Chromium (Playwright `chromium_sandbox=True`, `accept_downloads=False`, `service_workers="block"`, strict HTTP route guard mapped only to allowlisted local lab hosts, `wait_until="load"` + `500 ms` settle window).
  - **Approach C (Selective Fallback):** Evaluated as a design proposal (Section 10) plus offline trigger simulation on the `675` offline sites and `28` primary lab pages.

---

## 5. Feature Extraction Comparison (`PAGE_MODEL_FEATURES`, N = 28)

Recorded in [feature_comparison.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/feature_comparison.csv):
- **Feature Completeness:** `28 / 28` (`100%`) primary pages extracted all `25` DOM features with `0` missing values and `0` extraction crashes across Approaches A, B1, and B2.
- **Pages Improved vs. Unchanged (Approach A Passive -> Approach B2 Controlled Browser):**
  - `15 / 28` (`53.6%`) pages changed $\ge 1$ DOM feature (`8/8` `js_legitimate`, `7/8` `js_phishing`).
  - `13 / 28` (`46.4%`) pages produced **zero feature changes** (`6/6` `static_legitimate`, `6/6` `static_phishing`, plus `1/8` `js_phishing` where `obfuscated.html`'s `setTimeout(..., 3000)` redirect exceeded the `500 ms` settle budget).
  - `8 / 28` pages exhibited Stage 2 XGBoost probability shift $|\Delta P| \ge 0.05$ — all `8` in `js_legitimate` (mean $|\Delta P| = 0.8956$).

| Feature (`PAGE_MODEL_FEATURES`) | Changed Pages (`N=28`) | Passive Mean (A) | Rendered Mean (B2) | Primary Driver Subgroup |
| --- | :---: | ---: | ---: | --- |
| `num_self_refs` | `8 / 28` | `1.71` | `3.50` | `js_legitimate` (`0 -> 5..9`) |
| `num_images` | `8 / 28` | `0.57` | `1.39` | `js_legitimate` (`0 -> 2..3`) |
| `num_external_refs` | `7 / 28` | `0.43` | `1.04` | `js_legitimate` (`0 -> 2..3`) |
| `has_password_field` | `8 / 28` | `0.21` | `0.50` | `js_phishing` (`7`) + `csr_login_legit_sso` (`1`) |
| `has_submit_button` | `8 / 28` | `0.29` | `0.57` | `js_phishing` (`7`) + `csr_login_legit_sso` (`1`) |
| `external_form_submit` | `7 / 28` | `0.21` | `0.46` | `js_phishing` (`7`, hidden in passive HTML) |
| `has_hidden_fields` | `7 / 28` | `0.18` | `0.43` | `js_phishing` (`7`, hidden in passive HTML) |
| `bank_keywords` / `pay_keywords` | `4 / 28` each | `0.11` / `0.14` | `0.25` / `0.29` | `js_phishing` injected banking/billing copy |
| `has_social_net` / `has_copyright` | `3 / 28` each | `0.32` / `0.39` | `0.43` / `0.50` | `js_legitimate` external bundles & redirect |

**Forensic Rule-Indicator Gain on `js_phishing`:** Under Passive A, **5 of 8** `js_phishing` pages produced **zero** rule indicators (`passive_indicators = ""`) and another missed its external password submission target; under Controlled Browser B2, **7 of 8** `js_phishing` pages surfaced explicit `PASSWORD_FORM` and `CREDENTIALS_TO_OTHER_DOMAIN` evidence.

---

## 6. Stage 2 XGBoost Model Evaluation (`page_model_xgb.json`)

Metrics computed identically at threshold $0.50$ across all approaches from [model_evaluation_summary.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/model_evaluation_summary.json) and [passive_vs_rendered_results.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/passive_vs_rendered_results.csv) (`N = 28` primary evaluated; `100%` coverage on primary split):

![Subgroup Error and Recall Comparison](figures/model_metrics_by_subgroup.png)

### Overall Primary Benchmark (`N = 28`: `14` Legitimate, `14` Phishing)

| Metric | Approach A: Passive HTTP | Approach B1: Prototype CLI (`data:`) | Approach B2: Controlled Browser |
| --- | ---: | ---: | ---: |
| **Coverage** | `28 / 28` (`100%`) | `28 / 28` (`100%`) | `28 / 28` (`100%`) |
| **Confusion Matrix `(TP, FP, TN, FN)`** | `(14, 9, 5, 0)` | `(14, 5, 9, 0)` | **`(14, 1, 13, 0)`** |
| **Accuracy** | `0.6786` | `0.8214` | **`0.9643`** |
| **Precision / Recall** | `0.6087` / `1.0000` | `0.7368` / `1.0000` | **`0.9333` / `1.0000`** |
| **F1 Score** | `0.7568` | `0.8485` | **`0.9655`** |
| **False-Positive Rate (FPR)** | `0.6429` (`9 / 14`) | `0.3571` (`5 / 14`) | **`0.0714` (`1 / 14`)** |
| **False-Negative Rate (FNR)** | `0.0000` (`0 / 14`) | `0.0000` (`0 / 14`) | **`0.0000` (`0 / 14`)** |
| **Brier Score (lower is better)** | `0.2572` | `0.1440` | **`0.0120`** |

### Stratified Subgroup Results (Same Production `page_model_xgb.json`)

| Subgroup (`N`) | Approach A (Passive) | Approach B1 (Prototype CLI) | Approach B2 (Controlled Browser) | Key Observation |
| --- | --- | --- | --- | --- |
| **`static_legitimate` (`N=6`)** | `TN=5, FP=1`, FPR=`16.67%`, Brier=`0.0484` | `TN=5, FP=1`, FPR=`16.67%`, Brier=`0.0484` | `TN=5, FP=1`, FPR=`16.67%`, Brier=`0.0484` | Sole FP (`static_legit_city_library`, `p=0.5386`) is unchanged by rendering. |
| **`js_legitimate` (`N=8`)** | `TN=0, FP=8`, FPR=**`100.0%`**, Brier=`0.8639` | `TN=4, FP=4`, FPR=**`50.0%`**, Brier=`0.4678` | **`TN=8, FP=0`**, FPR=**`0.0%`**, Brier=**`0.0058`** | B1 failed on external JS bundles (`2`), 350ms delayed DOM (`1`), and JS redirect (`1`). B2 resolved all `8/8`. |
| **`static_phishing` (`N=6`)** | `TP=6, FN=0`, Recall=`100.0%`, Brier=`0.0000` | `TP=6, FN=0`, Recall=`100.0%`, Brier=`0.0000` | `TP=6, FN=0`, Recall=`100.0%`, Brier=`0.0000` | Identical predictions; zero gain from rendering. |
| **`js_phishing` (`N=8`)** | `TP=8, FN=0`, Recall=`100.0%`, Brier=`0.0000` | `TP=8, FN=0`, Recall=`100.0%`, Brier=`0.0000` | `TP=8, FN=0`, Recall=`100.0%`, Brier=`0.0000` | Passive relies on sparse-shell prior (`0` indicators on `5/8`); B2 exposes actual hidden forms (`7/8`). |

- **Calibration Observation:** On `js_legitimate`, Approach A outputs extreme overconfident phishing probabilities (`0.8329–0.999995`, Brier `0.8639`), whereas Approach B2 shifts probabilities to confident benign values (`0.000249–0.2153`, Brier `0.0058`), cutting overall Brier error by **`95.3%`** (`0.2572 -> 0.0120`).
- **Diagnostic Split (`N = 4`, Excluded from Classification Metrics):** `diag_http_403_waf` (`status=403`), `diag_http_500_error` (`status=500`), and `diag_ssrf_loopback_blocked` remained `reliable = False` / `blocked` across A and B2 (`page_p = None`). On `diag_infinite_js_timeout`, both B1 and B2 timed out (`1.5s` cap), leaving `page_reliable = False` for the render path.

---

## 7. Performance & Resource Evaluation

Measured across all `28` primary controlled local-lab pages on the Windows test host ([performance_results.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/performance_results.csv), [performance_summary.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/performance_summary.json)):

![Latency Comparison](figures/passive_vs_rendered_latency.png)

| Execution Mode | Mean Latency (ms) | Median P50 (ms) | P95 Latency (ms) | Peak RSS Median / Max (MB) | CPU Time Median (s) | Timeout / Crash / Orphans |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| **Approach A: Passive HTTP** | `23.74` | **`20.43`** | `53.94` | In-process (negligible) | — | `0%` / `0%` / `0` |
| **Approach B1: Prototype CLI (`--dump-dom`)** | `1243.73` | `1183.74` | `1735.41` | `613.46` / `723.30` | — | Primary `0%` (`diag` **hung + `2` orphans**) |
| **Approach B2-Cold (Sandboxed Launch)** | `888.15` | **`872.81`** | `971.62` | **`182.01`** / `250.37` | `0.60` | `0%` / `0%` / **`0`** |
| *— Startup portion (`B2-Cold`)* | *`105.56`* | *`104.86`* | *`138.12`* | — | — | — |
| *— Nav + 500ms settle (`B2-Cold`)* | *`583.09`* | *`570.64`* | *`633.72`* | — | — | — |
| **Approach B2-Warm (Context Reuse)** | `638.49` | **`638.42`** | `676.26` | Shared browser pool | — | `0%` / `0%` / **`0`** |

**Scaling Warning:** These measurements were gathered sequentially against localhost on a single Windows workstation (`Python 3.12.8`). Under containerized Gunicorn (`--workers 2 --threads 4` in `Dockerfile`), spawning `~182 MB–250 MB` Chromium processes per request inside a free-tier (`512 MB–2 GB`) container will trigger OOM kills under concurrent requests (`42.7×` latency multiplier, `~0.60 s` CPU per render). This confirms dynamic rendering **cannot** run unconditionally or inline inside web worker processes.

---

## 8. Security Review Summary

Full empirical probes and control matrix are documented in [security_review.md](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/security_review.md):
- **Prototype Blockers Found & Verified:** `--no-sandbox` flag; JS/meta redirects hitting localhost (`2` canary requests + internal body leaked); `file://` local file disclosure (`leaked_local_file = true`); `WinError 206` silent failure on HTML `>32 KB` (`71.1%` of real HTML pages); orphan pipe hang leaving `2` surviving `chrome.exe` PIDs.
- **Critical Architectural Proof (`WebSocket` Bypass):** In hardened Playwright testing with `ctx.route("**/*")` blocking `http://127.0.0.1`, `subresource_img`, `fetch`, `js_redirect`, and `meta_refresh` recorded **`0` canary hits**, **but `new WebSocket("ws://127.0.0.1:<port>/canary-ws")` bypassed `ctx.route` and connected (`1` canary hit received)**. Therefore, browser JS/Fetch interception alone is insufficient — **kernel network-namespace isolation and an egress-validating proxy are mandatory**.

---

## 9. Proposed Selective Rendering Fallback Architecture (Not Implemented)

### Execution Flow
1. **Stage 1 (`pipeline.stage1`):** Compute 40 URL features, $P_{\text{url}}$, and TreeSHAP. Escalate only when `deep == "always"` or $P_{\text{url}} \ge \tau$.
2. **Stage 2 Passive HTTP (`investigator.investigate`):** Run existing SSRF-safe `safe_fetch()` + `analyse_html()` + `page_reliability()`.
3. **Selective Rendering Eligibility Gate (all conditions must pass):**
   - Feature flag `PHISHORA_DYNAMIC_RENDER=1` enabled AND external sandboxed renderer sidecar is configured/healthy.
   - `report.fetched is True` AND `report.page_reliable is True` (never render HTTP `4xx/5xx`, Cloudflare/WAF challenges, or SSRF errors).
   - **Refined Unrendered-Shell Predicate** (replaces Phase 3's `#main-content` false triggers):
     - `(num_self_refs + num_external_refs) <= 3` **AND** `num_images < 2`, **AND**
     - At least one of: empty mount container (`#root`, `#app`, `#__next`, `#__nuxt`, `app-root` with `<= 2` child elements and `num_js >= 1`), **OR** `num_js >= 1` with `num_images == 0` and (`visible_body_chars < 300` or `_JS_REDIRECT` detected).
   - Measured offline on the `675` reliable real pages: fires on only **`5.19%` (`35/675`)** of reliable traffic while targeting **`34/69` (`49.3%`)** of passive Stage 2 XGB FPs.
4. **Isolated Renderer Sidecar Boundary:**
   - Dedicated non-root Chromium container (sandbox **enabled**, no `--no-sandbox`, seccomp/userns intact, ephemeral incognito context per scan, downloads & service workers disabled).
   - Isolated network namespace with no route to host loopback/RFC1918/metadata CIDRs; all egress proxied through IP-pinned public host validator (blocking HTTP, HTTPS, and WebSocket `ws://`/`wss://` to non-public IPs).
5. **Timeouts, Retries & Resource Limits:**
   - **No automatic retries** (prevents amplifier DoS on slow/malicious pages).
   - Navigation + DOM settle budget: `3.5 s` hard render timeout (`<= 5.0 s` RPC deadline from Flask), bounded settle (`~400–500 ms` post-load), max container concurrency capped via semaphore (`<= 2` concurrent contexts), `512 MB–1 GB` memory limit per renderer container, and deterministic process-group cleanup (`killpg` / Job Object).
6. **Failure Behavior:**
   - On timeout, crash, circuit-breaker open, or renderer SSRF block: **gracefully retain passive Stage 2 result** (with an informational note `"Dynamic rendering timed out/unavailable; passive HTML used"`), unless rendered result returned HTTP `>=400`/WAF challenge (in which case mark `page_reliable = False`).
7. **Feature Extraction & No-Double-Counting Risk Fusion:**
   - Pass rendered DOM HTML and browser's validated `final_url` through the **exact unmodified `analyse_html(rendered_html, final_url, requested_url=url)` -> `PAGE_MODEL_FEATURES`** (`25` features).
   - **Prevent Double Counting:** Replace (do **not** merge or stack) passive `report.features`, `p_page`, and content indicators with the rendered pass's features/indicators, retaining only unique connection-level `NETWORK_INDICATORS` from the initial passive hop (`TLS_CERTIFICATE_ERROR`, `LONG_REDIRECT_CHAIN`). `risk_engine.fuse()` executes once with unchanged weights ($\alpha = 0.40$, bands `35/65`).
8. **Observability:** Log `render_triggered`, `render_trigger_reason`, `render_elapsed_ms`, `render_status` (`ok`/`timeout`/`blocked`/`error`), and `changed_feature_count` without logging sensitive query strings or PII.

---

## 10. Regression & Preservation Checks

Ran the full existing production test suite in a clean temporary Python `3.12.8` virtual environment (`requirements.txt`) after creating all Phase D artifacts:
- Command: `pytest "2 Source Code\phishora_ai\tests" -p no:cacheprovider -q`
- Result: **`86 passed in 23.42s`** (`0` failed, `0` skipped, exit code `0`).
- Checked `git status --short`: zero modifications to Stage 1 (`features.py`, `url_model.json`), Stage 2 (`page_model_xgb.json`, `page_model.json`, `investigator.py`, `pipeline.py`, `portable.py`, `explain.py`), `risk_engine.py`, `risk_config.json`, `webapp/app.py`, `db.py`, `Dockerfile`, or `tests/`.

---

## 11. Exact Files Created in Phase D (All Isolated Under `experiments/phase_d_dynamic_rendering/`)

- [PHASE_D_DYNAMIC_RENDERING_REPORT.md](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/PHASE_D_DYNAMIC_RENDERING_REPORT.md)
- [security_review.md](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/security_review.md)
- [dataset_manifest.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/dataset_manifest.csv)
- [passive_vs_rendered_results.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/passive_vs_rendered_results.csv)
- [feature_comparison.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/feature_comparison.csv)
- [performance_results.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/performance_results.csv)
- [probe_security_vectors.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/probe_security_vectors.py) & [security_probe_results.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/security_probe_results.json)
- [build_phase_d_dataset.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/build_phase_d_dataset.py) & `fixtures/` (`25` HTML fixtures + `7` static assets)
- [evaluate_phase_d.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/evaluate_phase_d.py), [model_evaluation_summary.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/model_evaluation_summary.json), [performance_summary.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/performance_summary.json), and [offline_live_corpus_spa_audit.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/offline_live_corpus_spa_audit.json)
- [passive_vs_rendered_latency.png](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/figures/passive_vs_rendered_latency.png) & [model_metrics_by_subgroup.png](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/figures/model_metrics_by_subgroup.png)

---

## 12. Final Decision

**Recommendation: `APPROVE ONLY AFTER SPECIFIC SECURITY/PERFORMANCE FIXES`**

Controlled dynamic rendering demonstrably eliminates passive Stage 2 false positives across client-rendered legitimate SPAs (`100% -> 0%` FPR on `js_legitimate`; targets `49.3%` of real-world reliable passive XGB false alarms while firing on only `5.19%` of pages) and uncovers hidden external credential-harvesting forms on `7/8` JS phishing pages. However, the existing Phase 3 Chrome prototype must **not** be integrated as-is due to `--no-sandbox`, unblocked redirect/WebSocket/`file://` SSRF exposure, >32 KB CLI silent failures, orphan process hangs, and `~182 MB–613 MB` / `~873 ms` per-render runtime overhead. Future Phase D2 integration is justified only behind an **out-of-process, sandbox-enabled browser sidecar enforced by network-namespace/proxy egress controls, refined selective triggering (`5.19%` trigger budget), strict concurrency caps, and graceful passive fallback**.
