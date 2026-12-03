# Phishora AI — Phase C2: Stage 2 XGBoost Production Integration Report

**Date:** December 3, 2026  
**Environment:** Windows, Python `3.12.8`, XGBoost `3.0.5`, scikit-learn `1.6.1`, Flask `3.1.0`, Node `v22.15.0`  
**Status:** Complete & Verified (Stage 1, Phase A stabilization, and SSRF protections preserved)

---

## 1. Summary of Integration

Phase C2 integrated the validated Stage 2 XGBoost webpage classifier (`page_model_xgb.json`) into the Phishora AI production pipeline (`2 Source Code/phishora_ai/`) while keeping the original `PortableLogReg` model (`models/page_model.json`) intact as a one-line rollback option:

1. **Fixed XGBoost Cross-Version `base_score` Serialization:** Re-exported `page_model_xgb.json` into `2 Source Code/phishora_ai/models/page_model_xgb.json` via `xgb.Booster.save_model()` under XGBoost `3.0.5` with scalar `base_score="4.235754E-1"`, eliminating the XGBoost `3.1.1` bracketed-string (`"[4.235754E-1]"`) deserialization hazard without altering production dependency bounds.
2. **Model-Aware Loader & Explicit Selection (`phishora/pipeline.py`, `phishora/config.py`, `models/risk_config.json`):** Updated `PhishoraAnalyzer` to load **exclusively one** configured Stage 2 model (`"xgb"` or `"logreg"`), fail explicitly on missing/corrupt artifacts (never silently falling back), and report `"page_model"` (`"page_xgb"` or `"page_lr"`) in results.
3. **TreeSHAP Explainability (`phishora/portable.py`, `phishora/explain.py`):** Implemented `PortableXGB.contributions()` and updated `explain.contributions()` to support both `PortableLogReg` and `PortableXGB` safely.
4. **Risk Engine Compatibility:** Preserved $\alpha = 0.40$ (`URL_WEIGHT`), $\tau = 0.03$ (`ESCALATION_THRESHOLD`), verdict bands (`35.0` / `65.0`), and all heuristic rules.
5. **Docker & Production Tests:** Updated `Dockerfile` to package `models/page_model_xgb.json` alongside `models/page_model.json` and added [test_stage2_xgb_integration.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/tests/test_stage2_xgb_integration.py) (**86/86** total production test cases passing).

---

## 2. XGBoost Serialization Fix

- **Root Cause Identified:** The Phase 2/3 research artifact (`experiments/phase_2/final_models/page_model_xgb.json`) was serialized by **XGBoost `3.1.1`** (`version: [3, 1, 1]`), which writes `learner.learner_model_param.base_score` as `"[4.235754E-1]"`. Under **XGBoost `3.0.5`** (valid under `requirements.txt` `xgboost>=2.0`), `Booster.load_model()` silently fails to parse brackets and defaults `base_score` to `0.5` (shifting SHAP bias from `-0.3639` to `-0.0558`).
- **Fix Applied:** Normalized `base_score` to scalar `"4.235754E-1"`, loaded the `300`-tree / `22,122`-node booster in **XGBoost `3.0.5`**, and re-saved it via `xgb.Booster.save_model()` to [models/page_model_xgb.json](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/models/page_model_xgb.json) (`1,365,039` bytes, `version: [3, 0, 5]`, `base_score: "4.235754E-1"`, `num_features: 25`).
- **Verification Against Reference (`N = 47,048` canonical test pages):**
  - `Test F1 = 0.995311686056607`, `FP = 66`, `FN = 123`, `Brier = 0.003996959495221669`, `SHAP bias = -0.36389416` — **identical to 16 decimal places** to `experiments/phase_2/page_model/page_candidates_comparison.json`.
  - *(Minimum XGBoost version caveat: tested on `3.0.5`; older `2.0.x` releases were not installed locally, while `requirements.txt` remains unchanged at `xgboost>=2.0`.)*

---

## 3. Model Loader Changes (`phishora/pipeline.py` & `phishora/config.py`)

- **`phishora/config.py`:** Added default `PAGE_MODEL_TYPE = "logreg"` and `PHISHORA_PAGE_MODEL` environment variable override in `config.get()`.
- **`phishora/pipeline.py` (`PhishoraAnalyzer.__init__`, `stage2`, `analyze`):**
  - Resolves Stage 2 model selection in priority order: explicit `page_model_type` argument → `PHISHORA_PAGE_MODEL` env var → `model_dir/risk_config.json["PAGE_MODEL_TYPE"]` → `config.get("PAGE_MODEL_TYPE")`.
  - Validates `selected_page_type in ("xgb", "logreg")` (raises `ValueError` otherwise).
  - Loads **only** the selected model (`page_model_xgb.json` for `"xgb"`, or `page_model.json`/`page_model.joblib` for `"logreg"`), verifies feature count (`25 == len(PAGE_MODEL_FEATURES)`), and fails explicitly (`FileNotFoundError` / `ValueError`) if missing or corrupt—never silently substituting LogReg when XGBoost is configured.
  - Preserves Stage 1 loading (`url_model.json` / `url_model.joblib`) untouched.
  - Exposes `"page_model": self.page_model_name` (`"page_xgb"` or `"page_lr"`) in `analyze()` output without altering any existing API keys.

---

## 4. Explainability Implementation (`phishora/portable.py` & `phishora/explain.py`)

- **`PortableXGB` (`phishora/portable.py`):**
  - Updated `__init__(self, booster, features=None)` and `load_xgb(path, features=None)` (adding explicit `FileNotFoundError` check).
  - Added `PortableXGB.contributions(self, X) -> np.ndarray` returning exact TreeSHAP feature attributions via `booster.predict(DMatrix, pred_contribs=True)[:, :-1]`.
- **`explain.contributions()` (`phishora/explain.py`):**
  - Replaced hardcoded `"page_lr"` assumption in `pipeline.py:stage2()` with `contributions(self.page_model, self.page_model_name, xv[0])`.
  - Updated `explain.contributions()` to guard against `None`, empty arrays, non-finite inputs, and shape/feature mismatches safely (returning `None` instead of crashing or fabricating values), and to support `PortableXGB`, `PortableLogReg`, `"page_xgb"`, and `"page_lr"`.
- **Additivity Verified:** Maximum probability discrepancy $|\sigma(\sum \phi_j + \phi_0) - P_{\text{xgb}}|$ verified `< 1e-4` (`~4.5e-7`) with exact SHAP bias `-0.36389416`.

---

## 5. Risk Engine Compatibility (`phishora/risk_engine.py` & `models/risk_config.json`)

- [models/risk_config.json](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/models/risk_config.json) preserves `"URL_WEIGHT": 0.4` ($\alpha=0.40$) and `"ESCALATION_THRESHOLD": 0.03` ($\tau=0.03$) and sets `"PAGE_MODEL_TYPE": "xgb"`.
- `phishora/risk_engine.py` was left **unmodified**; `fuse()` continues applying $100 \times (0.40 \cdot P_{\text{url}} + 0.60 \cdot P_{\text{page}}) + \text{rule\_points}$ (`SAFE_UPPER = 35.0`, `PHISHING_LOWER = 65.0`, `RULE_POINTS_CAP = 30.0`, `CRITICAL_FLOOR = 80.0`).

---

## 6. Files Modified & Added

| File | Action | Purpose |
| :--- | :--- | :--- |
| [models/page_model_xgb.json](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/models/page_model_xgb.json) | Added | Re-serialized XGBoost `3.0.5` artifact with scalar `base_score="4.235754E-1"` |
| [models/risk_config.json](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/models/risk_config.json) | Modified | Added `"PAGE_MODEL_TYPE": "xgb"` while preserving `URL_WEIGHT=0.4`, `ESCALATION_THRESHOLD=0.03` |
| [phishora/config.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/config.py) | Modified | Added `PAGE_MODEL_TYPE = "logreg"` default & `PHISHORA_PAGE_MODEL` override |
| [phishora/portable.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/portable.py) | Modified | Added `PortableXGB.contributions()` and existence validation in `load_xgb()` |
| [phishora/explain.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/explain.py) | Modified | Model-aware `contributions()` supporting `PortableXGB`/`"page_xgb"` and safe error handling |
| [phishora/pipeline.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/pipeline.py) | Modified | Single-model Stage-2 selection (`"xgb"` \| `"logreg"`), validation, `"page_model"` output key |
| [Dockerfile](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/Dockerfile) | Modified | Copies `models/page_model_xgb.json` into container image alongside `models/page_model.json` |
| [tests/test_stage2_xgb_integration.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/tests/test_stage2_xgb_integration.py) | Added | 7 integration tests covering all Phase C2 verification criteria |
| [PHASE_C2_STAGE2_INTEGRATION_REPORT.md](file:///C:/Users/Madhu/Documents/PHISHORA/PHASE_C2_STAGE2_INTEGRATION_REPORT.md) | Added | This report |

---

## 7. Model Selection and Rollback Instructions

`models/page_model.json` (Logistic Regression) remains intact in `2 Source Code/phishora_ai/models/` and in the Docker image. To roll back immediately to Logistic Regression without modifying code:

- **Option 1 (Environment Variable — Instant / Zero File Edits):**
  ```powershell
  $env:PHISHORA_PAGE_MODEL = "logreg"
  python webapp/app.py
  ```
  *(Linux/Docker/Render: set `PHISHORA_PAGE_MODEL=logreg`.)*
- **Option 2 (Persistent Config File):**
  Edit `2 Source Code/phishora_ai/models/risk_config.json` and change `"PAGE_MODEL_TYPE": "xgb"` to `"PAGE_MODEL_TYPE": "logreg"`.
- **Option 3 (Programmatic):**
  Instantiate `PhishoraAnalyzer(page_model_type="logreg")`.

---

## 8. Tests Executed and Actual Results

| Check / Test Suite | Result | Details |
| :--- | :--- | :--- |
| `test_url_and_features.py` | **24 passed, 0 failed** | Stage 1 URL parsing, IDN, brand, 40/42 features |
| `test_investigator_and_risk.py` | **13 passed, 0 failed** | SSRF socket guard, DNS rebinding, Reliability Gate, risk fusion |
| `test_pipeline_and_app.py` | **15 passed, 0 failed** | End-to-end analyzer, Flask routes, API, public rate limits & headers |
| `test_phase2_improvements.py` | **7 passed, 0 failed** | Phase 2 model artifacts & gating checks |
| `test_phase_a_stabilization.py` | **20 passed, 0 failed** | SQLite lifecycle, JSON API validation, concurrent init, fetch deadlines |
| `test_stage2_xgb_integration.py` | **7 passed, 0 failed** | XGBoost loading, LogReg fallback, reference parity, TreeSHAP, invalid-artifact handling |
| **Total Production Test Cases** | **86 passed, 0 failed** | Executed via Python `3.12.8` pytest shim (`pytest` CLI not installed globally) |
| **Synthetic Lab (`lab_server.py`)** | **10/10 passed** | All 5 lab URLs passed with `page_xgb` (`Safe 5.6`, `Phishing 100.0`) AND `page_lr` rollback (`Safe 5.5`, `Phishing 100.0`), all producing `page_reasons` |
| **Browser JS Parity (`node v22.15.0`)** | **50/50 sampled passed** | `featBad: 0`, `probBad: 0`, `shapBad: 0`, `maxP: 1.41e-7`, `maxS: 2.22e-6` |

---

## 9. Baseline vs. Integrated Performance

On canonical `phiusiil_pages.csv.gz` Test (`N = 47,048`; standalone Stage 2 and Hybrid $\alpha=0.40, \tau=0.03$):

| Metric | Previous Production (`PortableLogReg`) | Integrated (`page_model_xgb.json`) | Change |
| :--- | ---: | ---: | ---: |
| **Stage-2 F1 / Accuracy** | `0.9927` / `0.9938` | **`0.9953`** / **`0.9960`** | **+0.26% F1** |
| **Stage-2 False Positives / FPR** | `163` / `0.61%` | **`66`** / **`0.25%`** | **−59.5% FPs** |
| **Stage-2 False Negatives / FNR** | `131` / `0.65%` | **`123`** / **`0.61%`** | **−6.1% FNs** |
| **Stage-2 Brier / ECE** | `0.00596` / `0.00695` | **`0.00400`** / **`0.00463`** | **−33.0% Brier** |
| **Hybrid Two-Stage F1 / FP / FN** | `0.9939` / `88` / `157` | **`0.9955`** / **`39`** / **`144`** | **−55.7% Hybrid FPs** |
| **Median Single Inference + SHAP** | `0.086 ms` | `3.864 ms` | `+3.78 ms` (<0.4% of live HTTP fetch) |

---

## 10. Remaining Limitations

1. **Stage-2 Natural-Language Templates (`explain.py`):** `top_reasons()` works cleanly for all 25 Stage-2 features using `"{description} = {value}"` formatting; dedicated prose templates for page features remain optional future UX polish.
2. **Unseen Deep-Link / SPA Distribution Shift:** As documented in Phase C, passive HTTP extraction without dynamic rendering still yields ~`15.6%` standalone false positives on real-world non-PhiUSIIL deep links; Headless Chrome dynamic rendering remains deferred and unintegrated per scope boundaries.
3. **`pytest` Package Installation:** Native `python -m pytest` requires installing `requirements.txt` inside a `.venv` (`pytest>=7.4` is already declared in `requirements.txt`).

---

## 11. Confirmation of Preserved Functionality

- **Stage 1 URL Model:** `models/url_model.json` (`300` trees, `depth=6`, `40` DEPLOY features) and `url_model_meta.json` are completely unmodified; Candidate 2B was not integrated.
- **SSRF & Phase A Protections:** `_guarded_create_connection`, cumulative `safe_fetch()` deadline, `db.py` connection closing, and `webapp/app.py` validation & thread-safe initialization remain intact and verified.
- **25 DOM Features & Stage 2 Passive Rules:** `investigator.py` (`PAGE_MODEL_FEATURES`, `analyse_html`, `page_reliability`) and `risk_engine.py` remain completely unmodified.
