# Phishora AI — Phase C: Stage 2 XGBoost Model (`page_model_xgb.json`) Evaluation Report

**Date:** December 3, 2026  
**Evaluation Environment:** Windows, Python `3.12.8`, XGBoost `3.0.5`, scikit-learn `1.6.1`, NumPy `2.2.6`, pandas `2.2.3`  
**Isolated Phase C Directory:** [experiments/phase_c_page_model/](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_c_page_model)  
**Production Status:** Unmodified (Phase A stabilization and Phase B rejection intact; Stage 2 remains `PortableLogReg`)

---

## 1. Executive Summary

This report evaluates the experimental Stage 2 webpage classifier **`page_model_xgb.json`** (`300` trees, `max_depth=6`) against the **currently integrated Stage 2 production Logistic Regression model** (`2 Source Code/phishora_ai/models/page_model.json`, `C=1.0`, `PortableLogReg`) across feature compatibility, dataset/DOM-template leakage, canonical performance, unseen-domain and live-website generalization, calibration, latency, and production integration readiness.

### Key Findings
1. **99.53% Test F1 Is Reproducible — With Two Important Caveats:**
   - **Reproducible Accuracy & FP Reduction:** With its `base_score` properly parsed, `page_model_xgb.json` achieves **`99.53%` F1** (`99.60%` accuracy, `99.67%` precision, `99.39%` recall) on the `47,048` canonical test pages, cutting false positives by **59.5%** (`163 → 66`) and reducing Brier error by **33.0%** (`0.00596 → 0.00400`) vs production `PortableLogReg` (`99.27%` F1).
   - **Caveat 1 — Exact DOM-Vector Repetition in `PhiUSIIL`:** Registered domains are **100% disjoint** across splits (`0` domain overlap), **contradicting** a misstatement in `reports/PHASE_3_FINAL_REPORT.md`. However, **`36.90%` (`17,360 / 47,048`) of test pages—and `85.80%` (`17,319 / 20,185`) of phishing test pages—share an identical 25-feature DOM vector with training rows**. On the `29,688` truly unseen DOM vectors, XGBoost still outperforms LogReg on F1 (`96.78%` vs `95.46%`) and cuts FPs by **60.1%** (`163 → 65`), **but has `+18` more false negatives (`118` vs `100`)**.
   - **Caveat 2 — Live Unseen Websites (`675` real-world reliable fetches):** On `308` real-world unseen `CuratedLinks` deep pages, XGBoost reduces FPR modestly from `16.88%` (`52` FPs) to `15.58%` (`48` FPs).
2. **Same Cross-Version `base_score` Serialization Hazard Found in Phase B:** `page_model_xgb.json` was exported by XGBoost `3.1.1` with bracketed `base_score="[4.235754E-1]"`. Under XGBoost `3.0.5`, `load_xgb()` silently resets the bias from `-0.3639` to `-0.0558`, increasing test FPs (`66 → 83`) and hybrid FPs (`39 → 46`).
3. **Production Code Is Not Yet Compatible:** `phishora/pipeline.py` only loads `PortableLogReg` or `.joblib` for Stage 2 and hardcodes `"page_lr"` in `explain.contributions()`, while `PortableXGB` lacks `.contributions()`. Dropping `page_model_xgb.json` into `models/page_model.json` would crash `PhishoraAnalyzer`.

### Final Recommendation: **`APPROVE AFTER SPECIFIC FIXES`**

---

## 2. Existing Logistic Regression Architecture

- **Artifact:** [2 Source Code/phishora_ai/models/page_model.json](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/models/page_model.json) (`2,426` bytes; companion `page_model.joblib`, `2,048` bytes).
- **Runtime Class:** `PortableLogReg` ([phishora/portable.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/portable.py)).
- **Preprocessing & Formulation:** Applies `log1p(clip(X, 0, None))`, standardizes using stored training `mean` and `scale`, and computes $\sigma(Z \cdot w + b)$ with `C=1.0`, `intercept = -3.6755`.
- **Explainability:** Exact Linear SHAP via `PortableLogReg.contributions(X)` in standardized space.

---

## 3. Experimental XGBoost Architecture

- **Artifact Locations (byte-identical, SHA-256 `276ab41fcdc77393...`):**
  - [experiments/phase_2/page_model/best_page_model_xgb.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_2/page_model/best_page_model_xgb.json)
  - [experiments/phase_2/final_models/page_model_xgb.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_2/final_models/page_model_xgb.json)
  - [experiments/phase_3/final_models/page_model_xgb.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_3/final_models/page_model_xgb.json)
- **Training Script:** [experiments/phase_2/page_model/train_page_candidates.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_2/page_model/train_page_candidates.py) (lines 215–219).
- **Hyperparameters:** `XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1, subsample=0.8, colsample_bytree=0.8, tree_method="hist", eval_metric="logloss", random_state=42)`.
- **Booster Structure:** `1,365,097` bytes (`1.30 MB`), `300` trees, `22,122` total nodes, `num_feature=25`, serialized by XGBoost `3.1.1` (`version: [3, 1, 1]`), `base_score="[4.235754E-1]"`.

---

## 4. Dataset and Training Methodology

Trained and evaluated on [3 Dataset/processed/phiusiil_pages.csv.gz](file:///C:/Users/Madhu/Documents/PHISHORA/3%20Dataset/processed/phiusiil_pages.csv.gz) (aligned subset of `PhiUSIIL-2024` URLs from `urls.csv.gz`):

| Split | Total Pages | Benign (`0`) | Phishing (`1`) | Phishing % | Unique URLs | Unique Domains |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Train (70%)** | `163,959` | `94,510` | `69,449` | `42.36%` | `163,959` | `138,156` |
| **Validation (10%)** | `23,676` | `13,476` | `10,200` | `43.08%` | `23,676` | `19,784` |
| **Test (20%)** | `47,048` | `26,863` | `20,185` | `42.90%` | `47,048` | `39,359` |
| **Total** | **`234,683`** | **`134,849`** | **`99,834`** | **`42.54%`** | **`234,683`** | **`197,299`** |

Both models exclude the two HTML formatting features (`line_of_code`, `largest_line_length`) via `PAGE_MODEL_FEATURES`, leaving `25` active structural/semantic DOM features.

---

## 5. Data Leakage Audit

Verified directly on `phiusiil_pages.csv.gz`:
- **Duplicate URLs:** `0` (`234,683` rows = `234,683` unique canonical URLs; `train ∩ test` URLs = `0`).
- **Domain Overlap Across Splits:** `train ∩ val = 0`, `train ∩ test = 0`, `val ∩ test = 0`. *(Clarification: `PHASE_3_FINAL_REPORT.md` Section 4.5 erroneously asserted registered domain overlap in `phiusiil_pages.csv.gz`; actual domain overlap is zero.)*
- **Exact 25-Feature DOM Vector Repetition (Structural Template Clustering):**
  - `163,959` train rows collapse to `99,337` unique 25-feature vectors; `47,048` test rows collapse to `28,699` unique vectors.
  - **`17,360` test rows (`36.90%` of test) match an exact 25-feature vector already present in `train`** (`17,357` with identical pure label, only `3` mixed/conflicting).
  - Crucially, **`85.80%` (`17,319 / 20,185`) of test phishing pages have exact 25-feature matches in train**, compared to only **`0.15%` (`41 / 26,863`) of test benign pages**.
  - **Impact on 99.53% F1:** Because phishing kits frequently reuse identical minimal DOM templates across disposable domains, ~86% of test phishing rows are exact feature-space replicas of training phishing templates. Section 9 isolates performance on the `29,688` strictly unseen DOM vectors to measure true out-of-template generalization.

---

## 6. Feature Compatibility

Verified between [phishora/investigator.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/investigator.py) (`PAGE_MODEL_FEATURES`), `models/page_model.json`, and `page_model_xgb.json`:

- **Exact 25/25 Schema & Order Match:** Both models expect the exact 25 features in `PAGE_MODEL_FEATURES` order (`0` nulls in dataset).
- **Formatting Features Excluded:** `line_of_code`, `largest_line_length` excluded in both.
- **Preprocessing Difference:** `PortableLogReg` applies `log1p + StandardScaler` internally inside `standardise()`; `PortableXGB` consumes raw `float32` counts/binaries directly. Both accept identical `page_vector(report.features, PAGE_MODEL_FEATURES)` output and return `(n, 2)` `[P(benign), P(phishing)]` probabilities (`0=Benign`, `1=Phishing`).

| # | Feature | Type | Range in Data | # | Feature | Type | Range in Data |
|---:|---|---|---|---:|---|---|---|
| 0 | `has_title` | binary | `[0, 1]` | 13 | `has_hidden_fields` | binary | `[0, 1]` |
| 1 | `domain_title_match` | float | `[0, 100]` | 14 | `has_password_field` | binary | `[0, 1]` |
| 2 | `has_favicon` | binary | `[0, 1]` | 15 | `bank_keywords` | binary | `[0, 1]` |
| 3 | `has_robots` | binary | `[0, 1]` | 16 | `pay_keywords` | binary | `[0, 1]` |
| 4 | `is_responsive` | binary | `[0, 1]` | 17 | `crypto_keywords` | binary | `[0, 1]` |
| 5 | `num_url_redirects` | binary | `[0, 1]` | 18 | `has_copyright` | binary | `[0, 1]` |
| 6 | `num_self_redirects` | binary | `[0, 1]` | 19 | `num_images` | count | `[0, 8956]` |
| 7 | `has_description` | binary | `[0, 1]` | 20 | `num_css` | count | `[0, 35820]` |
| 8 | `num_popups` | count | `[0, 602]` | 21 | `num_js` | count | `[0, 6957]` |
| 9 | `num_iframes` | count | `[0, 1602]` | 22 | `num_self_refs` | count | `[0, 27397]` |
| 10 | `external_form_submit` | binary | `[0, 1]` | 23 | `num_empty_refs` | count | `[0, 4887]` |
| 11 | `has_social_net` | binary | `[0, 1]` | 24 | `num_external_refs` | count | `[0, 27516]` |
| 12 | `has_submit_button` | binary | `[0, 1]` | | | | |

---

## 7. Comparative Performance Metrics

### 7.1 Canonical Test Split (`N = 47,048`; `26,863` Benign / `20,185` Phishing)

| Metric | Production LogReg (`C=1.0`) | XGBoost (As-Shipped XGB `3.0.5`) | XGBoost (Fixed `base_score` / XGB `3.1.1`) | Delta (Fixed XGB − LogReg) |
| :--- | ---: | ---: | ---: | ---: |
| **Accuracy** | `0.9938` | `0.9958` | **`0.9960`** | **+0.0022** |
| **Precision** | `0.9919` | `0.9959` | **`0.9967`** | **+0.0048** |
| **Recall** | `0.9935` | **`0.9944`** | `0.9939` | **+0.0004** |
| **F1-Score** | `0.9927` | `0.9951` | **`0.9953`** | **+0.0026** |
| **ROC-AUC** | `0.9994` | `0.9997` | **`0.9997`** | **+0.0003** |
| **PR-AUC** | `0.9993` | `0.9997` | **`0.9997`** | **+0.0004** |
| **FPR** | `0.0061` | `0.0031` | **`0.0025`** | **−0.0036 (−59.5% FPs)** |
| **FNR** | `0.0065` | **`0.0056`** | `0.0061` | **−0.0004 (−8 FNs)** |
| **Confusion Matrix (`TN / FP / FN / TP`)** | `26700 / 163 / 131 / 20054` | `26780 / 83 / 114 / 20071` | **`26797 / 66 / 123 / 20062`** | `−97 FP, −8 FN` |
| **Brier Score** | `0.00596` | **`0.00380`** | `0.00400` | **−0.00197 (−33.0%)** |
| **ECE** | `0.00695` | **`0.00367`** | `0.00463` | **−0.00232 (−33.4%)** |

### 7.2 End-to-End Two-Stage Hybrid Impact (`models/url_model.json` + $\alpha=0.40, \tau=0.03$, `N = 47,048`)
- **Production (`LogReg`):** `F1 = 0.9939`, `Precision = 0.9956`, `Recall = 0.9922`, `FPR = 0.0033` (`88` FP, `157` FN), Brier `0.01865`.
- **With `XGBoost` (Fixed `base_score`):** `F1 = 0.9955`, `Precision = 0.9981`, `Recall = 0.9929`, `FPR = 0.0015` (**`39` FP**, `144` FN), Brier `0.01747` (**−55.7% hybrid false positives, −13 hybrid false negatives**).

- Zoomed PR Curve: [pr_zoomed_comparison.png](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_c_page_model/figures/pr_zoomed_comparison.png)

---

## 8. False-Positive and False-Negative Analysis

Comparing `Production LogReg` vs `XGBoost (Fixed base_score)` on Canonical Test (`47,048`):
- **False Positives:** LogReg made `105` false alarms that XGBoost classified correctly, whereas XGBoost made only `8` false alarms that LogReg got right (`58` shared FPs).
- **False Negatives:** LogReg missed `46` phishing pages that XGBoost caught, whereas XGBoost missed `38` phishing pages that LogReg caught (`85` shared FNs; net `-8` FNs overall).
- **Important Nuance on Unseen DOM Vectors (`N = 29,688`):** When the `17,360` exact training-template matches are removed, XGBoost's false negatives are slightly **higher** than LogReg (`118` FNs / `4.12%` FNR vs `100` FNs / `3.49%` FNR), while its false positives remain **60.1% lower** (`65` FPs vs `163` FPs). Thus, XGBoost's `-8` net FN advantage on the full test set relies on template-matched phishing rows (`5` FNs vs `31` FNs on the `17,360` seen vectors).

---

## 9. Generalization to Unseen Domains and Real-World Live Websites

### 9.1 Unseen 25-Feature DOM Vectors (`N = 29,688`: `26,822` Benign / `2,866` Phishing)

| Subset / Model | Accuracy | Precision | Recall | F1 | FPR | FNR | FP / FN |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Seen DOM Vectors (`N = 17,360`) — LogReg** | `0.9982` | `1.0000` | `0.9982` | `0.9991` | `0.0000` | `0.0018` | `0 / 31` |
| **Seen DOM Vectors (`N = 17,360`) — Fixed XGB** | `0.9997` | `0.9999` | `0.9997` | `0.9998` | `0.0244` | `0.0003` | `1 / 5` |
| **Unseen DOM Vectors (`N = 29,688`) — LogReg** | `0.9911` | `0.9443` | **`0.9651`** | `0.9546` | `0.0061` | **`0.0349`** | `163 / 100` |
| **Unseen DOM Vectors (`N = 29,688`) — Fixed XGB** | **`0.9938`** | **`0.9769`** | `0.9588` | **`0.9678`** | **`0.0024`** | `0.0412` | **`65 / 118`** |

### 9.2 Real-World Live Websites (`live_batch1.csv` + `live_batch2.csv`, `N = 675` Reliable Benign Pages)

| Live Website Group | N | LogReg FP ($\ge 0.5$) | LogReg FPR | Fixed XGB FP ($\ge 0.5$) | Fixed XGB FPR |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **All Reliable Live Pages** | `675` | `73` | `10.81%` | `69` | **`10.22%`** |
| `PhiUSIIL legitimate home pages` | `367` | `21` | `5.72%` | `21` | `5.72%` |
| `Curated legitimate deep links` (non-PhiUSIIL) | `308` | `52` | `16.88%` | `48` | **`15.58%`** |

- On unseen real-world legitimate deep links (`308` pages outside `PhiUSIIL`), **both** models still experience `~15.6%–16.9%` standalone false alarms because legitimate deep/SPA pages differ from `PhiUSIIL` home pages—XGBoost improves this slightly (`-4` FPs) without eliminating the distribution shift.
- On the 6 synthetic/static HTML fixtures, both models agree on all verdicts (`library.html`: `0.0008` LR vs `0.0014` XGB; phishing fixtures: `0.9995–1.0`).

---

## 10. Calibration Analysis

- **Calibration Metrics (`N = 47,048`):** XGBoost achieves superior overall calibration (Brier **`0.00400`** vs `0.00596`, ECE **`0.00463`** vs `0.00695`).
- **Risk Engine Compatibility:** `risk_engine.fuse()` computes `100 * (0.40 * p_url + 0.60 * p_page) + rule_points`. Both models output well-calibrated `[0, 1]` probabilities suitable for linear fusion.
- **Cross-Version `base_score` Bias Shift:** Under XGBoost `3.0.5`, the unstripped `base_score="[4.235754E-1]"` shifts XGBoost's prior log-odds from `-0.3639` (`p=0.410`) to `-0.0558` (`p=0.486`), causing unnecessary false positives (`66 → 83`).
- Calibration Curve: [calibration_comparison.png](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_c_page_model/figures/calibration_comparison.png)

---

## 11. Latency and Resource Comparison

Measured directly on `Python 3.12.8`, `XGBoost 3.0.5` (`1,000` inference calls, `500` SHAP calls):

| Metric | Production `PortableLogReg` | Experimental `page_model_xgb.json` | Ratio |
| :--- | ---: | ---: | ---: |
| **Artifact Size** | `2,426 B` (`2.4 KB`) | `1,365,097 B` (`1.30 MB`) | **562.7×** |
| **Cold Load Time (median)** | `0.157 ms` | `93.98 ms` | **598.6×** |
| **Warm-up Inference** | `0.166 ms` | `1.283 ms` | **7.7×** |
| **RSS Memory Delta** | `~0.0 MB` | `~1.65 MB` | `+1.65 MB` |
| **Single Inference (mean / median / p95)** | `0.037 / 0.034 / 0.052 ms` | `0.376 / 0.330 / 0.583 ms` | **9.8×** |
| **Inference + SHAP (mean / median / p95)** | `0.095 / 0.086 / 0.147 ms` | `4.036 / 3.864 / 5.117 ms` | **45.1×** |

While `3.86 ms` median (+`1.65 MB` RAM) is ~45× slower than LogReg, Stage 2 only runs when a network HTTP fetch occurs (median `1,125 ms` live), so `~3.9 ms` adds **< 0.4%** to Stage-2 wall-clock latency.

---

## 12. Production Integration Requirements

To integrate `page_model_xgb.json` safely into `2 Source Code/phishora_ai/`, the following exact changes are required:

1. **Fix `base_score` Serialization / Dependency Pin:**
   - Re-export `page_model_xgb.json` with unbracketed scalar `base_score` (`"4.235754E-1"`), **and/or** normalize bracketed `base_score` / pin `xgboost>=3.1.1` in `requirements.txt`.
2. **`phishora/portable.py` (`PortableXGB`):**
   - Add a `contributions(self, X)` method calling `tree_shap_xgb` (or handle `PortableXGB` directly in `explain.contributions()`) and optionally store `features` metadata.
3. **`phishora/explain.py` (`contributions()`):**
   - Check `isinstance(model, PortableXGB)` or accept `"page_xgb"` (currently line 87 only checks `hasattr(model, "contributions")`, `model_name == "xgb"`, or `model_name in ("logreg", "page_lr")`).
   - Add natural-language `_TEMPLATES` / `_NEG_TEMPLATES` for the `25` `PAGE_MODEL_FEATURES` (optional UX improvement).
4. **`phishora/pipeline.py` (`PhishoraAnalyzer.__init__` & `stage2()`):**
   - Inspect `page_model.json` format (or `PAGE_MODEL_TYPE` in `risk_config.json`) to load either `PortableLogReg` or `PortableXGB`, and pass the actual model identifier instead of hardcoded `"page_lr"` on line 63.
5. **`Dockerfile` & `2 Source Code/phishora_ai/models/`:**
   - Copy `page_model_xgb.json` (or updated `page_model.json`) in `Dockerfile` line 16 if kept as a separate filename.
6. **Note on `phishora/investigator.py` & `phishora/features.py`:** No changes needed to `PAGE_MODEL_FEATURES`, `analyse_html()`, `page_vector()`, or `risk_engine.fuse()`.

---

## 13. Risks and Limitations

1. **Silent `base_score` Deserialization Drift:** Loading an XGBoost `3.1.1` JSON under `3.0.x` shifts bias without raising errors.
2. **Higher Unseen-Template FNR (`4.12%` vs `3.49%`):** On the `29,688` unseen DOM vectors, XGBoost misses `18` more phishing vectors than LogReg (`118` vs `100`); mitigated in full hybrid mode (`144` vs `157` total FNs) via Stage-1 score + deterministic rules (`CREDENTIALS_TO_OTHER_DOMAIN`, `BRAND_IMPERSONATION`, etc.).
3. **Unseen Deep-Link Domain Shift:** Both Stage-2 models exhibit `~15.6%–16.9%` standalone false positives on live non-PhiUSIIL deep links, so Stage-2 model choice alone does not solve dynamic/SPA or deep-link distribution shift.

---

## 14. Final Recommendation

### Decision: **`APPROVE AFTER SPECIFIC FIXES`**

`page_model_xgb.json` delivers a **genuine, reproducible improvement** over production `PortableLogReg`—cutting canonical test false positives by **59.5% (`163 → 66`)**, hybrid pipeline false positives by **55.7% (`88 → 39`)**, improving Brier calibration by **33.0%**, lifting unseen-DOM-vector F1 from `95.46%` to `96.78%`, and reducing live deep-link FPR (`16.88% → 15.58%`)—at a negligible `~3.9 ms` runtime cost compared to network I/O.

However, it **must not be dropped in directly** until these four fixes are completed:
1. Resolve the XGBoost `3.1.1` bracketed `base_score` incompatibility (re-export as scalar `"4.235754E-1"` or require `xgboost>=3.1.1`).
2. Add `PortableXGB` loading and TreeSHAP dispatch in `phishora/pipeline.py`, `phishora/portable.py`, and `phishora/explain.py` (removing the hardcoded `"page_lr"` string).
3. Verify hybrid thresholds in `risk_config.json` and confirm deterministic rule coverage on unseen-template phishing pages.
4. Promote the isolated Phase C tests into `2 Source Code/phishora_ai/tests/` upon integration.

---

### Isolated Phase C Artifacts & Tests Executed
- Evaluation Script: [evaluate_stage2_page_xgb.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_c_page_model/evaluate_stage2_page_xgb.py)
- Metrics JSON: [evaluation_results.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_c_page_model/evaluation_results.json)
- Isolated Tests: [test_stage2_page_xgb.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_c_page_model/test_stage2_page_xgb.py) — **8/8 passed** (`0` failed).
