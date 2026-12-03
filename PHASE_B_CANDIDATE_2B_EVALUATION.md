# Phishora AI — Phase B: Candidate 2B URL Model Evaluation Report

**Date:** December 3, 2026  
**Evaluation Environment:** Windows, Python `3.12.8`, XGBoost `3.0.5`, scikit-learn `1.6.1`, NumPy `2.2.6`, pandas `2.2.3`  
**Evaluation Artifacts Directory:** [experiments/phase_b_candidate_2b/](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_b_candidate_2b)  
**Production Baseline Status:** Unmodified (Phase A stabilization intact; production models untouched)

---

## 1. Executive Summary

This report evaluates **Candidate 2B** (`experiments/phase_2/final_models/url_model.json`, Regularized XGBoost: `450` trees, `max_depth=8`) against the **currently integrated production URL model** (`2 Source Code/phishora_ai/models/url_model.json`, XGBoost: `300` trees, `max_depth=6`) across feature parity, dataset quality and leakage, predictive accuracy, false-positive behavior, TreeSHAP explainability, inference latency, and production compatibility.

### Key Findings
1. **Candidate 2B is inferior to the shipped production model on the primary classification metrics:** Even after correcting for a cross-version `base_score` deserialization bug, Candidate 2B underperforms production on Test Accuracy (`86.01%` vs `86.32%`), Test Precision (`83.91%` vs `84.55%`), Test Recall (`77.54%` vs `77.68%`), Test F1 (`80.60%` vs `80.97%`), Test False Positive Rate (`8.91%` / `3,405` FPs vs `8.51%` / `3,250` FPs — **+155 more false alarms**), Brier Score (`0.10643` vs `0.10626`), ECE (`0.02869` vs `0.02800`), and 2026 External Phishing Recall (`91.25%` vs `91.32%`), offering only a negligible `+0.0010` ROC-AUC gain (`0.9102` vs `0.9092`).
2. **Severe XGBoost Cross-Version Serialization Hazard (`base_score`):** Candidate 2B was exported under XGBoost `3.1.1` with vector-bracketed `base_score = "[3.7479484E-1]"`. Under XGBoost `3.0.5` (valid under `requirements.txt` `xgboost>=2.0`), `load_xgb()` silently mis-parses the bias from `-0.5117` to `+0.0008`, degrading Test FPR to **10.83% (`4,137` FPs — `+887` false alarms)** and ECE to **0.0807**, while crashing `scripts/export_browser_demo.py` (`ValueError`) and `browser_demo/phishora-core.js` (`NaN`).
3. **2.8×–3.2× Higher Resource & TreeSHAP Cost:** Candidate 2B is **2.84× larger** (`4.43 MB` vs `1.56 MB`), contains **2.93× more nodes** (`73,832` vs `25,206`), loads **2.34× slower** (`308.0 ms` vs `131.5 ms`), and increases median Stage-1 inference + TreeSHAP latency by **3.19×** (`22.91 ms` vs `7.19 ms`).
4. **Root Cause of Selection Error in Phase 2:** [train_url_candidates.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_2/url_model/train_url_candidates.py) benchmarked Candidate 2B against a mis-configured `"Candidate 1"` (`400` trees, `max_depth=8`, test F1 `80.57%`) instead of the actual shipped `300`-tree `max_depth=6` production model (`80.97%` test F1).

### Final Recommendation: **`REJECT FOR PRODUCTION`**

---

## 2. Candidate 2B Architecture

- **Artifact Locations (byte-identical, SHA-256 `bf11d3fbc7f6d0c5...`):**
  - [experiments/phase_2/url_model/best_url_model.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_2/url_model/best_url_model.json)
  - [experiments/phase_2/final_models/url_model.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_2/final_models/url_model.json)
  - [experiments/phase_3/final_models/url_model.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_3/final_models/url_model.json)
- **Metadata:** [experiments/phase_2/final_models/url_model_meta.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_2/final_models/url_model_meta.json)
- **Model Family:** `xgboost.XGBClassifier` (`objective="binary:logistic"`, `tree_method="hist"`)
- **Hyperparameters:** `n_estimators=450`, `max_depth=8`, `learning_rate=0.06`, `subsample=0.8`, `colsample_bytree=0.75`, `min_child_weight=3`, `reg_alpha=0.5`, `reg_lambda=2.0`, `random_state=42`.
- **Booster Structure:** `450` trees, `73,832` total tree nodes, `num_feature=40`, exported by **XGBoost `3.1.1`** (`version: [3, 1, 1]`), `base_score="[3.7479484E-1]"`.

---

## 3. Existing Production Model Architecture

- **Artifact Location:** [2 Source Code/phishora_ai/models/url_model.json](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/models/url_model.json) (`SHA-256: a79ebae09d301856...`)
- **Metadata:** [2 Source Code/phishora_ai/models/url_model_meta.json](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/models/url_model_meta.json)
- **Model Family:** `xgboost.XGBClassifier` (`objective="binary:logistic"`, `tree_method="hist"`)
- **Hyperparameters:** `n_estimators=300`, `max_depth=6`, `learning_rate=0.1`, `subsample=0.8`, `colsample_bytree=0.8`, `min_child_weight=1`, `random_state=42`.
- **Booster Structure:** `300` trees, `25,206` total tree nodes, `num_feature=40`, exported by **XGBoost `2.1.4`** (`version: [2, 1, 4]`), `base_score="3.7734786E-1"`.

---

## 4. Model Artifact and Training Pipeline Analysis

- **Production Training Pipeline:** [scripts/train_url_models.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/scripts/train_url_models.py) tuned 5 algorithms (`logreg`, `dtree`, `rf`, `svm`, `xgb`) across FULL (`42` features) and DEPLOY (`40` features) sets on `Train` (`213,869`), selected on `Val` (`30,552`) F1 with latency tie-breaking (`url_model.joblib`), and exported via [scripts/export_models.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/scripts/export_models.py).
- **Candidate 2B Training Pipeline:** [experiments/phase_2/url_model/train_url_candidates.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_2/url_model/train_url_candidates.py) trained 6 candidates on the **same `Train` split (`213,869`)** using cached features ([url_features_cache.npz](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_2/url_features_cache.npz)) and selected Candidate 2B by validation F1 (`0.8195`). Crucially, the test set (`61,106`) and external holdout (`10,000`) were **not** used during training.
- **No Preprocessing / Scaling Differences:** Both models consume raw `float32` 40-dimensional vectors directly from `extract_features()` without `log1p` or `StandardScaler`.

---

## 5. Dataset Quality Assessment

Verified directly from [urls.csv.gz](file:///C:/Users/Madhu/Documents/PHISHORA/3%20Dataset/processed/urls.csv.gz), [phiusiil_pages.csv.gz](file:///C:/Users/Madhu/Documents/PHISHORA/3%20Dataset/processed/phiusiil_pages.csv.gz), and [external_phishdb.csv.gz](file:///C:/Users/Madhu/Documents/PHISHORA/3%20Dataset/processed/external_phishdb.csv.gz):

| Partition | Total URLs | Benign (`0`) | Phishing (`1`) | Phishing % | Unique URLs | Unique Domains |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Train (70%)** | `213,869` | `133,712` | `80,157` | `37.48%` | `213,869` | `149,758` |
| **Validation (10%)** | `30,552` | `19,101` | `11,451` | `37.48%` | `30,552` | `21,396` |
| **Test (20%)** | `61,106` | `38,204` | `22,902` | `37.48%` | `61,106` | `42,775` |
| **Total Main Corpus** | **`305,527`** | **`191,017`** | **`114,510`** | **`37.48%`** | **`305,527`** | **`213,929`** |
| **External Holdout (2026)** | `10,000` | `0` | `10,000` | `100.00%` | `10,000` | `9,342` |

### Source Composition (`urls.csv.gz`)
- `PhiUSIIL-2024`: `134,849` benign + `99,834` phishing (`234,683` total)
- `ISCX-URL-2016`: `35,378` benign (`0` phishing)
- `CuratedLinks-2026`: `20,790` benign (`0` phishing; capped at 30/domain)
- `PhishTank-2020`: `14,676` phishing (`0` benign)
- `PhishingDatabase-2026` (External Holdout): `10,000` phishing (`0` benign; capped at 3/domain)

---

## 6. Data Leakage Investigation

Verified programmatically in `audit_datasets()`:
- **Duplicate URLs in Main Corpus:** `0` (`305,527` rows = `305,527` unique canonical URLs).
- **Cross-Split URL Overlap:** `train ∩ test = 0`, `main ∩ external = 0`.
- **Cross-Split Registered-Domain Overlap:** `train ∩ val = 0`, `train ∩ test = 0`, `val ∩ test = 0`, `main ∩ external = 0`.
- **Target-Derived / Shortcut Feature Leakage:** Both models exclude `is_https` and `has_www` (the two shortcut features that leak dataset provenance across `PhiUSIIL` vs `PhishTank`/`ISCX`).
- **Residual Dataset Limitation (Documented Bias, Not Leakage):** `ISCX-URL-2016` and `CuratedLinks-2026` contain only benign URLs, whereas `PhishTank-2020` and `external_phishdb` contain only phishing URLs. Because benign deep links (`ISCX`, `CuratedLinks`) vs root-heavy `PhiUSIIL` benign links differ structurally, both URL models exhibit ~20%–27% standalone false positives on `ISCX` and `CuratedLinks` deep links (which Stage 2 page inspection resolves).

---

## 7. Feature Compatibility Audit

Verified between [phishora/features.py](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/phishora/features.py) (`DEPLOY_FEATURE_NAMES`), both `url_model_meta.json` files, both XGBoost JSON boosters (`num_feature=40`), and live `extract_features()` vs `url_features_cache.npz` across `200` sampled corpus URLs (`max_abs_diff = 0.0`):

- **Feature Count & Order:** Exact 40/40 match (`prod_meta_matches_exact_order = True`, `cand_meta_matches_exact_order = True`).
- **Missing / Renamed / Reordered Features:** None (`0` discrepancies).
- **Excluded Shortcut Features:** `is_https`, `has_www` (excluded in both).
- **Input Format & Preprocessing:** `float32` 2D array, no missing values (`NaN` rejected/not generated by `extract_features()`), identical RFC 3986 + IDN punycode + Mozilla PSL normalization (`url_utils.py`) and 57-brand lookup (`brand.py`).

### Feature-by-Feature Compatibility Table (All 40 DEPLOY Features)

| # | Feature Name | Type & Range | Prod Index | Cand 2B Index | Status |
|---:|---|---|---:|---:|---|
| 1 | `url_length` | int/float $\ge 1$ | 0 | 0 | Exact Match |
| 2 | `host_length` | int/float $\ge 1$ | 1 | 1 | Exact Match |
| 3 | `path_length` | int/float $\ge 1$ | 2 | 2 | Exact Match |
| 4 | `query_length` | int/float $\ge 0$ | 3 | 3 | Exact Match |
| 5 | `domain_label_length` | int/float $\ge 0$ | 4 | 4 | Exact Match |
| 6 | `tld_length` | int/float $\ge 0$ | 5 | 5 | Exact Match |
| 7 | `num_dots_host` | int/float $\ge 0$ | 6 | 6 | Exact Match |
| 8 | `num_subdomains` | int/float $\ge 0$ | 7 | 7 | Exact Match |
| 9 | `num_hyphens_host` | int/float $\ge 0$ | 8 | 8 | Exact Match |
| 10 | `num_hyphens_path` | int/float $\ge 0$ | 9 | 9 | Exact Match |
| 11 | `num_slashes` | int/float $\ge 1$ | 10 | 10 | Exact Match |
| 12 | `path_depth` | int/float $\ge 0$ | 11 | 11 | Exact Match |
| 13 | `num_query_params` | int/float $\ge 0$ | 12 | 12 | Exact Match |
| 14 | `num_at` | int/float $\ge 0$ | 13 | 13 | Exact Match |
| 15 | `num_equals` | int/float $\ge 0$ | 14 | 14 | Exact Match |
| 16 | `num_ampersand` | int/float $\ge 0$ | 15 | 15 | Exact Match |
| 17 | `num_percent` | int/float $\ge 0$ | 16 | 16 | Exact Match |
| 18 | `num_underscore` | int/float $\ge 0$ | 17 | 17 | Exact Match |
| 19 | `num_tilde` | int/float $\ge 0$ | 18 | 18 | Exact Match |
| 20 | `num_digits_host` | int/float $\ge 0$ | 19 | 19 | Exact Match |
| 21 | `num_digits_path` | int/float $\ge 0$ | 20 | 20 | Exact Match |
| 22 | `digit_ratio` | float $[0, 1]$ | 21 | 21 | Exact Match |
| 23 | `letter_ratio` | float $[0, 1]$ | 22 | 22 | Exact Match |
| 24 | `special_char_ratio` | float $[0, 1]$ | 23 | 23 | Exact Match |
| 25 | `host_entropy` | float $\ge 0$ | 24 | 24 | Exact Match |
| 26 | `url_entropy` | float $\ge 0$ | 25 | 25 | Exact Match |
| 27 | `longest_token` | int/float $\ge 0$ | 26 | 26 | Exact Match |
| 28 | `avg_token_length` | float $\ge 0$ | 27 | 27 | Exact Match |
| 29 | `max_consonant_run` | int/float $\ge 0$ | 28 | 28 | Exact Match |
| 30 | `has_ip` | binary $\{0, 1\}$ | 29 | 29 | Exact Match |
| 31 | `has_port` | binary $\{0, 1\}$ | 30 | 30 | Exact Match |
| 32 | `suspicious_tld` | binary $\{0, 1\}$ | 31 | 31 | Exact Match |
| 33 | `is_shortener` | binary $\{0, 1\}$ | 32 | 32 | Exact Match |
| 34 | `has_punycode` | binary $\{0, 1\}$ | 33 | 33 | Exact Match |
| 35 | `suspicious_keywords` | int/float $\ge 0$ | 34 | 34 | Exact Match |
| 36 | `brand_impersonation` | int/float $\ge 0$ | 35 | 35 | Exact Match |
| 37 | `brand_lookalike` | binary $\{0, 1\}$ | 36 | 36 | Exact Match |
| 38 | `double_slash_path` | binary $\{0, 1\}$ | 37 | 37 | Exact Match |
| 39 | `suspicious_extension` | binary $\{0, 1\}$ | 38 | 38 | Exact Match |
| 40 | `email_in_url` | binary $\{0, 1\}$ | 39 | 39 | Exact Match |

---

## 8. Comparative Model Performance

### 8.1 Canonical Test Split (`N = 61,106`; `38,204` Benign / `22,902` Phishing)

We report **both** Candidate 2B loaded directly under local XGBoost `3.0.5` (revealing the `base_score` bug) **and** Candidate 2B with the bracketed `base_score` stripped (`"3.7479484E-1"`, matching XGBoost `3.1.1` behavior):

| Metric | Production (`300`, `d=6`) | Candidate 2B (XGB `3.0.5` As-Shipped) | Candidate 2B (`base_score` Fixed / XGB `3.1.1`) | Delta (Fixed Cand 2B − Prod) |
| :--- | ---: | ---: | ---: | ---: |
| **Accuracy** | **`0.8632`** | `0.8573` | `0.8601` | **−0.0031** |
| **Precision** | **`0.8455`** | `0.8158` | `0.8391` | **−0.0064** |
| **Recall** | **`0.7768`** | `0.7999` | `0.7754` | **−0.0014** |
| **F1-Score** | **`0.8097`** | `0.8078` | `0.8060` | **−0.0037** |
| **ROC-AUC** | `0.9092` | `0.9102` | **`0.9102`** | **+0.0010** |
| **PR-AUC** | `0.8971` | `0.8996` | **`0.8996`** | **+0.0025** |
| **FPR (Lower is better)** | **`0.0851`** | `0.1083` | `0.0891` | **+0.0040 (+155 FPs)** |
| **FNR (Lower is better)** | **`0.2232`** | `0.2001` | `0.2246` | **+0.0014 (+32 FNs)** |
| **Brier Score** | **`0.10626`** | `0.11421` | `0.10643` | **+0.00017 (worse)** |
| **ECE** | **`0.02800`** | `0.08072` | `0.02869` | **+0.00069 (worse)** |
| **External 2026 Recall (@0.50)** | **`0.9132`** | `0.9341` | `0.9125` | **−0.0007** |
| **External 2026 Gate (@0.03)** | **`0.9996`** | `1.0000` | `0.9993` | **−0.0003** |

### 8.2 Confusion Matrices (`N = 61,106`, Threshold `0.50`)

- **Production Model:** `TN = 34,954`, `FP = 3,250`, `FN = 5,112`, `TP = 17,790`
- **Candidate 2B (As-Shipped under XGB `3.0.5`):** `TN = 34,067`, `FP = 4,137`, `FN = 4,583`, `TP = 18,319`
- **Candidate 2B (Fixed `base_score`):** `TN = 34,799`, `FP = 3,405`, `FN = 5,144`, `TP = 17,758`

### 8.3 Classification Reports (Canonical Test, As-Shipped Under XGBoost `3.0.5`)

**Production Model:**
```text
              precision    recall  f1-score   support

      Benign     0.8724    0.9149    0.8932     38204
    Phishing     0.8455    0.7768    0.8097     22902

    accuracy                         0.8632     61106
   macro avg     0.8590    0.8459    0.8514     61106
weighted avg     0.8623    0.8632    0.8619     61106
```

**Candidate 2B (As-Shipped Under XGBoost `3.0.5`):**
```text
              precision    recall  f1-score   support

      Benign     0.8814    0.8917    0.8865     38204
    Phishing     0.8158    0.7999    0.8078     22902

    accuracy                         0.8573     61106
   macro avg     0.8486    0.8458    0.8471     61106
weighted avg     0.8568    0.8573    0.8570     61106
```

### 8.4 ROC & Precision-Recall Curves & Two-Stage Hybrid Impact

- ROC Curve: [roc_comparison.png](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_b_candidate_2b/figures/roc_comparison.png)
- Precision-Recall Curve: [pr_comparison.png](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_b_candidate_2b/figures/pr_comparison.png)

When paired with the unchanged Stage-2 `PortableLogReg` (`models/page_model.json`, $\alpha=0.40$) on the `47,048` test pages:
- **Production ($\tau=0.03$):** `F1 = 0.9939`, `Precision = 0.9956`, `Recall = 0.9922`, `FPR = 0.0033` (`88` FPs, `157` FNs), escalation `99.56%`.
- **Candidate 2B (as-shipped, $\tau=0.03$):** `F1 = 0.9942`, `Precision = 0.9953`, `Recall = 0.9931`, `FPR = 0.0035` (`95` FPs, `140` FNs), escalation `99.79%` (more Stage-2 network fetches and higher FPs).

On the `5,000`-URL evasion benchmark ([evasion_comparison.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_b_candidate_2b/evasion_comparison.csv)), both models retain `>= 99.94%` Stage-2 gating sensitivity at $\tau=0.03$ across `https_www`, `root_only`, and `keyword_strip`.

---

## 9. False-Positive and False-Negative Analysis

From [per_source_test.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_b_candidate_2b/per_source_test.csv) (comparing as-shipped under XGBoost `3.0.5` on Test `61,106`):

| Test Source | N | Prod FP | Cand 2B FP | Prod FN | Cand 2B FN |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `CuratedLinks-2026` (all benign) | `4,170` | `849` | `1,101` (`+252`) | `0` | `0` |
| `ISCX-URL-2016` (all benign) | `7,171` | `1,672` | `1,945` (`+273`) | `0` | `0` |
| `PhiUSIIL-2024` (mixed) | `47,048` | `729` | `1,091` (`+362`) | `4,782` | `4,354` |
| `PhishTank-2020` (all phishing) | `2,717` | `0` | `0` | `330` | `229` |

- Under XGBoost `3.0.5`, Candidate 2B produced **`902` false positives that Production classified correctly** (vs only `15` where Production erred and Candidate 2B was right). Even after fixing `base_score`, Candidate 2B still produces **`+155` more false positives (`3,405` vs `3,250`)** than Production.
- Because `phishora_ai` evaluates legitimate deep links directly at Stage 1 (when `deep="never"` or in `browser_demo/`), increased URL false positives directly degrade user trust.

---

## 10. Explainability and TreeSHAP Compatibility

Tested directly using `phishora.explain.tree_shap_xgb()` and `top_reasons()` on `1,000` canonical test samples and live URLs:

- **TreeSHAP Additivity Verified:** Across `1,000` test samples, maximum absolute probability discrepancy $|\sigma(\sum \phi_j + \phi_0) - P_{\text{xgb}}|$ was **`6.73 × 10⁻⁷`** (`< 1e-4`), proving `tree_shap_xgb()` computes exact TreeSHAP values for Candidate 2B.
- **Attribution Alignment vs. Production:** Mean Spearman $\rho$ on $|\phi|$ = **`0.9489`**, Top-1 feature agreement = **`83.8%`**, mean Top-3 overlap = **`2.46 / 3.00`**.
- **Sample Explanations Verified:**
  - `https://www.wikipedia.org/wiki/Phishing` (Legitimate): Prod `p_url=0.1567` vs Cand 2B `p_url=0.2531` (note higher false suspicion on Candidate 2B due to `base_score` shift); both rank `path_depth`, `letter_ratio`, `host_length`, `longest_token`, `url_length` in top 5.
  - `https://bit.ly/3xYzAbc` (Shortener): Prod `0.9992`, Cand 2B `0.9996`; top feature `is_shortener` in both.
  - `http://paypal.com.account-verify.secure-login.tk/webscr/login.php?cmd=_login` (Phishing): Prod `1.0000`, Cand 2B `0.9998`; identical top 5 order (`suspicious_keywords`, `host_length`, `brand_impersonation`, `suspicious_tld`, `num_subdomains`).
- **Browser Demo JS TreeSHAP Hazard:** `browser_demo/phishora-core.js` runs pure-JS recursive TreeSHAP (`treeShap`). Upgrading from `25,206` nodes to `73,832` nodes (~`2.93×`) nearly triples `model.json` payload size and JS TreeSHAP latency, and `parseFloat("[3.7479484E-1]")` produces `NaN`.

---

## 11. Inference Latency and Resource Comparison

Measured directly on this host (`Python 3.12.8`, `XGBoost 3.0.5`):

| Resource / Latency Metric | Production (`300` trees, `d=6`) | Candidate 2B (`450` trees, `d=8`) | Ratio (Cand / Prod) |
| :--- | ---: | ---: | ---: |
| **JSON File Size** | `1,560,058 B` (`1.488 MB`) | `4,430,142 B` (`4.225 MB`) | **2.84×** |
| **Total Tree Nodes** | `25,206` | `73,832` | **2.93×** |
| **Process RSS Delta (load)** | `~4.22 MB` | `~12.56 MB` | **2.98×** |
| **Cold Load Time (median of 5)** | `131.53 ms` | `308.04 ms` | **2.34×** |
| **Warm-up Inference** | `1.486 ms` | `1.846 ms` | **1.24×** |
| **Single Inference Mean / Median / P95** | `0.500 / 0.443 / 0.802 ms` | `0.809 / 0.719 / 1.371 ms` | **1.62×** |
| **Single Inference + TreeSHAP Mean / Median / P95** | `9.230 / 7.189 / 15.766 ms` | `23.168 / 22.910 / 25.850 ms` | **3.19×** (median) |
| **Batch Throughput (`61,106` URLs)** | `0.00268 ms/URL` | `0.00426 ms/URL` | **1.59×** |

---

## 12. Production Integration Requirements (If Future Candidate Is Ever Promoted)

Even though Candidate 2B is rejected, inspecting the pipeline identified exact touchpoints required for any future Stage-1 XGBoost model promotion:
1. **`2 Source Code/phishora_ai/models/url_model.json` & `url_model_meta.json`:** Replace model binary and metadata (`name`, `features`, `params`). (`PhishoraAnalyzer.__init__` in `phishora/pipeline.py` lines 24–28 loads these automatically.)
2. **`2 Source Code/phishora_ai/requirements.txt` & `scripts/export_browser_demo.py` & `browser_demo/phishora-core.js`:** Pin minimum `xgboost` version or strip brackets in `export_browser_demo.py:34` (`float(str(...).strip("[]"))`) and `phishora-core.js:314` (`parseFloat(String(...).replace(/[\[\]]/g, ""))`), then regenerate `browser_demo/model.json` and `5 Demo/Phishora_Demo_offline.html`.
3. **`2 Source Code/phishora_ai/models/url_model.joblib`:** Update `.joblib` artifact if research scripts (`evaluate_pipeline.py`, `sanity_urls.py`) or `test_pipeline_and_app.py` (line 8) depend on it.
4. **`2 Source Code/phishora_ai/models/risk_config.json`:** Re-tune `ESCALATION_THRESHOLD` ($\tau$) and `URL_WEIGHT` ($\alpha$) on `Val` before deployment.

---

## 13. Risks and Limitations

1. **Silent `base_score` Corruption Risk:** Any XGBoost `3.1+` JSON artifact loaded under XGBoost `3.0.x` (satisfied by `xgboost>=2.0` in `requirements.txt`) silently resets `[...]` `base_score` to `0.5`, inflating false positives without raising any error or warning.
2. **False-Positive Regression:** Candidate 2B produces more false positives than Production on legitimate deep links (`CuratedLinks`, `ISCX`) and `PhiUSIIL` test pages regardless of XGBoost version.
3. **3.2× Slower Synchronous TreeSHAP:** `pipeline.py:46` executes `contributions()` synchronously on every request, raising CPU time per Stage-1 check from `~7.2 ms` to `~22.9 ms` median.
4. **No External Benign Holdout:** `external_phishdb.csv.gz` is 100% phishing (`10,000` positive samples), so out-of-distribution benign false-positive shift cannot be measured beyond `CuratedLinks-2026` inside the main corpus.

---

## 14. Final Model Promotion Recommendation

### Decision: **`REJECT FOR PRODUCTION`**

Candidate 2B does **not** improve Phishora AI's Stage 1 detection system. Compared directly against the existing `300`-tree `max_depth=6` production model on identical domain-disjoint splits (`61,106` test URLs, `10,000` 2026 external URLs):
- Candidate 2B is **less accurate** (`86.01%` vs `86.32%`), has **lower F1** (`80.60%` vs `80.97%`), **higher false-positive rate** (`8.91%` vs `8.51%` even with `base_score` fixed; `10.83%` under XGBoost `3.0.5`), **worse calibration** (Brier `0.10643` vs `0.10626`), and **lower 2026 external recall** (`91.25%` vs `91.32%`).
- It simultaneously imposes **2.84× larger model size**, **2.34× slower loading**, **3.19× slower median inference + TreeSHAP**, and a **silent `base_score` deserialization bug** across XGBoost `3.0.x` / browser JS exporters.

**Next Step:** Retain the current production `models/url_model.json` (`300` trees, `max_depth=6`) and run **Phase B evaluation** on the next priority upgrade (such as Stage-2 XGBoost `page_model_xgb.json` or safe SPA handling) if desired, before making any model changes.

---

### Phase B Verification Tests Executed
All 18 focused tests in [experiments/phase_b_candidate_2b/test_candidate_2b.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_b_candidate_2b/test_candidate_2b.py) passed (`18 passed, 0 failed`), and [evaluate_candidate_2b.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_b_candidate_2b/evaluate_candidate_2b.py) generated [evaluation_results.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_b_candidate_2b/evaluation_results.json), [threshold_sweep.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_b_candidate_2b/threshold_sweep.csv), [per_source_test.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_b_candidate_2b/per_source_test.csv), [evasion_comparison.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_b_candidate_2b/evasion_comparison.csv), and both ROC/PR curve figures.
