# Phishora AI - Comprehensive Project Inventory Report

**Date of Inspection:** November 17, 2026  
**Workspace Root:** `c:\Users\sriab\OneDrive\Desktop\Projects\PHISHORA`  
**Host Environment:** Windows (Python 3.10.11)  
**Inspection Mode:** Read-Only Audit (No files modified, deleted, renamed, or downloaded)

---

## 1. Complete Folder and File Structure

The workspace is organized into a dual-structure layout:
1. **Academic/CD Distribution Master Directories** (prefixed `1` through `9`, matching the final project submission CD layout).
2. **Production/Engineering Working Directories** (`2 Source Code/phishora_ai/` containing the complete codebase, and an unnumbered `Demo/` folder containing the research paper).

```
PHISHORA/
│
├── .git/                                      [Version control directory]
├── .gitattributes                             [Git LFS & line-ending attributes]
├── README.txt                                 [Root CD release notes & table of contents]
│
├── 1 Thesis/                                  [Final academic thesis submission]
│   └── Thesis.docx                            (5.82 MB - Complete final thesis document)
│
├── 2 Source Code/                             [Source distribution wrapper]
│   ├── RUN_ME_Windows.bat                     (1.17 KB - Windows one-click launcher)
│   └── phishora_ai/                           [Primary engineering project root]
│       ├── .dockerignore                      (111 B - Docker build exclusions)
│       ├── DEPLOYMENT.md                      (3.61 KB - Production deployment guide)
│       ├── Dockerfile                         (873 B - Production container specification)
│       ├── Procfile                           (95 B - PaaS process definition)
│       ├── README.md                          (4.91 KB - Core developer README)
│       ├── render.yaml                        (378 B - Render cloud deployment config)
│       ├── requirements-deploy.txt            (123 B - Gunicorn production dependencies)
│       ├── requirements.txt                   (329 B - Application & research dependencies)
│       ├── run_all.bat                        (642 B - Windows automated reproduction batch)
│       ├── run_all.sh                         (1.17 KB - Unix reproduction script)
│       │
│       ├── browser_demo/                      [Client-side offline JS implementation]
│       │   ├── index.html                     (15.49 KB - Standalone web UI for browser demo)
│       │   ├── model.json                     (832.80 KB - Exported decision tree rules for JS)
│       │   ├── parity_ref.json                (3.39 MB - 1,800 reference feature vectors)
│       │   ├── parity_result.json             (139 B - Parity check verification results)
│       │   ├── parity_test.js                 (1.41 KB - Node.js feature parity test script)
│       │   ├── phishora-core.js               (16.57 KB - Pure JS feature extractor & XGB predictor)
│       │   └── phishora_data.json             (179.35 KB - Public Suffix List & brand dictionary)
│       │
│       ├── data/                              [Local project data directory]
│       │   ├── processed/                     (Mirrors 3 Dataset/processed/)
│       │   │   ├── data_summary.json          (2.07 KB - Corpus split & filter metadata)
│       │   │   ├── external_phishdb.csv.gz    (262.69 KB - 10,000 holdout 2026 phishing URLs)
│       │   │   ├── phiusiil_pages.csv.gz      (6.92 MB - 234,683 paired page feature records)
│       │   │   └── urls.csv.gz                (6.67 MB - 305,527 canonicalized URLs with splits)
│       │   └── raw/                           (Placeholder / documentation)
│       │       └── README.txt                 (527 B - Explains raw data location in 3 Dataset/)
│       │
│       ├── demo_site/                         [Safe synthetic test laboratory]
│       │   ├── lab_server.py                  (1.88 KB - Local test HTTP server)
│       │   └── pages/                         [Inert HTML test vectors]
│       │       ├── brand_login.html           (818 B - Spoofed PayPal credential harvester)
│       │       ├── clean_url_bad_page.html    (833 B - Neutral URL with external password post)
│       │       ├── library.html               (2.10 KB - Legitimate campus library subpage)
│       │       └── obfuscated.html            (664 B - Meta-refresh redirect chain)
│       │
│       ├── deploy/                            [Hosting templates]
│       │   └── huggingface/                   
│       │       └── README.md                  (342 B - Hugging Face Spaces frontmatter)
│       │
│       ├── docs/                              [Documentation figures and diagrams]
│       │   ├── diagrams/                      (21 items: .dot, .mmd and rendered .png diagrams)
│       │   └── screenshots/                   (11 items: UI walk-through screenshots)
│       │
│       ├── models/                            [Trained serializations & runtime configs]
│       │   ├── page_model.joblib              (2.05 KB - Stage-2 Logistic Regression joblib)
│       │   ├── page_model.json                (2.31 KB - Active 25-feature Stage-2 portable model)
│       │   ├── page_model_27feat.json         (2.49 KB - Ablated 27-feature Stage-2 model)
│       │   ├── risk_config.json               (55 B - Active risk parameters: alpha=0.4, tau=0.03)
│       │   ├── risk_config_27feat.json        (56 B - Legacy risk parameters: alpha=0.25, tau=0.03)
│       │   ├── url_model.joblib               (364.69 KB - Stage-1 40-feature XGBoost joblib)
│       │   ├── url_model.json                 (1.56 MB - Active Stage-1 XGBoost JSON model)
│       │   ├── url_model_full.joblib          (370.26 KB - Stage-1 42-feature FULL model joblib)
│       │   └── url_model_meta.json            (883 B - Stage-1 40-feature metadata & params)
│       │
│       ├── phishora/                          [Core Python library package]
│       │   ├── __init__.py                    (494 B - Package initializer)
│       │   ├── brand.py                       (5.65 KB - Brand impersonation & typosquatting)
│       │   ├── config.py                      (3.19 KB - Environment variables & runtime thresholds)
│       │   ├── db.py                          (2.31 KB - SQLite persistence for scan history)
│       │   ├── explain.py                     (5.23 KB - TreeSHAP & Linear SHAP attribution)
│       │   ├── features.py                    (8.86 KB - 40 lexical & structural URL features)
│       │   ├── investigator.py                (23.41 KB - Passive SSRF-safe page fetch & DOM parser)
│       │   ├── models.py                      (5.06 KB - Scikit-learn/XGBoost wrappers & metrics)
│       │   ├── pipeline.py                    (5.55 KB - 8-step end-to-end analysis orchestrator)
│       │   ├── portable.py                    (3.15 KB - Zero-dependency JSON model runtime)
│       │   ├── public_suffix_list.dat         (337.92 KB - Mozilla Public Suffix List snapshot)
│       │   ├── risk_engine.py                 (2.36 KB - Multi-stage evidence fusion & verdicts)
│       │   └── url_utils.py                   (7.48 KB - RFC 3986 parser & domain extractor)
│       │
│       ├── results/                           [Experimental output records & figures]
│       │   ├── 58 CSV, JSON, NPY, and TXT log files
│       │   └── figures/                       (14 publication-grade 200 dpi PNG plots)
│       │
│       ├── scripts/                           [Pipelines for training, evaluation & reproduction]
│       │   ├── analyze_live.py                (5.37 KB - Live fetch analyzer & gate evaluation)
│       │   ├── common.py                      (1.62 KB - Shared data loading utilities)
│       │   ├── cross_validate.py              (1.99 KB - 5-fold grouped CV for Stage 1)
│       │   ├── download_data.py               (2.66 KB - Public dataset downloader)
│       │   ├── evaluate_pipeline.py           (8.78 KB - Full pipeline & evasion benchmark)
│       │   ├── export_browser_demo.py         (2.67 KB - Browser JS bundle exporter)
│       │   ├── export_models.py               (1.55 KB - Scikit-learn/XGBoost to JSON exporter)
│       │   ├── harvest_benign_links.py        (3.29 KB - Curated deep-link web scraper)
│       │   ├── live_fetch.py                  (5.18 KB - Passive investigator live fetcher)
│       │   ├── live_fidelity.py               (1.95 KB - Feature extractor live fidelity validator)
│       │   ├── make_figures.py                (13.08 KB - Matplotlib thesis figure generator)
│       │   ├── prepare_data.py                (6.40 KB - Data de-duplication & disjoint splitter)
│       │   ├── refit_chosen.py                (1.38 KB - Single-step XGBoost retrainer)
│       │   ├── run_lab_demo.py                (2.78 KB - Automated test lab validation)
│       │   ├── sanity_urls.py                 (1.85 KB - Quick CLI verification checklist)
│       │   ├── take_screenshots.py            (3.91 KB - Playwright UI screenshot generator)
│       │   ├── train_page_model.py            (2.58 KB - Stage-2 Logistic Regression trainer)
│       │   ├── train_url_models.py            (5.06 KB - Stage-1 5-model benchmark trainer)
│       │   └── live_test/                     [Standalone live test harness]
│       │       ├── live_fetch.ps1             (5.85 KB - PowerShell passive fetch script)
│       │       ├── live_fetch.py              (5.18 KB - Duplicate of scripts/live_fetch.py)
│       │       ├── README.md                  (696 B - Instructions for live testing)
│       │       └── run_live_test.bat          (1.15 KB - Batch test runner)
│       │
│       ├── tests/                             [Pytest test suite]
│       │   ├── conftest.py                    (101 B - Pytest path configuration)
│       │   ├── test_investigator_and_risk.py  (4.95 KB - 13 tests: SSRF, DOM parser, fusion)
│       │   ├── test_pipeline_and_app.py       (4.94 KB - 15 tests: End-to-end analyzer & Flask API)
│       │   └── test_url_and_features.py       (3.39 KB - 24 tests: URL parsing, punycode, features)
│       │
│       └── webapp/                            [Flask web application]
│           ├── app.py                         (8.39 KB - Main Flask server with REST API)
│           ├── static/style.css               (6.94 KB - Frontend CSS styling)
│           └── templates/                     [Jinja2 HTML templates]
│               ├── about.html                 (1.85 KB - Methodology & SHAP explanation view)
│               ├── base.html                  (1.31 KB - Base layout template)
│               ├── history.html               (1.16 KB - Audit log table view)
│               └── index.html                 (5.24 KB - Main interactive analysis form)
│
├── 3 Dataset/                                 [Authoritative research corpus]
│   ├── processed/                             (Exact mirror of 2 Source Code/phishora_ai/data/processed/)
│   │   ├── data_summary.json                  (2.07 KB)
│   │   ├── external_phishdb.csv.gz            (262.69 KB)
│   │   ├── phiusiil_pages.csv.gz              (6.92 MB)
│   │   └── urls.csv.gz                        (6.67 MB)
│   └── raw/                                   [Original public benchmark archives]
│       ├── CuratedLinks_benign.txt            (3.83 MB - 48,485 raw deep links)
│       ├── ISCX_URL2016_benign.csv            (4.14 MB - 35,378 legitimate URLs)
│       ├── PhishingDatabase_active_links.txt  (4.43 MB - 59,223 raw active phishing links)
│       ├── PhishTank_online_valid.csv         (3.23 MB - 14,859 online valid phishing links)
│       └── PhiUSIIL_Phishing_URL_Dataset.csv  (56.62 MB - 235,796 paired URL/page benchmark rows)
│
├── 4 Trained Models and Results/              [Archival mirror of models and research metrics]
│   ├── models/                                (Exact mirror of 2 Source Code/phishora_ai/models/)
│   ├── results/                               (Exact mirror of 2 Source Code/phishora_ai/results/)
│   ├── Phishora_live_test/                    [Batch 1 live testing archive]
│   │   ├── live_fetch.ps1, live_fetch.py, run_live_test.bat, urls.txt (500 URLs)
│   │   ├── live_result.zip                    (7.78 MB - Downloaded raw HTML responses)
│   │   └── result/meta.json                   (247.83 KB - Fetch status & timing metadata)
│   └── Phishora_live_test2/                   [Batch 2 confirmation live testing archive]
│       ├── live_fetch.ps1, live_fetch.py, run_live_test.bat, urls.txt (500 URLs)
│       ├── live_result.zip                    (8.96 MB - Downloaded raw HTML responses)
│       └── result/meta.json                   (247.96 KB - Confirmation batch metadata)
│
├── 5 Demo/                                    [Client-facing demonstration suite]
│   ├── Phishora_Demo_offline.html             (1.04 MB - Single-file zero-install offline demo)
│   ├── diagrams/                              (Mirrors docs/diagrams/ - 21 files)
│   └── screenshots/                           (Mirrors docs/screenshots/ - 11 files)
│
├── 6 Seminar and Presentation/                [Oral examination & presentation collateral]
│   ├── Deepthi_Lahari_Project_Seminar_1.docx  (39.50 KB - Initial seminar paper)
│   ├── Phishora AI Review 2.docx              (2.11 MB - Mid-term progress review)
│   └── Phishora Presentation Final.pptx       (603.58 KB - Final viva presentation slide deck)
│
├── 7 System Architecture/                     [Architecture documentation]
│   └── System Architecture.docx               (622.84 KB - Extended design specifications)
│
├── 8 Module/                                  [Modular design specifications]
│   └── Module Description.docx                (32.02 KB - Detailed module breakdown)
│
├── 9 Design Diagrams/                         [Design documentation]
│   └── Design Diagrams.docx                   (1.92 MB - UML, DFD and ER diagrams document)
│
└── Demo/                                      [Academic Publication Drafts]
    ├── Phishora_AI_IEEE_Paper.docx            (49.30 KB - IEEE Transactions format DOCX)
    ├── Phishora_AI_IEEE_Paper.md              (37.50 KB - IEEE paper markdown manuscript)
    ├── Phishora_AI_IEEE_Paper.tex             (39.69 KB - LaTeX IEEEtran submission source)
    └── figures/                               (Mirrors results/figures/ - 14 PNG plots)
```

---

## 2. Python Source Files and Responsibilities

The core application logic resides in `2 Source Code/phishora_ai/phishora/` and `webapp/`.

| File Path | Lines | Size | Purpose & Core Responsibilities | Operational Status |
| :--- | :---: | :---: | :--- | :--- |
| `phishora/__init__.py` | 11 | 494 B | Package initialization and public API exposure (`PhishoraAnalyzer`, `safe_parse`, `extract_features`). | **Active** |
| `phishora/url_utils.py` | 205 | 7.48 KB | Strict RFC 3986 URI parsing, Unicode IDN normalization (punycode), registered domain extraction using Mozilla Public Suffix List, IPv4/IPv6 validation, and Shannon entropy computation. | **Active** (Critical foundation) |
| `phishora/brand.py` | 146 | 5.65 KB | Target brand identification, homoglyph character deconfusing (e.g., Cyrillic 'а' to Latin 'a'), Levenshtein edit-distance calculation, and brand-in-subdomain/path detection. | **Active** |
| `phishora/features.py` | 178 | 8.86 KB | Stage-1 feature engineering: extracts 40 numerical and structural URL attributes (DEPLOY set) without network access in ~1.8 ms. | **Active** (Critical foundation) |
| `phishora/investigator.py` | 496 | 23.41 KB | Stage-2 passive investigation: idempotent GET requests under strict SSRF socket filtering (blocks RFC 1918, link-local, loopback, cloud metadata), 8s timeout, 2 MB cap, zero JavaScript, and automated **Reliability Gate** (detects WAF/bot challenges). Extracts 25 DOM features. | **Active** (Critical foundation) |
| `phishora/models.py` | 130 | 5.06 KB | Model definitions, log1p feature scaling, scikit-learn model instantiation, evaluation metrics calculation, and joblib model persistence. | **Active** (Training / Eval) |
| `phishora/portable.py` | 86 | 3.15 KB | Lightweight runtime for model scoring: allows pure-Python inference of Logistic Regression and XGBoost from JSON files without heavy C-bindings or version locks. | **Active** (Runtime fallback) |
| `phishora/explain.py` | 109 | 5.23 KB | Localized explainability engine: generates per-prediction feature attributions using TreeSHAP for Stage-1 XGBoost and Linear SHAP for Stage-2 Logistic Regression, outputting human-readable security reasons. | **Active** (Explainability) |
| `phishora/risk_engine.py` | 57 | 2.36 KB | Evidence fusion engine: implements calibrated scoring formula $S = \min(100, 100 \times [(1-\alpha)P_{\text{page}} + \alpha P_{\text{url}}] + R_{\text{rules}})$ with $\alpha=0.40$ and escalation $\tau=0.03$. Outputs Safe, Suspicious, or Phishing. | **Active** (Decision core) |
| `phishora/pipeline.py` | 106 | 5.55 KB | Orchestrator class `PhishoraAnalyzer` implementing the complete 8-step workflow (RFC check -> Stage 1 -> escalation -> Stage 2 -> Reliability Gate -> fusion -> SHAP explanation -> persistence). | **Active** (System entrypoint) |
| `phishora/db.py` | 62 | 2.31 KB | Lightweight SQLite database manager for audit logging and scan history display (`/history` route). | **Active** (Persistence) |
| `phishora/config.py` | 72 | 3.19 KB | Configuration loader for thresholds ($\tau=0.03, \alpha=0.40$, score tiers 40/70), timeouts, database paths, and environment variable overrides. | **Active** |
| `webapp/app.py` | 216 | 8.39 KB | Production Flask web application: handles interactive UI routes (`/`, `/about`, `/history`) and REST API (`POST /api/analyze`) with rate limiting and security headers. | **Active** (Production UI/API) |
| `demo_site/lab_server.py` | 56 | 1.88 KB | Local HTTP server providing synthetic, harmless test web pages simulating brand credential harvesters, redirects, and clean sites. | **Active** (Testing / Demo) |

---

## 3. Dataset Files, Formats, Sizes and Record Counts

The project maintains both raw benchmark datasets and cleaned, domain-disjoint preprocessed splits.

### A. Raw Public Datasets (`3 Dataset/raw/`)

| File Name | Format | File Size | Line Count | Description / Source |
| :--- | :---: | :---: | :---: | :--- |
| `PhiUSIIL_Phishing_URL_Dataset.csv` | CSV | 56.62 MB | 235,796 | Primary public benchmark (Prasad & Chandra, 2024). Paired URL and 27 DOM features (134,850 benign, 100,945 phishing). |
| `PhishTank_online_valid.csv` | CSV | 3.23 MB | 14,859 | Active, verified phishing URLs from PhishTank crowdsourced feed. |
| `ISCX_URL2016_benign.csv` | CSV | 4.14 MB | 35,378 | Legitimate deep links representing organic web browsing from UNB ISCX 2016. |
| `CuratedLinks_benign.txt` | Plain Text | 3.83 MB | 48,485 | Deep legitimate links harvested from GitHub curated link collections. |
| `PhishingDatabase_active_links.txt` | Plain Text | 4.43 MB | 59,223 | Real-world active phishing links from Phishing.Database (2026). |

### B. Preprocessed & Domain-Disjoint Corpus (`3 Dataset/processed/` & `phishora_ai/data/processed/`)

| File Name | Format | File Size | Record Count | Schema / Columns | Split Details |
| :--- | :---: | :---: | :---: | :--- | :--- |
| `urls.csv.gz` | Gzip CSV | 6.67 MB | **305,527** | `url`, `label`, `source`, `reg_domain`, `split` | **Train:** 183,315 (60%)<br>**Val:** 61,106 (20%)<br>**Test:** 61,106 (20%)<br>Strict domain-disjoint isolation. |
| `phiusiil_pages.csv.gz` | Gzip CSV | 6.92 MB | **234,683** | `url`, `line_of_code`, `largest_line_length`, 25 DOM features... | Aligned subset of PhiUSIIL containing paired page evidence. Used for training Stage 2. |
| `external_phishdb.csv.gz` | Gzip CSV | 262.69 KB | **10,000** | `url`, `reg_domain`, `label`, `source` | Unseen external 2026 phishing holdout feed sharing zero domains with training corpus. |
| `data_summary.json` | JSON | 2.07 KB | N/A | Metadata dictionary | Documents raw ingestion counts, deduplication (2,115 removed), conflict resolution (1 removed), and final split sizes. |

---

## 4. Model Files and Saved Configurations

The models are stored in `2 Source Code/phishora_ai/models/` (and mirrored in `4 Trained Models and Results/models/`).

| Model File | Size | Format | Algorithm & Feature Set | Hyperparameters & Configuration | Operational Status |
| :--- | :---: | :---: | :--- | :--- | :--- |
| `url_model.json` | 1.56 MB | XGBoost Native JSON | **Stage-1 XGBoost (DEPLOY set)**<br>40 lexical & structural features (excludes shortcut `is_https`, `has_www`). | `max_depth`: 8, `n_estimators`: 200, `learning_rate`: 0.1, `subsample`: 0.8, `colsample_bytree`: 0.8, `objective`: `binary:logistic`. | **Active** (Production URL model) |
| `url_model_meta.json` | 883 B | JSON | Metadata descriptor for `url_model.json` | Lists exact 40 features and training hyperparameter dictionary. | **Active** (Runtime schema) |
| `url_model.joblib` | 364.69 KB | Joblib | Stage-1 XGBoost (DEPLOY set) | Python joblib serialization of the 40-feature model. | **Active** (Research/Scikit-learn) |
| `url_model_full.joblib` | 370.26 KB | Joblib | Stage-1 XGBoost (FULL set)<br>42 features (includes `is_https` and `has_www`). | Benchmark ablation model; susceptible to shortcut learning evasion. | **Archival** (Ablation reference) |
| `page_model.json` | 2.31 KB | JSON | **Stage-2 Logistic Regression**<br>25 DOM features (excludes formatting attributes). | L2 penalty, `intercept`: -3.6755, features: `mean`, `scale`, and standardized weights $\beta_j$. | **Active** (Production Page model) |
| `page_model.joblib` | 2.05 KB | Joblib | Stage-2 Logistic Regression (25 feats) | Scikit-learn joblib serialization of the active page model. | **Active** (Research/Scikit-learn) |
| `page_model_27feat.json` | 2.49 KB | JSON | Stage-2 Logistic Regression (27 feats)<br>Includes `line_of_code` & `largest_line_length`. | Legacy model; produced high false alarms on minified HTML. `intercept`: -3.1240. | **Archival** (Ablation reference) |
| `risk_config.json` | 55 B | JSON | Evidence Fusion Configuration | `{"URL_WEIGHT": 0.4, "ESCALATION_THRESHOLD": 0.03}` ($\alpha=0.40, \tau=0.03$). | **Active** (Production configuration) |
| `risk_config_27feat.json` | 56 B | JSON | Legacy Evidence Fusion Configuration | `{"URL_WEIGHT": 0.25, "ESCALATION_THRESHOLD": 0.03}` ($\alpha=0.25$). | **Archival** (Legacy ablation) |

---

## 5. Training, Preprocessing and Evaluation Scripts

All reproduction and experimental scripts reside in `2 Source Code/phishora_ai/scripts/`.

| Script Name | Size | Purpose & Workflow | Actively Used |
| :--- | :---: | :--- | :---: |
| `prepare_data.py` | 6.40 KB | Loads raw archives, canonicalizes URLs via `url_utils`, de-duplicates, enforces domain-disjoint splitting (60/20/20), and saves compressed files in `data/processed/`. | **Yes** (Reproduction step 1) |
| `download_data.py` | 2.66 KB | Downloads original public benchmarks from GitHub, PhishTank, and UNB ISCX into `data/raw/`. | **Yes** (Reproduction download) |
| `harvest_benign_links.py` | 3.29 KB | Scrapes curated markdown lists on GitHub to harvest legitimate URLs with paths. | **Yes** (Corpus curation) |
| `train_url_models.py` | 5.06 KB | Evaluates 5 classifiers (LogReg, Decision Tree, Random Forest, SVM, XGBoost) across both 42-feature (FULL) and 40-feature (DEPLOY) feature spaces. Writes `stage1_results.csv`. | **Yes** (Stage 1 training) |
| `cross_validate.py` | 1.99 KB | Executes 5-fold domain-grouped stratified cross-validation on Stage-1 models to verify domain generalization. Writes `cv_results.csv`. | **Yes** (Validation) |
| `refit_chosen.py` | 1.38 KB | Quickly retrains only the winning Stage-1 model (XGBoost 40-feature) on the combined train+validation split. | **Yes** (Fast retrain) |
| `train_page_model.py` | 2.58 KB | Fits the L2 Logistic Regression model on the 25 DOM features from `phiusiil_pages.csv.gz`. Generates `page_model.joblib`. | **Yes** (Stage 2 training) |
| `export_models.py` | 1.55 KB | Extracts model weights and trees into standalone JSON files (`url_model.json`, `page_model.json`). | **Yes** (Model export) |
| `evaluate_pipeline.py` | 8.78 KB | Performs end-to-end evaluation: tunes $\alpha \in [0, 1]$ and $\tau \in [0.01, 0.20]$, benchmarks evasion transforms, and tests external 2026 holdout feed. Writes `pipeline_results.json`. | **Yes** (Pipeline evaluation) |
| `make_figures.py` | 13.08 KB | Matplotlib visualization pipeline generating all 14 publication figures (ROC curves, confusion matrices, SHAP beeswarm, evasion plots) into `results/figures/`. | **Yes** (Figure generation) |
| `run_lab_demo.py` | 2.78 KB | Spins up `lab_server.py` and runs the pipeline against synthetic test vectors (brand login, redirect, clean URL bad page). | **Yes** (Integration test) |
| `sanity_urls.py` | 1.85 KB | Quick CLI verification script scoring standard benign and phishing links to verify predictions. | **Yes** (Quick check) |
| `live_fetch.py` | 5.18 KB | Implements standalone passive page fetching across a target list of live URLs. | **Yes** (Live experiment) |
| `analyze_live.py` | 5.37 KB | Analyzes downloaded HTML captures from live tests; evaluates impact of the **Reliability Gate** and formatting features. | **Yes** (Live analysis) |
| `live_fidelity.py` | 1.95 KB | Compares live investigator feature extraction against ground-truth labels. | **Yes** (Validation) |
| `take_screenshots.py` | 3.91 KB | Automated headless Playwright script capturing UI screenshots for thesis documentation. | **Archival** (Doc asset creation) |
| `export_browser_demo.py` | 2.67 KB | Packages XGBoost trees and Public Suffix data into `browser_demo/` for the client-side JavaScript engine. | **Yes** (Browser demo export) |
| `live_test/live_fetch.py` | 5.18 KB | Standalone duplicate of `scripts/live_fetch.py` used in the batch live testing directory. | **Duplicate** (Identical to root) |

---

## 6. Existing Experimental Results, CSV, JSON and Plots

Located in `2 Source Code/phishora_ai/results/` (and mirrored in `4 Trained Models and Results/results/`):

### A. Key CSV & JSON Metrics Files

| File Name | Size | Content and Key Findings |
| :--- | :---: | :--- |
| `stage1_results.csv` | 3.42 KB | Benchmarks 5 models on FULL (42 feats) vs DEPLOY (40 feats). Confirms XGBoost DEPLOY achieves 86.32% Accuracy, 84.55% Precision, 77.68% Recall, 80.97% F1-score, and 0.9092 ROC-AUC with 1.88 ms latency. |
| `cv_results.csv` | 1.23 KB | 5-fold grouped cross-validation results: XGBoost achieves $87.78 \pm 0.69\%$ Accuracy and $0.9145 \pm 0.0074$ ROC-AUC. |
| `pipeline_comparison.csv` | 1.48 KB | Full pipeline vs Stage-1-only and Stage-2-only. Complete two-stage pipeline achieves **99.48% Accuracy, 99.56% Precision, 99.22% Recall, 99.39% F1, 0.33% FPR** with 99.6% escalation. |
| `evasion_results.csv` | 276 B | 5,000 phishing URLs under evasion: FULL model detection drops from 96.64% to 53.58% under `+https://www.`; complete Phishora AI sustains **99.40%** detection. |
| `pipeline_results.json` | 12.02 KB | Complete grid-search evaluation matrix across $\alpha$ and $\tau$, operating points, and test partition scores. |
| `page_model_coefficients.csv`| 2.68 KB | Coefficients for all 25 DOM features. Top positive indicators: `external_form_submit` (+1.48), `bank_keywords` (+0.88), `num_empty_refs` (+0.63). |
| `shap_importance.csv` | 1.04 KB | Global mean absolute TreeSHAP attributions for Stage 1: `url_length` (0.64), `host_length` (0.58), `suspicious_tld` (0.42), `brand_impersonation` (0.38). |
| `live_batch1_summary.json` | 1.78 KB | Batch 1 live test (500 sites): Naive scanner false alarm rate was 38.4%; with Reliability Gate and formatting fixes, it dropped to 14.2%. |
| `live_batch2_summary.json` | 1.84 KB | Batch 2 confirmation test (500 sites): False alarm rate reduced from 31.4% to **13.1%** using Reliability Gate. |
| `lab_results.json` | 5.39 KB | System test verification results across synthetic lab pages (`brand_login`, `obfuscated`, `clean_url_bad_page`, `library`). |

### B. High-Resolution Visualizations (`results/figures/`)
*All figures are 200 dpi publication-grade PNGs generated by `scripts/make_figures.py`:*
1. `fig_dataset_composition.png`: Class balance, domain counts, and split proportions across PhiUSIIL, PhishTank, ISCX, and CuratedLinks.
2. `fig_stage1_comparison.png`: Comparison of 5 classifiers on FULL vs DEPLOY feature representations.
3. `fig_roc_deploy.png`: ROC curves for the five classifiers on the 40-feature DEPLOY set.
4. `fig_cm_stage1.png`: Confusion matrix for the deployed Stage-1 XGBoost classifier.
5. `fig_cm_pipeline.png`: Confusion matrix for the complete end-to-end Phishora AI pipeline on 47,048 test pages.
6. `fig_pipeline_comparison.png`: Metric progression from Stage 1 only to Stage 2 only and Two-Stage fusion.
7. `fig_tau_tradeoff.png`: Trade-off curves for escalation threshold $\tau$ (escalation rate vs detection recall).
8. `fig_alpha_curve.png`: Fusion parameter $\alpha$ optimization curve showing stability across $[0.30, 0.50]$.
9. `fig_score_distribution.png`: Bimodal score density separating legitimate ($S < 30$) from phishing ($S > 80$).
10. `fig_shap_importance.png`: Global bar plot of top-20 TreeSHAP feature attributions.
11. `fig_shap_beeswarm.png`: Beeswarm summary plot displaying directional feature impacts.
12. `fig_page_coefficients.png`: Standardized coefficient weights of the 25 Stage-2 DOM features.
13. `fig_evasion.png`: Evasion robustness bar chart demonstrating resilience against adversarial URL transformations.
14. `fig_external_recall.png`: Generalization recall on the unseen 10,000-URL 2026 external phishing feed.

---

## 7. Testing Structure and Current Test Results

The automated test suite is located in `2 Source Code/phishora_ai/tests/` and was executed during this audit using `python -m pytest`:

```
============================= test session starts =============================
platform win32 -- Python 3.10.11, pytest-8.4.2, pluggy-1.6.0
rootdir: C:\Users\sriab\OneDrive\Desktop\Projects\PHISHORA
collected 52 items

2 Source Code\phishora_ai\tests\test_investigator_and_risk.py ............. [ 25%]
2 Source Code\phishora_ai\tests\test_pipeline_and_app.py ................. [ 57%]
2 Source Code\phishora_ai\tests\test_url_and_features.py .................. [100%]

============================= 52 passed in 6.52s ==============================
```

### Test Suite Breakdown:
1. **`test_url_and_features.py` (24 unit tests):**
   - URL canonicalization, normalization, schema enforcement.
   - Internationalized domain name (IDN) punycode handling.
   - IPv4 and IPv6 extraction and validation.
   - 40-feature numerical vector integrity, entropy calculation, and range bounding.
   - Brand impersonation and typosquatting pattern detection.
2. **`test_investigator_and_risk.py` (13 integration tests):**
   - Passive investigator SSRF defenses: verifies immediate blocking of private IPs (10.0.0.0/8, 192.168.0.0/16, 127.0.0.1, 169.254.169.254).
   - DOM parser extraction on synthetic HTML: detection of cross-domain form actions, obfuscated meta-refresh redirects, hidden fields, and password inputs.
   - Reliability Gate handling of empty responses and bot verification screens.
3. **`test_pipeline_and_app.py` (15 system & API tests):**
   - End-to-end `PhishoraAnalyzer` execution: low risk for known benign links, high risk for phishing links.
   - Inference latency verification (<10 ms Stage 1 benchmark).
   - Graceful fallback when remote hosts are unreachable.
   - Flask REST API endpoint verification (`/`, `/api/analyze`, `/history`, `/about`).
   - Audit logging persistence in SQLite.

---

## 8. Application and Deployment Configuration

| File | Purpose | Configuration Details |
| :--- | :--- | :--- |
| `webapp/app.py` | Core Application | Flask application supporting standalone execution, environment-based configuration, per-IP sliding window rate limiting (60 requests/minute), HTTP security headers (CSP, X-Frame-Options, HSTS), and dynamic SQLite database allocation. |
| `Dockerfile` | Containerization | Multi-stage slim container based on `python:3.12-slim`. Configured with `PHISHORA_PUBLIC=1`, non-root execution (`useradd phishora`), internal SQLite storage in `/app/var`, exposed port 7860, and Gunicorn entrypoint (2 workers, 4 threads). |
| `Procfile` | PaaS Deployment | `web: gunicorn --chdir webapp app:app --bind 0.0.0.0:$PORT --workers 2 --threads 4 --timeout 30` |
| `render.yaml` | Cloud Hosting | Infrastructure-as-code specification for deploying a free-tier web service on Render.com. |
| `deploy/huggingface/` | Demo Hosting | Configuration and metadata for running Phishora AI as a free public Space on Hugging Face. |
| `browser_demo/` | Client-Side Demo | Zero-backend client-side implementation of Stage 1. Runs the 40-feature extractor and XGBoost tree inference directly in JavaScript inside the user's browser with verified mathematical parity against Python. |
| `5 Demo/Phishora_Demo_offline.html` | Self-Contained Demo | Monolithic 1.04 MB HTML file embedding all CSS, JavaScript, and model weights for air-gapped demonstration without internet or web server. |

---

## 9. Dependency Files and Python / Package Versions

### Specified vs Active Runtime Comparison:

| Package | `requirements.txt` Specification | Active Environment Version | Deployment Spec (`Dockerfile` / `deploy`) |
| :--- | :---: | :---: | :---: |
| **Python** | 3.10 – 3.13 | **3.10.11** | Python 3.12 (`python:3.12-slim`) |
| **numpy** | $\ge 1.24$ | 2.2.6 | Installed via requirements |
| **scikit-learn** | $\ge 1.3$ | 1.6.1 | Installed via requirements |
| **joblib** | $\ge 1.3$ | 1.5.0 | Installed via requirements |
| **xgboost** | $\ge 2.0$ | 3.1.1 | Installed via requirements |
| **flask** | $\ge 3.0$ | 3.1.2 | Installed via requirements |
| **requests** | $\ge 2.31$ | 2.32.5 | Installed via requirements |
| **beautifulsoup4**| $\ge 4.12$ | 4.13.4 | Installed via requirements |
| **lxml** | $\ge 4.9$ | 6.0.0 | Installed via requirements |
| **pandas** | $\ge 2.0$ | 2.2.3 | Installed via requirements |
| **matplotlib** | $\ge 3.7$ | 3.10.3 | Installed via requirements |
| **pytest** | $\ge 7.4$ | 8.4.2 | Installed via requirements |
| **gunicorn** | $\ge 22.0$ (deploy only) | Installed in env | Specified in `requirements-deploy.txt` |

---

## 10. README, Documentation and Existing Thesis-Related Files

1. **`1 Thesis/Thesis.docx` (5.82 MB):**
   - The final, complete B.Tech thesis document (3,619 paragraphs) structured across 8 formal chapters:
     - *Chapter 1:* Introduction, Background, Objectives, Methodology.
     - *Chapter 2:* Literature Survey (reviewing Ma et al., Sahingoz, Prasad & Chandra, Goldenits et al., OWASP SSRF).
     - *Chapter 3:* System Analysis, Functional/Non-functional Requirements.
     - *Chapter 4:* System Design (Tiered hybrid architecture, RFC parsing, 40-feature engineering, Passive investigator, Reliability Gate, Risk engine, Dual TreeSHAP/Linear SHAP).
     - *Chapter 5:* Implementation (Python packages, URL utilities, DOM analyzer, model serialization).
     - *Chapter 6:* Testing (Unit testing, SSRF security tests, synthetic test lab, 52 automated tests).
     - *Chapter 7:* Results & Discussion (FULL vs DEPLOY shortcut ablation, 5-fold grouped CV, adversarial evasion, live Internet evaluation on 1,000 sites, latency benchmarks).
     - *Chapter 8:* Conclusion and Future Scope (Single Page Applications, headless rendering).
2. **`Demo/Phishora_AI_IEEE_Paper.md` (and `.docx`, `.tex`) (37.5 KB):**
   - Formal IEEE Transactions style research manuscript authored by Deepthi Lahari and project team, documenting the complete mathematical formulation, shortcut learning ablation, and empirical benchmarks.
3. **`6 Seminar and Presentation/`:**
   - `Deepthi_Lahari_Project_Seminar_1.docx`: Seminar report covering preliminary literature.
   - `Phishora AI Review 2.docx`: Progress review report detailing dataset curation and Stage-1 tuning.
   - `Phishora Presentation Final.pptx`: 603 KB slide deck for oral defense and project demonstration.
4. **`7 System Architecture/`, `8 Module/`, `9 Design Diagrams/`:**
   - Word documents providing high-resolution architecture diagrams, UML diagrams (Class, Sequence, Activity, Use Case), Data Flow Diagrams (Level 0 and 1), and Entity-Relationship diagrams.
5. **`README.txt` & `phishora_ai/README.md`:**
   - User guides explaining execution via `RUN_ME_Windows.bat`, offline demonstration, API usage, and the safety notice (harmless synthetic lab; no live phishing kits).

---

## 11. Identification of Discrepancies, Missing Files, and Redundancies

### A. Missing Files Identified
1. **`1 Thesis/Phishora_AI_Thesis.pdf`:**
   - The root `README.txt` explicitly documents:
     `1_Thesis/Phishora_AI_Thesis.pdf Final thesis (as printed and bound)`
     However, only `Thesis.docx` exists in `1 Thesis/`. The compiled/bound PDF file is missing from the directory.
2. **Naming Mismatch in Directory Structure:**
   - Root `README.txt` refers to directories using underscores: `1_Thesis/`, `2_Source_Code/`, `3_Dataset/`, `4_Trained_Models_and_Results/`, `5_Demo/`, `6_Seminar_and_Presentation/`. On the filesystem, these directories are named with standard spaces (`1 Thesis`, `2 Source Code`, etc.).
3. **Unreferenced Documentation Folders:**
   - Folders `7 System Architecture`, `8 Module`, `9 Design Diagrams`, and the paper repository `Demo/` exist on disk but are not indexed in `README.txt`.

### B. Duplicate Files and Redundancies
1. **Mirrored Model and Result Directories:**
   - `4 Trained Models and Results/models/` is an exact duplicate of `2 Source Code/phishora_ai/models/` (all 9 files).
   - `4 Trained Models and Results/results/` is an exact duplicate of `2 Source Code/phishora_ai/results/` (all 58 files + 14 figures).
2. **Mirrored Processed Datasets:**
   - `3 Dataset/processed/` is an exact duplicate of `2 Source Code/phishora_ai/data/processed/`.
3. **Mirrored Diagram and Screenshot Assets:**
   - `5 Demo/diagrams/` and `5 Demo/screenshots/` are identical copies of `2 Source Code/phishora_ai/docs/diagrams/` and `2 Source Code/phishora_ai/docs/screenshots/`.
   - `Demo/figures/` is an identical copy of `2 Source Code/phishora_ai/results/figures/`.
4. **Duplicate Scripts:**
   - `scripts/live_test/live_fetch.py` is identical to `scripts/live_fetch.py`.
   - `Phishora_live_test/live_fetch.py` and `Phishora_live_test2/live_fetch.py` contain duplicate copies of the live fetch utility and batch runner scripts.

### C. Inconsistencies Between Thesis / Paper and Implementation
1. **Package Version Typography in Thesis:**
   - In `1 Thesis/Thesis.docx` (Chapter 3 and 5), the text states:
     `Phishora AI is implemented in Python 3.13.18... scikit-learn 1.9.1, XGBoost 2.1.4`
     - Python 3.13.18 and scikit-learn 1.9.1 are typographical errors in the thesis prose (scikit-learn is currently on version 1.6.x, and Python 3.13 is on minor release 3.13.x).
     - The codebase dependencies specify `scikit-learn>=1.3` and `Python 3.10 - 3.13`, running cleanly on the host's Python 3.10.11 and scikit-learn 1.6.1.
2. **Risk Verdict Threshold Discrepancy in Early Draft README:**
   - In `2 Source Code/phishora_ai/README.md` (line 9), the text lists:
     `Safe (< 35), Suspicious (35-64.9), Phishing (≥ 65)`
   - In contrast, the implemented runtime configuration (`phishora/config.py`), the web app (`webapp/app.py`), the IEEE paper (`Demo/Phishora_AI_IEEE_Paper.md`), and the final thesis (`Thesis.docx`) use the calibrated thresholds:
     **Safe:** $[0, 40)$, **Suspicious:** $[40, 70)$, **Phishing:** $[70, 100]$.
   - The line in `phishora_ai/README.md` is an outdated draft remnant.
3. **Dual Preserved Stage-2 Models:**
   - In `models/`, both the 25-feature model (`page_model.json`, active, $\alpha=0.40$) and the ablated 27-feature model (`page_model_27feat.json`, legacy, $\alpha=0.25$) are preserved. The active application correctly loads the 25-feature model to avoid the HTML formatting bias discovered during live testing.

---

## 12. Conclusion and Project State Summary

The Phishora AI repository is in a **fully functional, verified, and complete state**:
- All 52 automated tests pass in 6.52s with zero failures.
- Both machine learning stages (40-feature Stage-1 XGBoost and 25-feature Stage-2 Logistic Regression) and their dual explainability engines (TreeSHAP and Linear SHAP) are fully trained, serialized, and integrated into the Flask application and client-side demo.
- Research results, cross-validation metrics, figures, and academic documentation (thesis, seminar presentations, IEEE paper draft) are completely preserved.
- No files were modified, deleted, or generated during this audit.
