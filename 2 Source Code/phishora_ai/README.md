# Phishora AI

A hybrid, explainable phishing-website detection system (B.Tech CSE final-year project).

* **Stage 1** - a tuned XGBoost model scores 40 lexical/structural features of the URL (≈2 ms, never contacts the site).
* **Stage 2** - if the URL probability is at least τ, a *passive* investigator fetches the page once
  (GET only, no JavaScript, no form submission, SSRF protection, ≤ 2 MB, ≤ 8 redirects) and analyses
  forms, links, iframes, redirects, scripts, title and brand use.
* **Risk engine** - fuses both probabilities and rule points into a 0-100 score:
  Safe (< 35), Suspicious (35-64.9), Phishing (≥ 65), with plain-language reasons (TreeSHAP / linear SHAP).

## Quick start (uses the shipped, trained models)

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate        Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
python webapp/app.py
# open http://127.0.0.1:5000
```

REST API:

```bash
curl -X POST http://127.0.0.1:5000/api/analyze -H "Content-Type: application/json" \
     -d '{"url": "http://paypal.com.account-verify.secure-login.tk/webscr", "deep": "auto"}'
```

`deep` is `auto` (default), `always` or `never`.

## Put it online

See **DEPLOYMENT.md**. In short: the `Dockerfile` runs the app with gunicorn in *public mode*
(per-visitor history, per-IP rate limit, security headers, lab mode refused). It deploys unchanged
to Hugging Face Spaces (free), Render (`render.yaml`) or any Linux server.

`browser_demo/` is a static page that runs Stage 1 (URL model + TreeSHAP explanation) entirely in
JavaScript; host it on GitHub Pages or any static host. `node browser_demo/parity_test.js` checks it
against the Python model (after `python scripts/export_browser_demo.py`).

## Demo lab (safe, synthetic test pages)

Terminal 1: `python demo_site/lab_server.py`

Terminal 2 (Linux/macOS):

```bash
export PHISHORA_ALLOW_PRIVATE=1
export PHISHORA_LAB_HOSTS="$(python demo_site/lab_server.py --env)"
python webapp/app.py
```

Windows PowerShell:

```powershell
$env:PHISHORA_ALLOW_PRIVATE = "1"
$env:PHISHORA_LAB_HOSTS = (python demo_site/lab_server.py --env)
python webapp/app.py
```

Then check e.g. `http://secure-paypa1-login.xyz/signin/verify.php`, `http://www.northwind-traders.com/account/`
(choose *Always inspect the page*), `http://go-short.link/x7Kp2`, `http://www.campuslibrary.org/`.

## Reproduce every experiment

```bash
bash run_all.sh        # Windows: run_all.bat   (≈ 30-40 min on a 4-core laptop; needs git for the downloads)
```

| Step | Script | Output |
|---|---|---|
| Download public datasets | `scripts/download_data.py` (+ `harvest_benign_links.py`) | `data/raw/` |
| Clean, de-duplicate, domain-disjoint split | `scripts/prepare_data.py` | `data/processed/` |
| Stage-1 models (5 algorithms × 2 feature sets) | `scripts/train_url_models.py` | `models/`, `results/stage1_results.csv` |
| Stage-2 page-evidence model | `scripts/train_page_model.py` | `models/page_model.*` |
| Portable JSON models | `scripts/export_models.py` | `models/*.json` |
| Fusion tuning, pipeline comparison, evasion | `scripts/evaluate_pipeline.py` | `models/risk_config.json`, `results/pipeline_results.json` |
| 5-fold grouped CV | `scripts/cross_validate.py` | `results/cv_results.csv` |
| Figures | `scripts/make_figures.py` | `results/figures/` |
| System tests in the lab | `scripts/run_lab_demo.py` | `results/lab_results.json` |
| Unit / integration tests | `python -m pytest` | 52 tests |
| Live false-alarm test (legitimate sites) | `scripts/live_test/run_live_test.bat` (or `live_fetch.py`), then `scripts/analyze_live.py` | `results/live_*.csv`, `results/live_*_summary.json` |

`data/processed/` is shipped, so steps 2-10 can be run without downloading anything.

## Project layout

```
phishora/      core package (url_utils, brand, features, models, explain, investigator, risk_engine, pipeline, db, portable)
webapp/        Flask app (templates, static)
scripts/       data preparation, training, evaluation, figures
demo_site/     synthetic test lab (inert pages)
tests/         pytest suite
models/        trained models (JSON = used by the app; joblib = used by the experiments)
results/       metrics, logs and figures used in the thesis
docs/          diagrams and screenshots
browser_demo/  static JavaScript demo of Stage 1
deploy/        hosting templates (Hugging Face Spaces README)
```

## Data sources

PhiUSIIL Phishing URL Dataset (2024), PhishTank verified-online URLs, ISCX-URL-2016 benign URLs,
legitimate deep links from 36 curated GitHub link lists, and the Phishing.Database active-links list
(independent 2026 test set). See `scripts/download_data.py` for the exact repositories.

## Safety note

The investigator never submits forms, never sends credentials and never executes JavaScript. Private and
loopback addresses are refused unless `PHISHORA_ALLOW_PRIVATE=1` is set for the lab.
