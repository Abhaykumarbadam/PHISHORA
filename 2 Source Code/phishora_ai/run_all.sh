#!/usr/bin/env bash
# Reproduce every experiment of the thesis from raw data to figures.
# Usage: bash run_all.sh            (about 30-40 minutes on a 4-core laptop)
set -euo pipefail
cd "$(dirname "$0")"
PY=${PYTHON:-python}
$PY scripts/download_data.py          # 1. fetch public datasets (skips files already present)
$PY scripts/prepare_data.py           # 2. clean, de-duplicate, domain-disjoint split
$PY scripts/train_url_models.py       # 3. Stage 1: tune + compare 5 models x 2 feature sets
$PY scripts/train_page_model.py       # 4. Stage 2: page-evidence model
$PY scripts/export_models.py          # 5. write portable JSON models for the app
$PY scripts/evaluate_pipeline.py      # 6. fusion tuning, pipeline comparison, evasion test
$PY scripts/sanity_urls.py            #    shortcut check on everyday links
$PY scripts/cross_validate.py         # 7. 5-fold grouped cross-validation
$PY scripts/make_figures.py           # 8. all result figures
$PY scripts/run_lab_demo.py           # 9. system tests against the synthetic lab
$PY -m pytest -q                      # 10. unit + integration tests
echo "All done. Start the app with:  $PY webapp/app.py"
