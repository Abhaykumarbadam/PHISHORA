@echo off
REM Reproduce every experiment of the thesis (Windows).  Run from the project folder.
python scripts\download_data.py || exit /b 1
python scripts\prepare_data.py || exit /b 1
python scripts\train_url_models.py || exit /b 1
python scripts\train_page_model.py || exit /b 1
python scripts\export_models.py || exit /b 1
python scripts\evaluate_pipeline.py || exit /b 1
python scripts\sanity_urls.py || exit /b 1
python scripts\cross_validate.py || exit /b 1
python scripts\make_figures.py || exit /b 1
python scripts\run_lab_demo.py || exit /b 1
python -m pytest -q || exit /b 1
echo All done. Start the app with:  python webapp\app.py
