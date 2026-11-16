@echo off
REM Phishora AI - live test on legitimate websites.
REM Downloads each page in urls.txt once (read-only GET requests, no forms, no scripts)
REM and packs the results into live_result.zip for analysis.
cd /d "%~dp0"
echo.
echo  Phishora AI live test: fetching 500 legitimate web pages (read-only).
echo  This takes about 2 minutes with Python, or 10-20 minutes without it.
echo.
if exist result rmdir /s /q result
if exist live_result.zip del live_result.zip
py -3 -c "import sys" >nul 2>nul && py -3 live_fetch.py urls.txt result
if not exist result\meta.json python -c "import sys" >nul 2>nul && python live_fetch.py urls.txt result
if not exist result\meta.json powershell -NoProfile -ExecutionPolicy Bypass -File live_fetch.ps1 -UrlFile urls.txt -OutDir result
if not exist result\meta.json (
  echo.
  echo  The test could not run. Please tell Claude what this window shows.
  pause
  exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -Command "Compress-Archive -Path result\* -DestinationPath live_result.zip -Force"
echo.
echo  Finished. live_result.zip is ready. You can close this window.
pause
