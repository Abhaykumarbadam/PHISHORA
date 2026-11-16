@echo off
title Phishora AI - web application
REM Copies the project from the disc to your user folder (a CD is read-only),
REM installs the Python libraries once (needs Internet the first time) and starts the app.
set "SRC=%~dp0phishora_ai"
set "DST=%USERPROFILE%\Phishora_AI"
if not exist "%DST%\webapp\app.py" (
  echo Copying the project to %DST% ...
  robocopy "%SRC%" "%DST%" /E /NFL /NDL /NJH /NJS >nul
  attrib -R "%DST%\*" /S /D >nul 2>&1
)
cd /d "%DST%"
set "PY=py -3"
%PY% --version >nul 2>&1 || set "PY=python"
%PY% --version >nul 2>&1 || (echo Python 3.10 or newer is needed: https://www.python.org/downloads/ & pause & exit /b 1)
if not exist ".venv\Scripts\python.exe" (
  echo Creating a virtual environment and installing libraries ^(first run only^) ...
  %PY% -m venv .venv || (pause & exit /b 1)
  ".venv\Scripts\python.exe" -m pip install -r requirements.txt || (echo Library installation failed - check the Internet connection. & pause & exit /b 1)
)
echo.
echo Phishora AI is starting at http://127.0.0.1:5000  - close this window to stop it.
start "" http://127.0.0.1:5000
".venv\Scripts\python.exe" webapp\app.py
pause
