@echo off
rem Secdash on THIS computer only: no password, nothing reachable from other machines.
rem Shared computer (RDP, other people logged in)? Remove the "rem " in front of the next line: then only the browser this file opens can use the dashboard.
rem set SECDASH_LOCAL_LOCK=1
rem Keys: open config.py and paste them between the quotes (RF_API_KEY, VT_API_KEY, GEMINI_API_KEY ...),
rem       or copy config_local.example.py to config_local.py and fill that in (it is never committed).
rem No Recorded Future key = no Recorded Future tab, no Recorded Future lookups.
cd /d "%~dp0"
set SECDASH_LOCAL=1
set SECDASH_PUBLIC=0
set SECDASH_CODE=
if "%SECDASH_PORT%"=="" set SECDASH_PORT=8590
if not exist ".venv\Scripts\python.exe" (
  echo Setting up Python environment, one time only...
  py -3 -m venv .venv || python -m venv .venv || (echo Python 3.9 or newer is required: https://www.python.org/downloads/ & pause & exit /b 1)
  ".venv\Scripts\python.exe" -m pip install --quiet -r requirements.txt || (echo Library install failed. Behind a proxy? set HTTPS_PROXY=http://proxy:port before running this file & pause & exit /b 1)
)
".venv\Scripts\python.exe" run.py %*
if errorlevel 1 pause
