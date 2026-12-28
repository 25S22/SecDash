@echo off
rem Secdash launcher for Windows. First run creates a private Python environment and installs the libraries.
rem Put your keys in secrets.bat (copy secrets.example.bat). It is read on every start.
cd /d "%~dp0"
if exist secrets.bat call secrets.bat
if not exist ".venv\Scripts\python.exe" (
  echo Setting up Python environment, one time only...
  py -3 -m venv .venv || python -m venv .venv || (echo Python 3.9 or newer is required: https://www.python.org/downloads/ & pause & exit /b 1)
  ".venv\Scripts\python.exe" -m pip install --quiet -r requirements.txt || (echo Library install failed. Behind a proxy? set HTTPS_PROXY=http://proxy:port in secrets.bat & pause & exit /b 1)
)
".venv\Scripts\python.exe" run.py %*
if errorlevel 1 if "%SECDASH_OPEN_BROWSER%"=="1" pause
