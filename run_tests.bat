@echo off
setlocal
cd /d "%~dp0"
set "PYTHONHOME="
set "PYTHONPATH="
set "PYTHONDONTWRITEBYTECODE=1"
if exist "%~dp0.runtime\python.exe" (
    set "AST_PYTHON=%~dp0.runtime\python.exe"
) else (
    set "AST_PYTHON=%~dp0.venv\Scripts\python.exe"
)
"%AST_PYTHON%" -I -B -m pytest -v -p no:cacheprovider
set "AST_TEST_EXIT=%errorlevel%"
if /I not "%~1"=="--no-pause" pause
exit /b %AST_TEST_EXIT%
