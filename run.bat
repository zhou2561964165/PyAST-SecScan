@echo off
setlocal
cd /d "%~dp0"
set "PYTHONHOME="
set "PYTHONPATH="
set "PYTHONDONTWRITEBYTECODE=1"

rem The delivery archive includes an application-local offline runtime.
if exist "%~dp0.runtime\python.exe" (
    set "AST_PYTHON=%~dp0.runtime\python.exe"
    goto :launch
)

rem Source checkout fallback: create an environment and repair missing dependencies.
if not exist ".venv\Scripts\python.exe" (
    python -c "import sys; sys.exit(sys.version_info.__lt__((3, 10)))" >nul 2>&1
    if errorlevel 1 goto :error
    python -m venv .venv
    if errorlevel 1 goto :error
)
".venv\Scripts\python.exe" -c "import PySide6.QtWidgets" >nul 2>&1
if errorlevel 1 (
    echo [PyAST-SecScan] Installing dependencies...
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    if errorlevel 1 goto :error
)
set "AST_PYTHON=%~dp0.venv\Scripts\python.exe"

:launch
"%AST_PYTHON%" -I -B "%~dp0main.py"
if errorlevel 1 goto :error
exit /b 0

:error
echo [PyAST-SecScan] Could not start. Extract the whole ZIP before running run.bat.
echo For a source-only checkout, install Python 3.10+ and the requirements.
pause
exit /b 1
