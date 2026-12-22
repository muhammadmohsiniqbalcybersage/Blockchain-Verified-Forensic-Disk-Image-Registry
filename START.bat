@echo off
setlocal EnableExtensions

cd /d "%~dp0"
if errorlevel 1 (
    echo [ERROR] Could not change directory to "%~dp0".
    pause
    exit /b 1
)

echo ==================================================
echo   Forensic Registry - Windows Startup Launcher
echo ==================================================
echo.

REM Detect compatible Python installation (supports paths with spaces/parentheses)
set "PYTHON_CMD="
where py >nul 2>&1
if not errorlevel 1 (
    py -3 --version >nul 2>&1
    if not errorlevel 1 (
        set "PYTHON_CMD=py -3"
    )
)

if not defined PYTHON_CMD (
    where python >nul 2>&1
    if not errorlevel 1 (
        python --version >nul 2>&1
        if not errorlevel 1 (
            set "PYTHON_CMD=python"
        )
    )
)

if not defined PYTHON_CMD (
    echo [ERROR] No compatible Python 3 installation was found in PATH.
    echo Please install Python 3.10+ from https://www.python.org/downloads/
    echo and ensure "Add Python to PATH" or the Python Launcher ^(py^) is enabled.
    pause
    exit /b 1
)

echo [INFO] Detected Python:
%PYTHON_CMD% --version
echo.

set "VENV_DIR=%~dp0venv"
set "VENV_PYTHON=%VENV_DIR%\Scripts\python.exe"

if exist "%VENV_DIR%" (
    if not exist "%VENV_PYTHON%" (
        echo [ERROR] Virtual environment at "%VENV_DIR%" appears damaged ^(missing python.exe^).
        echo Recovery: Delete the "venv" folder and run START.bat again to recreate it.
        pause
        exit /b 1
    )
    "%VENV_PYTHON%" -m pip --version >nul 2>&1
    if errorlevel 1 (
        echo [ERROR] Virtual environment at "%VENV_DIR%" has a broken pip installation.
        echo Recovery: Delete the "venv" folder and run START.bat again to recreate it.
        pause
        exit /b 1
    )
    echo [INFO] Reusing existing virtual environment.
) else (
    echo [INFO] Creating virtual environment in "%VENV_DIR%"...
    %PYTHON_CMD% -m venv "%VENV_DIR%"
    if errorlevel 1 (
        echo [ERROR] Failed to create virtual environment.
        echo Ensure Python venv support is installed and you have write permissions.
        pause
        exit /b 1
    )
)

echo [INFO] Installing/verifying dependencies from requirements.txt...
"%VENV_PYTHON%" -m pip install --upgrade pip >nul 2>&1
"%VENV_PYTHON%" -m pip install -r "%~dp0requirements.txt"
if errorlevel 1 (
    echo [ERROR] Failed to install dependencies from requirements.txt.
    echo Check your internet connection or Python package compatibility.
    pause
    exit /b 1
)

echo.
echo [INFO] Starting Forensic Registry at http://127.0.0.1:5000
echo [INFO] Press Ctrl+C to stop the server.
echo.

"%VENV_PYTHON%" "%~dp0app.py"
if errorlevel 1 (
    echo.
    echo [ERROR] Application exited with an error.
    pause
    exit /b 1
)

endlocal
