@echo off
chcp 65001 >nul
setlocal EnableExtensions
cd /d "%~dp0"

echo ============================================================
echo   sqlmap-mcp launcher (Windows, stdio MCP server)
echo ============================================================

rem --- 1. Python check -------------------------------------------------------
where python >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Python 3.10+ was not found on PATH.
    echo         Install Python from https://www.python.org/downloads/
    echo         enable "Add python.exe to PATH", reopen this window, retry.
    pause
    exit /b 1
)

rem --- 2. Virtual environment + dependencies ---------------------------------
if not exist ".venv\Scripts\python.exe" (
    echo [setup] Creating virtual environment .venv ...
    python -m venv .venv
    if errorlevel 1 (
        echo [ERROR] Failed to create .venv
        pause
        exit /b 1
    )
    call .venv\Scripts\activate.bat
    python -m pip install --upgrade pip
    pip install -r requirements.txt
    if errorlevel 1 (
        echo [ERROR] Dependency installation failed.
        pause
        exit /b 1
    )
) else (
    call .venv\Scripts\activate.bat
    python -m pip install -r requirements.txt
    if errorlevel 1 (
        echo [ERROR] Dependency installation failed. Delete .venv and retry.
        pause
        exit /b 1
    )
)

rem --- 3. sqlmap engine check -------------------------------------------------
if exist "vendor\sqlmap\sqlmap.py" (
    echo [info] Bundled sqlmap detected at vendor\sqlmap
) else (
    echo [WARN] vendor\sqlmap\sqlmap.py not found.
    echo        Run setup-sqlmap.bat, or set SQLMAP_PATH to an existing sqlmap.py.
)

rem --- 4. Optional guardrail environment variables ---------------------------
rem Uncomment and edit before scanning real targets:
rem set SQLMAP_ALLOWED_TARGETS=staging.example.com,127.0.0.1,localhost
rem set SQLMAP_ENFORCE_ALLOWLIST=true
rem set SQLMAP_ENABLE_OS_CMD=false
rem set SQLMAP_ENABLE_FILE_ACCESS=false
rem set SQLMAP_ENABLE_REGISTRY=false
rem set SQLMAP_ENABLE_UDF=false
rem set SQLMAP_ENABLE_DUMP_ALL=false
rem set SQLMAP_OPEN_MODE=true

echo [info] Starting MCP server (stdio). Connect your MCP client to this command.
echo.
python -m server
set RC=%errorlevel%

if not "%RC%"=="0" (
    echo [ERROR] sqlmap-mcp exited with code %RC%
    pause
)
endlocal
exit /b %RC%
