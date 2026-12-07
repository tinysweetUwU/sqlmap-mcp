@echo off
chcp 65001 >nul
setlocal EnableExtensions
cd /d "%~dp0"

echo ============================================================
echo   sqlmap engine setup for sqlmap-mcp (Windows)
echo ============================================================

set VENDOR=vendor\sqlmap

rem --- Case 1: bundled copy already present -----------------------------------
if exist "%VENDOR%\sqlmap.py" (
    echo [OK] Bundled sqlmap found: %VENDOR%
    python "%VENDOR%\sqlmap.py" --version
    echo.
    choice /M "Update this bundled copy to the latest upstream with git pull"
    if errorlevel 2 goto :end
    where git >nul 2>nul
    if errorlevel 1 (
        echo [ERROR] git is not installed. Install Git for Windows or skip update.
        goto :end
    )
    pushd "%VENDOR%"
    git pull
    popd
    goto :end
)

rem --- Case 2: missing - try git clone ----------------------------------------
echo [INFO] No sqlmap copy at %VENDOR% - setting one up...
where git >nul 2>nul
if errorlevel 1 (
    echo.
    echo [!] git not found. Choose one:
    echo     A^) Install Git for Windows (https://git-scm.com/download/win) and rerun this script.
    echo     B^) Download https://github.com/sqlmapproject/sqlmap/archive/refs/heads/master.zip
    echo        extract it so that the final path is  %VENDOR%\sqlmap.py
    echo     C^) Install sqlmap on PATH and set environment variable SQLMAP_PATH.
    pause
    exit /b 1
)

if not exist "vendor" mkdir vendor
git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git "%VENDOR%"
if errorlevel 1 (
    echo [ERROR] git clone failed. Check network/proxy and retry.
    pause
    exit /b 1
)

python "%VENDOR%\sqlmap.py" --version
echo [OK] sqlmap ready at %VENDOR%

:end
endlocal
