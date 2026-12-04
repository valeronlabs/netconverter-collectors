@echo off
setlocal
REM Discard an inherited password before starting dependency/bootstrap children.
set "CHECKPOINT_PASSWORD="
REM Check Point audit data collection - Windows helper (v1.5.7)
cd /d "%~dp0"

echo ============================================================
echo  NetConverter - Check Point Management API Collector v1.5.7
echo  Read-only. Does not change policies or install anything.
echo ============================================================
echo.

set /p MGMT_IP=Management server IP: 
set /p USERNAME=API username: 
set /p PORT=API port [4434]: 
if "%PORT%"=="" set PORT=4434

echo.
echo Installing Python dependencies...
python -m pip install -r requirements.txt
if errorlevel 1 (
    echo pip install failed. See INSTALL_PYTHON_WINDOWS.md
    pause
    exit /b 1
)

echo.
echo Starting collection (full-objects + where-used + verify-export)...
REM Prompt only after dependency installation; bootstrap does not need credentials.
set /p CHECKPOINT_PASSWORD=API password:
REM The password stays in CHECKPOINT_PASSWORD (read by the collector), never on the
REM command line, where any local user could read it in the process list.
python checkpoint_collect_data.py --mgmt-ip %MGMT_IP% --username %USERNAME% --port %PORT% --output . --full-objects --where-used --verify-export
set "CHECKPOINT_PASSWORD="

echo.
echo Done. Send ONLY the checkpoint_audit_*.zip file to NextHop.
pause
