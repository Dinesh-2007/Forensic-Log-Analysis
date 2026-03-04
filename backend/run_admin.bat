@echo off
REM WinSentinel Backend - Run as Administrator (Batch Wrapper)
REM This file can be double-clicked to launch the backend with admin privileges

echo ========================================
echo WinSentinel Backend Launcher
echo ========================================
echo.

REM Check for admin privileges using fsutil (will fail if not admin)
fsutil dirty query %systemdrive% >nul 2>&1
if %errorlevel% neq 0 (
    echo [*] Requesting Administrator privileges...
    echo.
    
    REM Re-run this batch file with admin privileges
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)

echo [OK] Running with Administrator privileges
echo.

REM Change to the directory where this script is located
cd /d "%~dp0"

REM Run the PowerShell script with skip elevation check (already elevated)
powershell.exe -NoExit -ExecutionPolicy Bypass -File "%~dp0run_admin.ps1" -SkipElevationCheck

pause
