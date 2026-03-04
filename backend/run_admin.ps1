# WinSentinel Backend - Run as Administrator
# This script automatically elevates to administrator if not already running elevated

param(
    [switch]$SkipElevationCheck
)

# Check if running as Administrator
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin -and -not $SkipElevationCheck) {
    Write-Host "[!] Backend requires Administrator privileges for forensic operations" -ForegroundColor Yellow
    Write-Host "[*] Requesting elevation..." -ForegroundColor Cyan
    
    # Get the path to this script
    $scriptPath = $MyInvocation.MyCommand.Path
    $workingDir = Split-Path -Parent $scriptPath
    
    # Restart as administrator
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoExit", "-ExecutionPolicy Bypass", "-File `"$scriptPath`"", "-SkipElevationCheck" -WorkingDirectory $workingDir
    exit
}

# Now running as Administrator
Write-Host "[OK] Running with Administrator privileges" -ForegroundColor Green
Write-Host ""

# Change to backend directory
$backendDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $backendDir

# Check if virtual environment exists
if (Test-Path ".\venv\Scripts\Activate.ps1") {
    Write-Host "[*] Activating virtual environment..." -ForegroundColor Cyan
    & .\venv\Scripts\Activate.ps1
} else {
    Write-Host "[!] Virtual environment not found. Run setup first:" -ForegroundColor Yellow
    Write-Host "   python -m venv venv" -ForegroundColor Gray
    Write-Host "   .\venv\Scripts\Activate.ps1" -ForegroundColor Gray
    Write-Host "   pip install -r requirements.txt" -ForegroundColor Gray
    Write-Host ""
    Read-Host "Press Enter to exit"
    exit 1
}

# Check if main.py exists
if (-not (Test-Path ".\main.py")) {
    Write-Host "[ERROR] main.py not found in backend directory" -ForegroundColor Red
    Read-Host "Press Enter to exit"
    exit 1
}

# Display banner
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "     WinSentinel Backend - Forensic API Server (Admin Mode)     " -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "[*] Starting FastAPI server on http://localhost:5006" -ForegroundColor Green
Write-Host "[*] Live scraping: ENABLED (Admin mode)" -ForegroundColor Green
Write-Host "[*] API Documentation: http://localhost:5006/docs" -ForegroundColor Green
Write-Host ""
Write-Host "Press Ctrl+C to stop the server" -ForegroundColor Yellow
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host ""

# Run the backend
try {
    python main.py
} catch {
    Write-Host ""
    Write-Host "[ERROR] Error running backend: $_" -ForegroundColor Red
    Read-Host "Press Enter to exit"
    exit 1
}

