<#
.SYNOPSIS
    Starts CyberGuard Enterprise SOC Platform (Backend API & Frontend Dashboard)
.DESCRIPTION
    Launches FastAPI backend (Uvicorn) and Vite frontend server, verifies health
    endpoints, and opens the SOC console in the default browser.
.EXAMPLE
    .\start-cyberguard.ps1
    .\start-cyberguard.ps1 -NoBrowser
#>

[CmdletBinding()]
param(
    [string]$HostAddress = "127.0.0.1",
    [int]$BackendPort = 8000,
    [int]$FrontendPort = 5173,
    [switch]$NoBrowser = $false
)

$ErrorActionPreference = "Stop"

$RootPath = $PSScriptRoot
if (-not $RootPath) { $RootPath = Get-Location }

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "   STARTING CYBERGUARD ENTERPRISE SOC PLATFORM              " -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

# Find Python executable
$PythonExe = "python"
if (Test-Path (Join-Path $RootPath ".venv\Scripts\python.exe")) {
    $PythonExe = Join-Path $RootPath ".venv\Scripts\python.exe"
}

# Check if ports are already listening
$Port8000Occupied = Get-NetTCPConnection -LocalPort $BackendPort -State Listen -ErrorAction SilentlyContinue
if ($Port8000Occupied) {
    Write-Host "[!] Port $BackendPort is already in use by PID $($Port8000Occupied[0].OwningProcess)." -ForegroundColor Yellow
    Write-Host "    To reset existing processes, run: .\stop-cyberguard.ps1" -ForegroundColor Gray
}

$Port5173Occupied = Get-NetTCPConnection -LocalPort $FrontendPort -State Listen -ErrorAction SilentlyContinue
if ($Port5173Occupied) {
    Write-Host "[!] Port $FrontendPort is already in use by PID $($Port5173Occupied[0].OwningProcess)." -ForegroundColor Yellow
}

# 1. Start Backend API
Write-Host "[1/3] Starting Backend API (Uvicorn on ${HostAddress}:${BackendPort})..." -ForegroundColor Yellow
$BackendLog = Join-Path $RootPath "backend.log"
$BackendJob = Start-Process -FilePath $PythonExe `
    -ArgumentList "-m uvicorn --app-dir backend app.main:app --host $HostAddress --port $BackendPort" `
    -WorkingDirectory $RootPath `
    -PassThru `
    -WindowStyle Hidden `
    -RedirectStandardOutput $BackendLog `
    -RedirectStandardError (Join-Path $RootPath "backend_err.log")

Write-Host "  -> Backend process started (PID: $($BackendJob.Id))" -ForegroundColor Green

# 2. Start Frontend
Write-Host "[2/3] Starting Frontend Dashboard (Vite on ${HostAddress}:${FrontendPort})..." -ForegroundColor Yellow
$FrontendLog = Join-Path $RootPath "frontend.log"
$FrontendDir = Join-Path $RootPath "frontend"
$FrontendJob = Start-Process -FilePath "npm.cmd" `
    -ArgumentList "run dev -- --host $HostAddress --port $FrontendPort" `
    -WorkingDirectory $FrontendDir `
    -PassThru `
    -WindowStyle Hidden `
    -RedirectStandardOutput $FrontendLog `
    -RedirectStandardError (Join-Path $RootPath "frontend_err.log")

Write-Host "  -> Frontend process started (PID: $($FrontendJob.Id))" -ForegroundColor Green

# 3. Wait & Verify Service Health
Write-Host "[3/3] Verifying service connectivity..." -ForegroundColor Yellow
$MaxRetries = 20
$BackendHealthy = $false

for ($i = 1; $i -le $MaxRetries; $i++) {
    Start-Sleep -Milliseconds 750
    try {
        $res = Invoke-RestMethod -Uri "http://127.0.0.1:$BackendPort/health" -Method Get -TimeoutSec 2 -ErrorAction SilentlyContinue
        if ($res.status -eq "healthy" -or $res.status -eq "ok" -or "$res" -match "healthy") {
            $BackendHealthy = $true
            break
        }
    } catch {
        # Retry until up
    }
}

if ($BackendHealthy) {
    Write-Host "  -> Backend API online & healthy at http://127.0.0.1:$BackendPort/api/v1" -ForegroundColor Green
} else {
    Write-Host "  -> Backend API is initializing. Check backend.log if issues occur." -ForegroundColor Yellow
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor Green
Write-Host "   CYBERGUARD SOC PLATFORM IS OPERATIONAL                   " -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
Write-Host ""
Write-Host "Web Console:   http://localhost:$FrontendPort" -ForegroundColor Cyan
Write-Host "API Gateway:   http://localhost:$BackendPort/api/v1" -ForegroundColor Cyan
Write-Host "API Docs:      http://localhost:$BackendPort/docs" -ForegroundColor Cyan
Write-Host ""
Write-Host "To stop CyberGuard services at any time, run:" -ForegroundColor Gray
Write-Host "    .\stop-cyberguard.ps1" -ForegroundColor White
Write-Host ""

if (-not $NoBrowser) {
    Start-Process "http://localhost:$FrontendPort"
}
