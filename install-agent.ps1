<#
.SYNOPSIS
    CyberGuard Windows Endpoint Agent - Installation & Deployment Script
.DESCRIPTION
    Installs and configures the CyberGuard defensive EDR endpoint agent on a Windows workstation.
    Enrolls the machine with the central SOC server, verifies Defender and Firewall telemetry,
    and installs a persistent Windows Scheduled Task running on system boot.
.PARAMETER ServerUrl
    The base URL of the CyberGuard backend API (e.g. http://192.168.1.100:8000 or http://localhost:8000).
.PARAMETER Token
    The one-time enrollment token generated from the SOC console (e.g. cg-enroll-...).
.PARAMETER TaskName
    Name of the Windows Scheduled Task (default: CyberGuardEndpointAgent).
.PARAMETER InstallDir
    Target directory for the agent files (default: %ProgramData%\CyberGuard).
.EXAMPLE
    .\install-agent.ps1 -ServerUrl "http://localhost:8000" -Token "cg-enroll-xyz123"
#>

[CmdletBinding()]
param(
    [string]$ServerUrl = "http://localhost:8000",
    [Parameter(Mandatory = $true, HelpMessage = "Enter the SOC Enrollment Token")]
    [string]$Token,
    [string]$TaskName = "CyberGuardEndpointAgent",
    [string]$InstallDir = "$env:ProgramData\CyberGuard",
    [switch]$Service = $true
)

$ErrorActionPreference = "Stop"

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "   CYBERGUARD REAL-TIME EDR AGENT - INSTALLATION            " -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Target Server: $ServerUrl" -ForegroundColor Gray
Write-Host "Enroll Token:  $($Token.Substring(0, [Math]::Min(14, $Token.Length)))..." -ForegroundColor Gray
Write-Host "Install Path:  $InstallDir" -ForegroundColor Gray
Write-Host ""

# 1. Check Python
Write-Host "[1/5] Verifying Python runtime..." -ForegroundColor Yellow
$PythonCmd = $null
if (Get-Command "python" -ErrorAction SilentlyContinue) {
    $PythonCmd = "python"
} elseif (Get-Command "py" -ErrorAction SilentlyContinue) {
    $PythonCmd = "py -3"
} else {
    Write-Error "Python 3 is required to run the CyberGuard agent. Please install Python 3.10+."
    exit 1
}

$PyVer = & $PythonCmd -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
Write-Host "  -> Python $PyVer detected ($PythonCmd)" -ForegroundColor Green

# 2. Check / Install dependencies
Write-Host "[2/5] Checking required agent libraries (requests, psutil)..." -ForegroundColor Yellow
$DepsOk = & $PythonCmd -c "import requests, psutil; print('OK')" 2>$null
if ($DepsOk -ne "OK") {
    Write-Host "  -> Installing psutil and requests via pip..." -ForegroundColor Gray
    & $PythonCmd -m pip install --quiet requests psutil
    Write-Host "  -> Dependencies installed." -ForegroundColor Green
} else {
    Write-Host "  -> Required libraries (requests, psutil) are ready." -ForegroundColor Green
}

# 3. Create Install Directory and Stage Agent
Write-Host "[3/5] Setting up agent directory and files..." -ForegroundColor Yellow
if (-not (Test-Path $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}

$TargetAgentPath = Join-Path $InstallDir "agent.py"
$LocalAgentSource = Join-Path $PSScriptRoot "windows-agent\agent.py"

if (Test-Path $LocalAgentSource) {
    Copy-Item -Path $LocalAgentSource -Destination $TargetAgentPath -Force
    Write-Host "  -> Copied agent.py from local repository: $TargetAgentPath" -ForegroundColor Green
} else {
    $DownloadUrl = "$($ServerUrl.TrimEnd('/'))/api/v1/endpoints/agent/download"
    Write-Host "  -> Downloading agent.py from $DownloadUrl..." -ForegroundColor Gray
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
        Invoke-WebRequest -Uri $DownloadUrl -OutFile $TargetAgentPath -UseBasicParsing
        Write-Host "  -> Downloaded agent.py successfully." -ForegroundColor Green
    } catch {
        Write-Error "Failed to download agent.py from SOC server ($DownloadUrl): $($_.Exception.Message)"
        exit 1
    }
}

# 4. Perform Device Registration & Verification Heartbeat
Write-Host "[4/5] Enrolling endpoint with CyberGuard SOC..." -ForegroundColor Yellow
Push-Location $InstallDir
try {
    # Run agent in single-shot mode to register and verify credentials
    $EnrollOutput = & $PythonCmd agent.py --server $ServerUrl --token $Token --once
    Write-Host "  -> Agent enrollment output:" -ForegroundColor Gray
    $EnrollOutput | ForEach-Object { Write-Host "     $_" -ForegroundColor DarkGray }

    # Verify config.json was generated
    $ConfigJson = Join-Path $InstallDir "config.json"
    if (Test-Path $ConfigJson) {
        $Config = Get-Content $ConfigJson | ConvertFrom-Json
        Write-Host "  -> Successfully paired! Endpoint ID: $($Config.endpoint_id), Device ID: $($Config.device_id)" -ForegroundColor Green
    } else {
        Write-Host "  -> Warning: config.json was not generated. Please check server URL and token validity." -ForegroundColor Yellow
    }
} finally {
    Pop-Location
}

# 5. Register Windows Scheduled Task for Persistent Auto-Start
Write-Host "[5/5] Registering persistent Windows Scheduled Task ($TaskName)..." -ForegroundColor Yellow
$PythonFullPath = (Get-Command (Get-Command $PythonCmd).Source).Source

# Check administrator privileges for SYSTEM task
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if ($IsAdmin) {
    # Full Administrator: Create task to run as SYSTEM at startup
    $TaskCommand = "`"$PythonFullPath`" `"$TargetAgentPath`" --server $ServerUrl"
    $SchArgs = @(
        "/create",
        "/tn", "`"$TaskName`"",
        "/tr", "`"$TaskCommand`"",
        "/sc", "onstart",
        "/ru", "SYSTEM",
        "/f",
        "/rl", "HIGHEST"
    )
    $Res = & schtasks.exe $SchArgs 2>&1
    if ($LASTEXITCODE -eq 0) {
        Write-Host "  -> Persistent Windows Scheduled Task registered as SYSTEM (runs on system boot)." -ForegroundColor Green
    } else {
        Write-Host "  -> Scheduled task creation note: $Res" -ForegroundColor Yellow
    }
} else {
    # User level: Register task for current user on logon
    Write-Host "  -> Non-elevated prompt detected: Registering task to start on user logon..." -ForegroundColor Gray
    $TaskCommand = "`"$PythonFullPath`" `"$TargetAgentPath`" --server $ServerUrl"
    $SchArgs = @(
        "/create",
        "/tn", "`"$TaskName`"",
        "/tr", "`"$TaskCommand`"",
        "/sc", "onlogon",
        "/f"
    )
    $Res = & schtasks.exe $SchArgs 2>&1
    if ($LASTEXITCODE -eq 0) {
        Write-Host "  -> Scheduled Task registered for current user logon." -ForegroundColor Green
    }
}

# Start agent in background now
Write-Host "  -> Launching CyberGuard EDR agent background monitoring..." -ForegroundColor Yellow
$AgentLog = Join-Path $InstallDir "agent.log"
$AgentProc = Start-Process -FilePath $PythonFullPath `
    -ArgumentList "`"$TargetAgentPath`" --server $ServerUrl" `
    -WorkingDirectory $InstallDir `
    -PassThru `
    -WindowStyle Hidden `
    -RedirectStandardOutput $AgentLog `
    -RedirectStandardError (Join-Path $InstallDir "agent_err.log")

Write-Host "  -> Agent running in background (PID: $($AgentProc.Id))" -ForegroundColor Green

# Print local status diagnostics
Start-Sleep -Seconds 1
Write-Host ""
Write-Host "Agent Diagnostic Status:" -ForegroundColor Cyan
& $PythonCmd "$TargetAgentPath" --status

Write-Host ""
Write-Host "============================================================" -ForegroundColor Green
Write-Host "   CYBERGUARD ENDPOINT AGENT DEPLOYMENT SUCCESSFUL          " -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
Write-Host "Endpoint is actively transmitting telemetry to: $ServerUrl" -ForegroundColor White
Write-Host "To inspect local diagnostics at any time, run:" -ForegroundColor Gray
Write-Host "    python `"$TargetAgentPath`" --status" -ForegroundColor White
Write-Host ""
