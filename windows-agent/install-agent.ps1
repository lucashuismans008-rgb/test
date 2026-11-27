# =============================================================================
# CYBERGUARD WINDOWS AGENT - AUTOMATISCHE INSTALLER
# Voer dit uit in PowerShell als Administrator:
# irm https://raw.githubusercontent.com/lucashuismans008-rgb/test/main/windows-agent/install-agent.ps1 | iex
# =============================================================================

$ErrorActionPreference = "Stop"
$INSTALL_DIR = "$env:ProgramFiles\CyberGuard"
$REPO_BASE   = "https://raw.githubusercontent.com/lucashuismans008-rgb/test/main/windows-agent"
$BACKEND_URL = "https://cyberguard-api-tlur.onrender.com/api/v1"

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "   CYBERGUARD ENDPOINT PROTECTION AGENT - INSTALLER        " -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

# --- Check Administrator ---
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]"Administrator")) {
    Write-Host "[ERROR] Voer dit script uit als Administrator (rechtermuisknop -> Als administrator uitvoeren)." -ForegroundColor Red
    pause
    exit 1
}

# --- Check Python ---
Write-Host "[1/5] Python controleren..." -ForegroundColor Yellow
$python = $null
foreach ($cmd in @("python", "python3", "py")) {
    try {
        $ver = & $cmd --version 2>&1
        if ($ver -match "Python 3") {
            $python = $cmd
            Write-Host "      OK: $ver gevonden ($cmd)" -ForegroundColor Green
            break
        }
    } catch {}
}
if (-not $python) {
    Write-Host "[ERROR] Python 3 niet gevonden. Download via: https://www.python.org/downloads/" -ForegroundColor Red
    Write-Host "        Zorg dat je 'Add Python to PATH' aanvinkt tijdens de installatie!" -ForegroundColor Yellow
    pause
    exit 1
}

# --- Maak installatiemap ---
Write-Host "[2/5] Installatiemap aanmaken: $INSTALL_DIR" -ForegroundColor Yellow
New-Item -ItemType Directory -Force -Path $INSTALL_DIR | Out-Null
Write-Host "      OK" -ForegroundColor Green

# --- Download agent bestanden ---
Write-Host "[3/5] Agent bestanden downloaden van GitHub..." -ForegroundColor Yellow
$files = @("agent.py", "config.json")
foreach ($file in $files) {
    $url = "$REPO_BASE/$file"
    $dest = Join-Path $INSTALL_DIR $file
    try {
        Invoke-WebRequest -Uri $url -OutFile $dest -UseBasicParsing
        Write-Host "      Gedownload: $file" -ForegroundColor Green
    } catch {
        Write-Host "[ERROR] Kon $file niet downloaden: $_" -ForegroundColor Red
        pause
        exit 1
    }
}

# --- Installeer Python dependencies ---
Write-Host "[4/5] Python packages installeren (psutil)..." -ForegroundColor Yellow
& $python -m pip install psutil --quiet --user
Write-Host "      OK" -ForegroundColor Green

# --- Registreer als Windows Scheduled Task ---
Write-Host "[5/5] Agent registreren als Windows opstarttaak..." -ForegroundColor Yellow
$agentScript = Join-Path $INSTALL_DIR "agent.py"
$taskName    = "CyberGuardEndpointAgent"
$pythonFull  = (Get-Command $python -ErrorAction SilentlyContinue).Source

# Verwijder bestaande taak als die er al is
schtasks /Delete /TN $taskName /F 2>$null | Out-Null

$taskAction  = "\"$pythonFull\" \"$agentScript\""
$createCmd   = "schtasks /Create /TN `"$taskName`" /TR `"$taskAction`" /SC ONSTART /RU SYSTEM /F"
$result      = cmd /c $createCmd 2>&1
if ($LASTEXITCODE -ne 0) {
    # Fallback: ONLOGON
    $createCmd = "schtasks /Create /TN `"$taskName`" /TR `"$taskAction`" /SC ONLOGON /F"
    cmd /c $createCmd 2>&1 | Out-Null
}

# Start de taak direct
schtasks /Run /TN $taskName 2>$null | Out-Null
Write-Host "      OK: Agent gestart als '$taskName'" -ForegroundColor Green

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "   INSTALLATIE VOLTOOID!                                    " -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "   Backend:    $BACKEND_URL" -ForegroundColor White
Write-Host "   Installatie: $INSTALL_DIR" -ForegroundColor White
Write-Host "   Taak:        $taskName (start automatisch bij opstarten)" -ForegroundColor White
Write-Host ""
Write-Host "   De agent verbindt nu met CyberGuard en verschijnt" -ForegroundColor White
Write-Host "   binnen 30 seconden op het dashboard." -ForegroundColor White
Write-Host ""
Write-Host "   Dashboard: https://cyberguardd-iota.vercel.app/" -ForegroundColor Cyan
Write-Host ""
pause
