# =============================================================================
# CYBERGUARD WINDOWS AGENT - AUTOMATISCHE INSTALLER v2
# Gebruik:
#   irm https://raw.githubusercontent.com/lucashuismans008-rgb/test/main/windows-agent/install-agent.ps1 | iex
# =============================================================================

$INSTALL_DIR = "$env:USERPROFILE\CyberGuard"
$REPO_BASE   = "https://raw.githubusercontent.com/lucashuismans008-rgb/test/main/windows-agent"
$BACKEND_URL = "https://cyberguard-api-tlur.onrender.com/api/v1"
$TASK_NAME   = "CyberGuardEndpointAgent"

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "   CYBERGUARD ENDPOINT PROTECTION AGENT - INSTALLER v2     " -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

# --- Stap 1: Python checken ---
Write-Host "[1/4] Python controleren..." -ForegroundColor Yellow
$python = $null
foreach ($cmd in @("python", "python3", "py")) {
    try {
        $ver = & $cmd --version 2>&1
        if ("$ver" -match "Python 3") {
            $python = $cmd
            Write-Host "      OK: $ver ($cmd)" -ForegroundColor Green
            break
        }
    } catch {}
}

if (-not $python) {
    Write-Host ""
    Write-Host "  [!] Python 3 niet gevonden!" -ForegroundColor Red
    Write-Host "  Stap 1: Ga naar https://www.python.org/downloads/" -ForegroundColor Yellow
    Write-Host "  Stap 2: Installeer Python 3 (vink 'Add Python to PATH' aan!)" -ForegroundColor Yellow
    Write-Host "  Stap 3: Herstart PowerShell en voer dit commando opnieuw uit." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Druk op Enter om te sluiten..."
    $null = Read-Host
    exit 1
}

# --- Stap 2: Installatiemap aanmaken ---
Write-Host "[2/4] Installatiemap aanmaken: $INSTALL_DIR" -ForegroundColor Yellow
try {
    New-Item -ItemType Directory -Force -Path $INSTALL_DIR | Out-Null
    Write-Host "      OK" -ForegroundColor Green
} catch {
    Write-Host "      FOUT: $_" -ForegroundColor Red
    Write-Host "Druk op Enter om te sluiten..."; $null = Read-Host; exit 1
}

# --- Stap 3: Agent bestanden downloaden ---
Write-Host "[3/4] Bestanden downloaden van GitHub..." -ForegroundColor Yellow
$ok = $true
foreach ($file in @("agent.py", "config.json")) {
    $url  = "$REPO_BASE/$file"
    $dest = Join-Path $INSTALL_DIR $file
    try {
        $wc = New-Object System.Net.WebClient
        $wc.DownloadFile($url, $dest)
        Write-Host "      Gedownload: $file" -ForegroundColor Green
    } catch {
        Write-Host "      FOUT bij $file : $_" -ForegroundColor Red
        $ok = $false
    }
}
if (-not $ok) {
    Write-Host "Download mislukt. Controleer je internetverbinding." -ForegroundColor Red
    Write-Host "Druk op Enter om te sluiten..."; $null = Read-Host; exit 1
}

# --- Stap 4: psutil installeren + agent starten ---
Write-Host "[4/4] Python package installeren en agent starten..." -ForegroundColor Yellow
try {
    & $python -m pip install psutil --quiet --user 2>&1 | Out-Null
    Write-Host "      psutil: OK" -ForegroundColor Green
} catch {
    Write-Host "      psutil installatie overgeslagen (non-fatal)" -ForegroundColor DarkYellow
}

# Scheduled Task aanmaken (werkt zonder admin via ONLOGON/huidige gebruiker)
$agentScript  = Join-Path $INSTALL_DIR "agent.py"
$pythonFull   = (Get-Command $python -ErrorAction SilentlyContinue).Source
if (-not $pythonFull) { $pythonFull = $python }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]"Administrator")
$taskCreated = $false

if ($isAdmin) {
    $cmd = "schtasks /Create /TN `"$TASK_NAME`" /TR `"`"$pythonFull`" `"$agentScript`"`" /SC ONSTART /RU SYSTEM /F"
    $r = cmd /c $cmd 2>&1
    if ($LASTEXITCODE -eq 0) { $taskCreated = $true }
}

if (-not $taskCreated) {
    # Fallback zonder admin: taak voor huidige gebruiker bij login
    $cmd = "schtasks /Create /TN `"$TASK_NAME`" /TR `"`"$pythonFull`" `"$agentScript`"`" /SC ONLOGON /F"
    $r = cmd /c $cmd 2>&1
    if ($LASTEXITCODE -eq 0) { $taskCreated = $true }
}

if ($taskCreated) {
    schtasks /Run /TN $TASK_NAME 2>&1 | Out-Null
    Write-Host "      Agent geregistreerd als Windows opstarttaak: $TASK_NAME" -ForegroundColor Green
} else {
    # Laatste fallback: start direct in achtergrond
    Start-Process $pythonFull -ArgumentList "`"$agentScript`"" -WindowStyle Hidden
    Write-Host "      Agent direct gestart (achtergrond)" -ForegroundColor Green
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor Green
Write-Host "   INSTALLATIE VOLTOOID!                                    " -ForegroundColor Green  
Write-Host "============================================================" -ForegroundColor Green
Write-Host ""
Write-Host "   Locatie:   $INSTALL_DIR" -ForegroundColor White
Write-Host "   Backend:   $BACKEND_URL" -ForegroundColor White
Write-Host "   Dashboard: https://cyberguardd-iota.vercel.app/" -ForegroundColor Cyan
Write-Host ""
Write-Host "   Je PC verschijnt binnen 30 seconden op het dashboard!" -ForegroundColor Green
Write-Host ""
Write-Host "Druk op Enter om te sluiten..."
$null = Read-Host
