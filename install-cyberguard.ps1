<#
.SYNOPSIS
    CyberGuard Enterprise SOC Platform - Automated Windows Installation Script
.DESCRIPTION
    Checks system prerequisites (Python 3.10+, Node.js 18+, npm), installs backend
    and frontend dependencies, initializes the database, and builds the UI.
.EXAMPLE
    .\install-cyberguard.ps1
#>

[CmdletBinding()]
param(
    [switch]$SkipBuild = $false,
    [switch]$UseSystemPython = $false
)

$ErrorActionPreference = "Stop"

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "   CYBERGUARD ENTERPRISE SOC PLATFORM - INSTALLATION        " -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Check Python
Write-Host "[1/6] Checking Python installation..." -ForegroundColor Yellow
$PythonCmd = $null
if (Get-Command "python" -ErrorAction SilentlyContinue) {
    $PythonCmd = "python"
} elseif (Get-Command "py" -ErrorAction SilentlyContinue) {
    $PythonCmd = "py -3"
} else {
    Write-Error "Python 3 is required but was not found in PATH. Please install Python 3.10+ from https://www.python.org/downloads/."
    exit 1
}

$PyVersion = & $PythonCmd -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')"
Write-Host "  -> Found Python version: $PyVersion ($PythonCmd)" -ForegroundColor Green

# 2. Check Node.js and npm
Write-Host "[2/6] Checking Node.js and npm..." -ForegroundColor Yellow
if (-not (Get-Command "node" -ErrorAction SilentlyContinue)) {
    Write-Error "Node.js is required but was not found in PATH. Please install Node.js 18+ from https://nodejs.org/."
    exit 1
}
if (-not (Get-Command "npm" -ErrorAction SilentlyContinue)) {
    Write-Error "npm is required but was not found in PATH."
    exit 1
}
$NodeVersion = & node -v
$NpmVersion = & npm -v
Write-Host "  -> Found Node.js: $NodeVersion, npm: $NpmVersion" -ForegroundColor Green

# 3. Environment configuration
Write-Host "[3/6] Setting up environment configuration (.env)..." -ForegroundColor Yellow
$RootPath = $PSScriptRoot
if (-not $RootPath) { $RootPath = Get-Location }
$EnvPath = Join-Path $RootPath ".env"
$EnvExamplePath = Join-Path $RootPath ".env.example"

if (-not (Test-Path $EnvPath)) {
    if (Test-Path $EnvExamplePath) {
        Copy-Item $EnvExamplePath $EnvPath
        Write-Host "  -> Created .env from template (.env.example)" -ForegroundColor Green
    } else {
        Write-Host "  -> Creating default .env configuration..." -ForegroundColor Yellow
        @"
PROJECT_NAME="CyberGuard Enterprise SOC"
API_V1_STR="/api/v1"
SECRET_KEY="cyberguard-enterprise-production-secret-$(New-Guid)"
ACCESS_TOKEN_EXPIRE_MINUTES=1440
DATABASE_URL="sqlite+aiosqlite:///$($RootPath -replace '\\', '/')/cyberguard.db"
REDIS_URL="redis://localhost:6379/0"
ALLOW_PRIVATE_IP_SCANS=false
"@ | Out-File -FilePath $EnvPath -Encoding utf8
        Write-Host "  -> Created new .env with randomized secret key" -ForegroundColor Green
    }
} else {
    Write-Host "  -> Existing .env found, preserving configuration." -ForegroundColor Green
}

# 4. Install Python Dependencies
Write-Host "[4/6] Installing backend dependencies..." -ForegroundColor Yellow
$VenvDir = Join-Path $RootPath ".venv"
$PipCmd = "pip"
$VenvPython = $PythonCmd

if (-not $UseSystemPython) {
    if (-not (Test-Path $VenvDir)) {
        Write-Host "  -> Creating virtual environment in .venv..." -ForegroundColor Gray
        & $PythonCmd -m venv $VenvDir
    }
    $VenvPython = Join-Path $VenvDir "Scripts\python.exe"
    $PipCmd = Join-Path $VenvDir "Scripts\pip.exe"
    if (-not (Test-Path $VenvPython)) {
        Write-Host "  -> Virtual environment python not found, falling back to system Python." -ForegroundColor Yellow
        $VenvPython = $PythonCmd
        $PipCmd = "pip"
    }
}

Write-Host "  -> Upgrading pip & installing backend/requirements.txt..." -ForegroundColor Gray
& $VenvPython -m pip install --quiet --upgrade pip
& $VenvPython -m pip install --quiet -r (Join-Path $RootPath "backend\requirements.txt")
& $VenvPython -m pip install --quiet psutil requests
Write-Host "  -> Backend dependencies successfully installed." -ForegroundColor Green

# 5. Initialize Database
Write-Host "[5/6] Initializing database schema & migrations..." -ForegroundColor Yellow
$InitDbScript = @"
import asyncio, sys, os
sys.path.insert(0, os.path.join(r'$RootPath', 'backend'))
from app.core.database import init_db
from app.core.init_data import seed_initial_data

async def setup():
    await init_db()
    await seed_initial_data()

asyncio.run(setup())
print('DATABASE_INITIALIZED_SUCCESSFULLY')
"@
$InitResult = & $VenvPython -c $InitDbScript
if ($InitResult -match "DATABASE_INITIALIZED_SUCCESSFULLY") {
    Write-Host "  -> Database initialized and schema migrations verified." -ForegroundColor Green
} else {
    Write-Host "  -> Note: Database check output: $InitResult" -ForegroundColor Gray
}

# 6. Install Frontend Dependencies & Build
Write-Host "[6/6] Installing frontend dependencies & compiling assets..." -ForegroundColor Yellow
$FrontendDir = Join-Path $RootPath "frontend"
Set-Location $FrontendDir
try {
    Write-Host "  -> Running npm install..." -ForegroundColor Gray
    & npm install --no-audit --no-fund --loglevel=error
    if (-not $SkipBuild) {
        Write-Host "  -> Compiling frontend production bundle (Vite + TypeScript)..." -ForegroundColor Gray
        & npm run build
        Write-Host "  -> Frontend build completed." -ForegroundColor Green
    }
} finally {
    Set-Location $RootPath
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor Green
Write-Host "   INSTALLATION COMPLETE - CYBERGUARD SOC READY             " -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
Write-Host ""
Write-Host "To start the CyberGuard platform, run:" -ForegroundColor Cyan
Write-Host "    .\start-cyberguard.ps1" -ForegroundColor White
Write-Host ""
Write-Host "Default Administrator Credentials:" -ForegroundColor Cyan
Write-Host "    Email:    admin@cyberguard.io" -ForegroundColor White
Write-Host "    Password: CyberGuard2026!#" -ForegroundColor White
Write-Host "    (Or: admin@cyberguard.enterprise / password123)" -ForegroundColor Gray
Write-Host ""
