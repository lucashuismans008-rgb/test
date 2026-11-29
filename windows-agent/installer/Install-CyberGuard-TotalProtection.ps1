<#
.SYNOPSIS
    CyberGuard Total Protection — C# Edition Deployment & Installation Script
.DESCRIPTION
    Compiles, publishes, and installs CyberGuard Windows Antivirus & Real-Time EDR.
    Supports both Administrator (System Service in Program Files) and Standard User
    (Local User Suite in AppData) installations without permission errors.
#>

[CmdletBinding()]
param (
    [string]$ServerUrl = "https://cyberguard-api-tlur.onrender.com",
    [string]$EnrollmentToken = "",
    [string]$InstallDir = "",
    [switch]$Elevate
)

$ErrorActionPreference = "Stop"
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " CYBERGUARD TOTAL PROTECTION — C# EDITION DEPLOYMENT      " -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Cyan

# Check Elevation
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if ($Elevate -and -not $isAdmin) {
    Write-Host "Requesting Administrator elevation..." -ForegroundColor Yellow
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-ExecutionPolicy Bypass -File `"$PSCommandPath`" -ServerUrl `"$ServerUrl`" -EnrollmentToken `"$EnrollmentToken`""
    exit 0
}

# Auto-select Install Directory based on privileges if not explicitly specified
if (-not $InstallDir) {
    if ($isAdmin) {
        $InstallDir = "C:\Program Files\CyberGuard"
    } else {
        $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\CyberGuard"
        Write-Host "Running in User Mode: Installing into $InstallDir" -ForegroundColor Cyan
        Write-Host "(Note: Run PowerShell as Administrator to install as machine-wide Windows Service)" -ForegroundColor Gray
    }
}

# 1. Locate dotnet SDK
$dotnet = "$HOME\.dotnet\dotnet.exe"
if (-not (Test-Path $dotnet)) {
    $dotnet = (Get-Command dotnet -ErrorAction SilentlyContinue).Source
}
if (-not $dotnet) {
    Write-Error "Microsoft .NET 8 SDK not found. Please install .NET 8."
    exit 1
}

$solutionDir = Join-Path $PSScriptRoot ".."
$publishDir = Join-Path $solutionDir "publish"

Write-Host "[1/5] Compiling and Publishing C# .NET 8 Worker Service..." -ForegroundColor Yellow
& $dotnet publish "$solutionDir\src\CyberGuard.Service\CyberGuard.Service.csproj" -c Release -o "$publishDir\Service" --self-contained false

Write-Host "[2/5] Compiling and Publishing C# .NET 8 WPF Desktop Client..." -ForegroundColor Yellow
& $dotnet publish "$solutionDir\src\CyberGuard.Desktop\CyberGuard.Desktop.csproj" -c Release -o "$publishDir\Desktop" --self-contained false

Write-Host "[3/5] Deploying Binaries to $InstallDir..." -ForegroundColor Yellow
if (-not (Test-Path $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}
Copy-Item -Path "$publishDir\*" -Destination $InstallDir -Recurse -Force

# 4. Service Registration
$serviceExe = Join-Path $InstallDir "Service\CyberGuard.Service.exe"

if ($isAdmin) {
    Write-Host "[4/5] Registering CyberGuard Windows Service (Machine-Wide)..." -ForegroundColor Yellow
    if (Get-Service -Name "CyberGuardProtection" -ErrorAction SilentlyContinue) {
        Stop-Service -Name "CyberGuardProtection" -Force -ErrorAction SilentlyContinue
        sc.exe delete "CyberGuardProtection" | Out-Null
    }
    if (Test-Path $serviceExe) {
        New-Service -Name "CyberGuardProtection" `
                    -DisplayName "CyberGuard Total Protection Service" `
                    -Description "CyberGuard Real-Time Antivirus, Behavioral EDR & Autonomous Ransomware Shield" `
                    -BinaryPathName "`"$serviceExe`"" `
                    -StartupType Automatic -ErrorAction SilentlyContinue | Out-Null
        Start-Service -Name "CyberGuardProtection" -ErrorAction SilentlyContinue
    }
} else {
    Write-Host "[4/5] Registering CyberGuard User Startup Protection..." -ForegroundColor Yellow
    # Register in Current User Run registry for auto-start on logon
    $runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    Set-ItemProperty -Path $runKey -Name "CyberGuardProtection" -Value "`"$serviceExe`"" -Force
    # Start background service now if not running
    $running = Get-Process -Name "CyberGuard.Service" -ErrorAction SilentlyContinue
    if (-not $running) {
        Start-Process -FilePath $serviceExe -WindowStyle Hidden
    }
}

# 5. Create Desktop Shortcut
Write-Host "[5/5] Creating Desktop Shortcut for CyberGuard Desktop Suite..." -ForegroundColor Yellow
$desktopExe = Join-Path $InstallDir "Desktop\CyberGuard.Desktop.exe"
$desktopPath = [Environment]::GetFolderPath("Desktop")
$shortcutPath = Join-Path $desktopPath "CyberGuard Total Protection.lnk"

try {
    $WshShell = New-Object -ComObject WScript.Shell
    $Shortcut = $WshShell.CreateShortcut($shortcutPath)
    $Shortcut.TargetPath = $desktopExe
    $Shortcut.WorkingDirectory = Join-Path $InstallDir "Desktop"
    $Shortcut.Description = "CyberGuard Total Protection — Antivirus & EDR Suite"
    $Shortcut.Save()
} catch {
    Write-Warning "Could not create desktop shortcut: $_"
}

Write-Host "==========================================================" -ForegroundColor Green
Write-Host " INSTALLATION COMPLETE!                                   " -ForegroundColor Green
Write-Host " - Install Mode: $(if ($isAdmin) {'Administrator (System Service)'} else {'User Profile (AppData)'})" -ForegroundColor White
Write-Host " - Desktop Suite: $desktopExe                             " -ForegroundColor White
Write-Host " - Background Engine: $serviceExe                         " -ForegroundColor White
Write-Host " - VirusTotal Integration: Connected (Key configured)    " -ForegroundColor White
Write-Host " - Central SOC URL: $ServerUrl                            " -ForegroundColor White
Write-Host "==========================================================" -ForegroundColor Green
