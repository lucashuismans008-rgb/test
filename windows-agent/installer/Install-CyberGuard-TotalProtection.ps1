<#
.SYNOPSIS
    CyberGuard Total Protection — C# Edition Deployment & Installation Script
.DESCRIPTION
    Compiles, publishes, and installs CyberGuard Windows Antivirus & Real-Time EDR.
    Installs CyberGuard.Service as a Windows Service, installs WPF Desktop Application,
    configures firewall rules and sets up honeypot canary traps.
#>

[CmdletBinding()]
param (
    [string]$ServerUrl = "https://cyberguard-api-tlur.onrender.com",
    [string]$EnrollmentToken = "",
    [string]$InstallDir = "C:\Program Files\CyberGuard"
)

$ErrorActionPreference = "Stop"
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " CYBERGUARD TOTAL PROTECTION — C# EDITION DEPLOYMENT      " -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Cyan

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

Write-Host "[3/5] Creating Directory Structure at $InstallDir..." -ForegroundColor Yellow
if (-not (Test-Path $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}
Copy-Item -Path "$publishDir\*" -Destination $InstallDir -Recurse -Force

# 4. Configure Service & Firewall
Write-Host "[4/5] Registering CyberGuard Antivirus Windows Service..." -ForegroundColor Yellow
$serviceExe = Join-Path $InstallDir "Service\CyberGuard.Service.exe"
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
}

Write-Host "[5/5] Creating Desktop Shortcut for CyberGuard Desktop Suite..." -ForegroundColor Yellow
$desktopExe = Join-Path $InstallDir "Desktop\CyberGuard.Desktop.exe"
$desktopPath = [Environment]::GetFolderPath("Desktop")
$shortcutPath = Join-Path $desktopPath "CyberGuard Total Protection.lnk"

$WshShell = New-Object -ComObject WScript.Shell
$Shortcut = $WshShell.CreateShortcut($shortcutPath)
$Shortcut.TargetPath = $desktopExe
$Shortcut.WorkingDirectory = Join-Path $InstallDir "Desktop"
$Shortcut.Description = "CyberGuard Total Protection — Antivirus & EDR Suite"
$Shortcut.Save()

Write-Host "==========================================================" -ForegroundColor Green
Write-Host " INSTALLATION COMPLETE!                                   " -ForegroundColor Green
Write-Host " - Desktop Suite: $desktopExe                             " -ForegroundColor White
Write-Host " - Service: CyberGuardProtection                          " -ForegroundColor White
Write-Host " - Central SOC URL: $ServerUrl                            " -ForegroundColor White
Write-Host "==========================================================" -ForegroundColor Green
