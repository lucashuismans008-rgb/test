<#
.SYNOPSIS
    CyberGuard Windows Endpoint Agent - Uninstallation Script
.DESCRIPTION
    Stops the CyberGuard defensive agent, unregisters the Windows Scheduled Task,
    and removes agent binaries and configuration.
.PARAMETER TaskName
    Name of the Windows Scheduled Task (default: CyberGuardEndpointAgent).
.PARAMETER InstallDir
    Directory where agent was installed (default: %ProgramData%\CyberGuard).
.PARAMETER PurgeData
    Switch to delete logs, config, and installation folder.
.EXAMPLE
    .\uninstall-agent.ps1 -PurgeData
#>

[CmdletBinding()]
param(
    [string]$TaskName = "CyberGuardEndpointAgent",
    [string]$InstallDir = "$env:ProgramData\CyberGuard",
    [switch]$PurgeData = $false
)

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "   CYBERGUARD ENDPOINT AGENT - UNINSTALLATION               " -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Stop Running Agent Processes
Write-Host "[1/3] Terminating active agent processes..." -ForegroundColor Yellow
$AgentProcs = Get-Process -Name "python", "py" -ErrorAction SilentlyContinue | Where-Object {
    $cmd = (Get-CimInstance Win32_Process -Filter "ProcessId = $($_.Id)" -ErrorAction SilentlyContinue).CommandLine
    $cmd -match "agent.py"
}

if ($AgentProcs) {
    foreach ($p in $AgentProcs) {
        Write-Host "  -> Stopping agent process (PID: $($p.Id))..." -ForegroundColor Gray
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    }
    Write-Host "  -> All active agent processes stopped." -ForegroundColor Green
} else {
    Write-Host "  -> No active agent processes detected." -ForegroundColor Gray
}

# 2. Delete Windows Scheduled Task
Write-Host "[2/3] Unregistering Windows Scheduled Task ($TaskName)..." -ForegroundColor Yellow
$TaskExists = & schtasks.exe /query /tn "$TaskName" 2>&1
if ($LASTEXITCODE -eq 0) {
    & schtasks.exe /delete /tn "$TaskName" /f | Out-Null
    Write-Host "  -> Scheduled Task '$TaskName' successfully deleted." -ForegroundColor Green
} else {
    Write-Host "  -> Scheduled Task '$TaskName' was not found." -ForegroundColor Gray
}

# 3. Clean files if requested
Write-Host "[3/3] Cleaning agent files..." -ForegroundColor Yellow
if ($PurgeData -and (Test-Path $InstallDir)) {
    Remove-Item -Path $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "  -> Agent installation directory removed: $InstallDir" -ForegroundColor Green
} elseif (Test-Path $InstallDir) {
    Write-Host "  -> Agent directory preserved at $InstallDir. Use -PurgeData to remove all files." -ForegroundColor Gray
}

Write-Host ""
Write-Host "CyberGuard Endpoint Agent has been successfully uninstalled." -ForegroundColor Green
Write-Host ""
