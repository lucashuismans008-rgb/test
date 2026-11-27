<#
.SYNOPSIS
    Stops all CyberGuard Enterprise SOC platform background services
.DESCRIPTION
    Terminates FastAPI backend (Uvicorn), Vite frontend servers, and any active
    local agent processes.
.EXAMPLE
    .\stop-cyberguard.ps1
#>

[CmdletBinding()]
param(
    [int]$BackendPort = 8000,
    [int]$FrontendPort = 5173
)

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "   STOPPING CYBERGUARD SOC SERVICES                         " -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

function Stop-PortProcess([int]$Port, [string]$ServiceName) {
    $connections = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
    if ($connections) {
        $pids = $connections | Select-Object -ExpandProperty OwningProcess -Unique
        foreach ($pidToKill in $pids) {
            try {
                $proc = Get-Process -Id $pidToKill -ErrorAction SilentlyContinue
                if ($proc) {
                    Write-Host "  -> Stopping $ServiceName (PID ${pidToKill}: $($proc.ProcessName))..." -ForegroundColor Yellow
                    Stop-Process -Id $pidToKill -Force -ErrorAction SilentlyContinue
                }
            } catch {
                Write-Host "  -> Note: Process $pidToKill already terminated." -ForegroundColor Gray
            }
        }
        Write-Host "  -> $ServiceName stopped (Port $Port released)." -ForegroundColor Green
    } else {
        Write-Host "  -> Port $Port is not currently listening." -ForegroundColor Gray
    }
}

# 1. Stop Backend
Stop-PortProcess -Port $BackendPort -ServiceName "Backend API (Uvicorn)"

# 2. Stop Frontend
Stop-PortProcess -Port $FrontendPort -ServiceName "Frontend Dashboard (Vite)"

# 3. Stop Node / Vite if hanging
Get-Process -Name "node" -ErrorAction SilentlyContinue | ForEach-Object {
    $cmd = (Get-CimInstance Win32_Process -Filter "ProcessId = $($_.Id)" -ErrorAction SilentlyContinue).CommandLine
    if ($cmd -match "vite" -or $cmd -match "CYberguard") {
        Write-Host "  -> Terminating orphaned Vite process (PID $($_.Id))..." -ForegroundColor Yellow
        Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
    }
}

# 4. Stop any running local agent.py
Get-Process -Name "python", "py" -ErrorAction SilentlyContinue | ForEach-Object {
    $cmd = (Get-CimInstance Win32_Process -Filter "ProcessId = $($_.Id)" -ErrorAction SilentlyContinue).CommandLine
    if ($cmd -match "agent.py" -and $cmd -match "CYberguard") {
        Write-Host "  -> Terminating local agent process (PID $($_.Id))..." -ForegroundColor Yellow
        Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
    }
}

Write-Host ""
Write-Host "All CyberGuard services have been cleanly terminated." -ForegroundColor Green
Write-Host ""
