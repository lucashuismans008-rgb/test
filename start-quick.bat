@echo off
chcp 65001 >nul
title CyberGuard Enterprise SOC - Quick Launcher
cls

echo ===============================================================================
echo                   CYBERGUARD ENTERPRISE SOC PLATFORM
echo                           Quick Auto-Launcher
echo ===============================================================================
echo.
echo [1/3] Starting Backend API Server (Port 8000)...
start "CyberGuard Backend API" cmd /k "cd /d "%~dp0" && python -m uvicorn --app-dir "%~dp0backend" app.main:app --host 127.0.0.1 --port 8000 --reload"

echo [2/3] Starting Frontend Dashboard (Port 5173)...
start "CyberGuard Frontend Dashboard" cmd /k "cd /d "%~dp0frontend" && npm run dev"

echo [3/3] Waiting for servers to initialize...
timeout /t 4 /nobreak >nul

echo.
echo ===============================================================================
echo  CYBERGUARD IS NOW RUNNING!
echo  -----------------------------------------------------------------------------
echo  URL:              http://localhost:5173
echo  Backend Docs:     http://localhost:8000/docs
echo  Default Login:    admin@cyberguard.io
echo  Default Password: CyberGuard2026!#
echo ===============================================================================
echo.

start http://localhost:5173

echo Opening browser at http://localhost:5173...
echo.
echo To stop the platform, close the opened terminal windows or run stop.bat.
pause
