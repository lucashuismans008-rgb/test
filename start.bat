@echo off
chcp 65001 >nul
title CyberGuard Enterprise SOC - Control Center
cls

:MENU
echo ===============================================================================
echo                 CYBERGUARD ENTERPRISE SOC PLATFORM
echo                             Control Menu
echo ===============================================================================
echo.
echo   [1] Start Complete Platform (Backend + Frontend + Browser)
echo   [2] Start Backend API Server Only (FastAPI / Port 8000)
echo   [3] Start Frontend Dashboard Only (Vite / Port 5173)
echo   [4] Start Windows EDR Protection Agent
echo   [5] Run Full Pytest Verification Suite
echo   [6] Start Production Docker Compose Stack
echo   [7] Stop All Running CyberGuard Processes
echo   [8] Exit
echo.
echo ===============================================================================
set /p choice="Select an option [1-8]: "

if "%choice%"=="1" goto START_ALL
if "%choice%"=="2" goto START_BACKEND
if "%choice%"=="3" goto START_FRONTEND
if "%choice%"=="4" goto START_AGENT
if "%choice%"=="5" goto RUN_TESTS
if "%choice%"=="6" goto START_DOCKER
if "%choice%"=="7" goto STOP_ALL
if "%choice%"=="8" goto EXIT

echo Invalid selection. Please choose a number from 1 to 8.
timeout /t 2 >nul
cls
goto MENU

:START_ALL
echo.
echo Starting Backend API Server (Port 8000)...
start "CyberGuard Backend" cmd /k "cd /d "%~dp0" && set PYTHONPATH=%~dp0backend && python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload"

echo Starting Frontend Dashboard (Port 5173)...
start "CyberGuard Frontend" cmd /k "cd /d "%~dp0frontend" && npm run dev"

echo Waiting for services to initialize...
timeout /t 4 /nobreak >nul

echo Opening browser at http://localhost:5173...
start http://localhost:5173

echo.
echo ===============================================================================
echo  CYBERGUARD STARTED SUCCESSFULLY!
echo  -----------------------------------------------------------------------------
echo  Dashboard:        http://localhost:5173
echo  Backend Swagger:  http://localhost:8000/docs
echo  Default User:     admin@cyberguard.io
echo  Default Password: CyberGuard2026!#
echo ===============================================================================
echo.
pause
cls
goto MENU

:START_BACKEND
echo.
echo Starting Backend API Server...
start "CyberGuard Backend" cmd /k "cd /d "%~dp0" && set PYTHONPATH=%~dp0backend && python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload"
echo Backend launched on http://127.0.0.1:8000
pause
cls
goto MENU

:START_FRONTEND
echo.
echo Starting Frontend UI...
start "CyberGuard Frontend" cmd /k "cd /d "%~dp0frontend" && npm run dev"
echo Frontend launched on http://localhost:5173
pause
cls
goto MENU

:START_AGENT
echo.
echo Starting Windows Protection EDR Agent...
start "CyberGuard Windows Agent" cmd /k "cd /d "%~dp0windows-agent" && python agent.py"
echo Windows Agent launched.
pause
cls
goto MENU

:RUN_TESTS
echo.
echo Running Full Pytest Test Suite...
cd /d "%~dp0"
python -m pytest tests/test_api.py -v
echo.
pause
cls
goto MENU

:START_DOCKER
echo.
echo Starting Docker Compose Stack...
cd /d "%~dp0"
docker compose up -d
echo.
echo Docker containers:
docker compose ps
echo.
pause
cls
goto MENU

:STOP_ALL
echo.
echo Stopping any running Python/Uvicorn processes on port 8000 and Node on port 5173...
for /f "tokens=5" %%a in ('netstat -aon ^| findstr :8000 ^| findstr LISTENING') do taskkill /F /PID %%a 2>nul
for /f "tokens=5" %%a in ('netstat -aon ^| findstr :5173 ^| findstr LISTENING') do taskkill /F /PID %%a 2>nul
echo Done stopping active CyberGuard port listeners.
pause
cls
goto MENU

:EXIT
exit
