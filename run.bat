@echo off
chcp 65001 >nul
title CyberGuard Enterprise SOC - Launcher
color 0B
cls

echo ===============================================================================
echo                CYBERGUARD ENTERPRISE SOC PLATFORM
echo                           System Launcher
echo ===============================================================================
echo.

REM 1. Ga naar de map van dit script
cd /d "%~dp0"

REM 2. Zoek Python executable (.venv of systeem Python)
set PYTHON_EXE=python
if exist "%~dp0.venv\Scripts\python.exe" (
    set PYTHON_EXE=%~dp0.venv\Scripts\python.exe
    echo [*] Virtuele omgeving gedetecteerd: .venv
) else (
    echo [*] Systeem Python gedetecteerd
)

REM 3. Controleer of poorten al bezet zijn en maak ze zo nodig vrij
echo [*] Bestaande services controleren op poort 8000 en 5173...
for /f "tokens=5" %%a in ('netstat -aon ^| findstr :8000 ^| findstr LISTENING 2^>nul') do (
    echo [*] Oude backend proces beëindigen (PID %%a)...
    taskkill /F /PID %%a >nul 2>&1
)
for /f "tokens=5" %%a in ('netstat -aon ^| findstr :5173 ^| findstr LISTENING 2^>nul') do (
    echo [*] Oude frontend proces beëindigen (PID %%a)...
    taskkill /F /PID %%a >nul 2>&1
)

echo.
echo [1/3] Backend API Server starten (FastAPI op poort 8000)...
start "CyberGuard Backend API" cmd /k "cd /d "%~dp0" && "%PYTHON_EXE%" -m uvicorn --app-dir "%~dp0backend" app.main:app --host 127.0.0.1 --port 8000"

echo [2/3] Frontend Dashboard starten (Vite op poort 5173)...
start "CyberGuard Frontend Dashboard" cmd /k "cd /d "%~dp0frontend" && npm run dev -- --host 127.0.0.1 --port 5173"

echo [3/3] Wachten tot de services online zijn...
set RETRIES=0

:WAIT_LOOP
timeout /t 2 /nobreak >nul
set /a RETRIES+=1
curl -s http://127.0.0.1:8000/health >nul 2>&1
if %ERRORLEVEL% equ 0 goto SERVICES_READY
if %RETRIES% geq 10 goto SERVICES_TIMEOUT
echo     ... Wachten op backend initialisatie (poging %RETRIES%/10)...
goto WAIT_LOOP

:SERVICES_TIMEOUT
echo [!] Backend initialisatie duurt iets langer. Controleer het geopende backend venster.
goto SHOW_INFO

:SERVICES_READY
echo [OK] Backend API is online en gezond!

:SHOW_INFO
echo.
echo ===============================================================================
echo   CYBERGUARD ENTERPRISE SOC IS SUCCESVOL GESTART!
echo ===============================================================================
echo.
echo   Web Console:      http://localhost:5173
echo   Backend API:      http://localhost:8000/api/v1
echo   API Documentatie: http://localhost:8000/docs
echo.
echo   Standaard Administrator Inloggegevens:
echo   -----------------------------------------------------------------------------
echo   E-mail:           admin@cyberguard.io
echo   Wachtwoord:       CyberGuard2026!#
echo   (Of: admin@cyberguard.enterprise / password123)
echo ===============================================================================
echo.
echo Browser wordt geopend op http://localhost:5173...
start http://localhost:5173

echo.
echo Druk op een toets om dit venster te sluiten (de servers blijven op de achtergrond draaien).
echo Om alles te stoppen, dubbelklik op: stop.bat
echo.
pause >nul
