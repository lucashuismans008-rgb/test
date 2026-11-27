@echo off
chcp 65001 >nul
title Stop CyberGuard Services
color 0C
cls

echo ===============================================================================
echo                 CYBERGUARD SERVICES STOPPEN
echo ===============================================================================
echo.

echo [*] Poort 8000 (Backend API) vrijmaken...
for /f "tokens=5" %%a in ('netstat -aon ^| findstr :8000 ^| findstr LISTENING 2^>nul') do (
    echo     Beëindigen PID %%a...
    taskkill /F /PID %%a >nul 2>&1
)

echo [*] Poort 5173 (Frontend UI) vrijmaken...
for /f "tokens=5" %%a in ('netstat -aon ^| findstr :5173 ^| findstr LISTENING 2^>nul') do (
    echo     Beëindigen PID %%a...
    taskkill /F /PID %%a >nul 2>&1
)

echo [*] Lokale agent processen stoppen indien actief...
for /f "tokens=2" %%a in ('tasklist ^| findstr /i "python.exe" 2^>nul') do (
    taskkill /F /PID %%a >nul 2>&1
)

echo.
echo ===============================================================================
echo [OK] Alle CyberGuard services zijn succesvol gestopt.
echo ===============================================================================
timeout /t 3 >nul
