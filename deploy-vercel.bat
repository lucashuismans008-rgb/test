@echo off
title CyberGuard - Deploy naar Vercel
cd /d "%~dp0\frontend"

echo ===================================================
echo     CyberGuard - Frontend Deploy naar Vercel
echo ===================================================
echo.

echo [*] Bouwen van de productie frontend...
call npm run build

if %ERRORLEVEL% NEQ 0 (
    echo [!] Build mislukt! Los eerst de fouten op.
    pause
    exit /b %ERRORLEVEL%
)

echo.
echo [*] Controleren van Vercel inlogstatus...
call npx vercel whoami >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo [!] Je bent nog niet ingelogd bij Vercel.
    echo [*] Er opent nu een inlogvenster...
    echo [*] Kies hoe je wilt inloggen (bijv. GitHub of Email).
    echo.
    call npx vercel login
)

echo.
echo [*] Deployen naar Vercel Production...
call npx vercel --prod

echo.
echo ===================================================
echo [OK] Klaar! Controleer je live website op:
echo https://cyberguardd-iota.vercel.app/
echo ===================================================
echo.
pause
