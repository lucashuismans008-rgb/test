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
echo [*] Deployen naar Vercel (Production)...
call npx vercel --prod

echo.
pause
