@echo off
title CyberGuard - Upload to GitHub & Vercel
cd /d "%~dp0"

echo ===================================================
echo     CyberGuard - Upload naar GitHub & Vercel
echo ===================================================
echo.

set "GIT_PATH=%~dp0.tools\git\cmd\git.exe"

if not exist "%GIT_PATH%" (
    echo [!] Git niet gevonden in .tools, zoek op systeem...
    set "GIT_PATH=git"
)

echo [*] Controleren van Git status...
"%GIT_PATH%" status
echo.

echo [*] Wijzigingen worden gepusht naar https://github.com/lucashuismans008-rgb/test.git...
echo [*] (Als GitHub om inloggen vraagt: voer je GitHub gebruikersnaam in en je Personal Access Token als wachtwoord)
echo.

"%GIT_PATH%" push -u origin main

if %ERRORLEVEL% EQU 0 (
    echo.
    echo ===================================================
    echo [OK] Succesvol gepusht naar GitHub!
    echo.
    echo Vercel is gekoppeld aan de GitHub repository.
    echo De update wordt automatisch gedeployed op:
    echo https://cyberguardd-iota.vercel.app/
    echo ===================================================
) else (
    echo.
    echo [!] Push mislukt of authenticatie vereist.
    echo Voer je GitHub Personal Access Token (classic) in via:
    echo https://github.com/settings/tokens
)

echo.
pause
