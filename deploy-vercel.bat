@echo off
setlocal
cd /d "%~dp0frontend"

echo ===================================================
echo     CyberGuard - Frontend Deploy naar Vercel
echo ===================================================
echo.

echo [*] Bouwen van de frontend...
call npm.cmd run build

echo.
echo ===================================================
echo [*] Stap 1: Inloggen bij Vercel
echo ===================================================
echo Kies nu hieronder hoe je wilt inloggen bij Vercel
echo (selecteer GitHub of Email en druk op Enter).
echo.

cmd.exe /c npx.cmd vercel login

echo.
echo ===================================================
echo [*] Stap 2: Publiceren naar Vercel Production
echo ===================================================
echo.

cmd.exe /c npx.cmd vercel --prod

echo.
echo ===================================================
echo Controleer je live website op:
echo https://cyberguardd-iota.vercel.app/
echo ===================================================
echo.
pause
