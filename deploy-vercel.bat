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
echo [*] Vercel Authentication & Deployment
echo ===================================================
echo Kies nu in het venster hoe je wilt inloggen bij Vercel
echo (bijvoorbeeld via GitHub of Email als je nog niet ingelogd bent).
echo.

cmd.exe /c npx.cmd vercel --prod

echo.
echo ===================================================
echo Controleer je live website op:
echo https://cyberguardd-iota.vercel.app/
echo ===================================================
echo.
pause
