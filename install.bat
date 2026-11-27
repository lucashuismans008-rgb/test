@echo off
chcp 65001 >nul
title CyberGuard Enterprise SOC - Installer
color 0A
cls

echo ===============================================================================
echo                CYBERGUARD ENTERPRISE SOC PLATFORM
echo                          Installatie Wizard
echo ===============================================================================
echo.
echo Dit script installeert automatisch alle benodigdheden voor CyberGuard.
echo.

powershell -ExecutionPolicy Bypass -File "%~dp0install-cyberguard.ps1"

echo.
echo ===============================================================================
echo Druk op een toets om af te sluiten. Start het systeem daarna met: run.bat
echo ===============================================================================
pause >nul
