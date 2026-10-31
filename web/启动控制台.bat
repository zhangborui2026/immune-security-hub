@echo off
chcp 65001 >nul
title Aegis-Immune Console
cd /d "%~dp0"

set "PY=G:\05_Development\Miniconda3\python.exe"
if not exist "%PY%" set "PY=python"

echo ============================================
echo   Aegis-Immune  Control Center  (local only)
echo   http://127.0.0.1:8808/
echo   Close this window to stop the console.
echo ============================================
echo.

"%PY%" console.py --port 8808

echo.
echo [console stopped]
pause
