@echo off
chcp 65001 >nul
setlocal EnableExtensions
REM ============================================================================
REM  STEP 20: Remove 360 auto-start entries (offline Run keys) + IOMap driver ref
REM ============================================================================
set "WINDRV=C:"

echo.
echo === STEP 20: remove 360 auto-start entries ===

reg load HKLM\PE_SOFTWARE "%WINDRV%\Windows\System32\config\SOFTWARE" >nul 2>&1
reg load HKLM\PE_DEFAULT  "%WINDRV%\Windows\System32\config\DEFAULT"  >nul 2>&1

reg delete "HKLM\PE_SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run" /v 360Safetray /f >nul 2>&1 && echo   deleted: HKLM Run(WOW64) 360Safetray
reg delete "HKLM\PE_SOFTWARE\Microsoft\Windows\CurrentVersion\Run"          /v 360Safetray /f >nul 2>&1 && echo   deleted: HKLM Run 360Safetray
reg delete "HKLM\PE_SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce" /v 360Safetray /f >nul 2>&1 && echo   deleted: HKLM RunOnce(WOW64)
reg delete "HKLM\PE_DEFAULT\Software\Microsoft\Windows\CurrentVersion\Run" /v 360Safetray /f >nul 2>&1 && echo   deleted: HKCU(default hive) 360Safetray

echo.
echo === Also sweep any Run value containing "360" ===
for %%R in ("HKLM\PE_SOFTWARE\Microsoft\Windows\CurrentVersion\Run" "HKLM\PE_SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run" "HKLM\PE_DEFAULT\Software\Microsoft\Windows\CurrentVersion\Run") do (
  for /f "tokens=1,2 delims= " %%A in ('reg query %%~R 2^>nul ^| findstr /i "360"') do (
    echo   found value: %%A
  )
)

reg unload HKLM\PE_SOFTWARE >nul 2>&1
reg unload HKLM\PE_DEFAULT  >nul 2>&1

echo.
echo Now import 25-REMOVE-UNINSTALL.reg  (double-click it, or: regedit /s 25-REMOVE-UNINSTALL.reg)
echo Then run 30-REMOVE-TASKS.bat
pause
