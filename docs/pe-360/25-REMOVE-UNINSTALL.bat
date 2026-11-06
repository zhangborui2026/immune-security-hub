@echo off
setlocal EnableExtensions
set "WINDRV=C:"
if not exist "%WINDRV%\Windows\System32\config\SOFTWARE" (
  echo [ERROR] Windows drive not found. Edit WINDRV.
  pause & exit /b 1
)
reg load HKLM\PE_SOFTWARE "%WINDRV%\Windows\System32\config\SOFTWARE" >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Cannot load SOFTWARE hive.
  pause & exit /b 1
)
echo === STEP 25: delete 360 vendor / uninstall keys ===
reg import "%~dp025-REMOVE-UNINSTALL.reg"
reg unload HKLM\PE_SOFTWARE >nul 2>&1
echo STEP 25 done. Now run 30-REMOVE-TASKS.bat
pause