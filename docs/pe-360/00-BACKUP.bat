@echo off
chcp 65001 >nul
setlocal EnableExtensions
REM ============================================================================
REM  Aegis-Immune: 360 offline removal - STEP 0: BACKUP
REM  Run in WinPE (WePE). Drive letters may differ; default assumes C: is Windows.
REM ============================================================================
set "WINDRV=C:"
if not exist "%WINDRV%\Windows\System32\config\SYSTEM" (
  echo [ERROR] Cannot find %WINDRV%\Windows\System32\config\SYSTEM
  echo         Check the Windows drive letter and edit WINDRV in this file.
  pause & exit /b 1
)

set "BK=%WINDRV%\pe360-backup"
if not exist "%BK%" mkdir "%BK%"

echo.
echo === STEP 0: Backup registry hives and file list ===
echo Backup dir: %BK%

copy /y "%WINDRV%\Windows\System32\config\SYSTEM"   "%BK%\SYSTEM.bak"   >nul
copy /y "%WINDRV%\Windows\System32\config\SOFTWARE" "%BK%\SOFTWARE.bak" >nul
copy /y "%WINDRV%\Windows\System32\config\DEFAULT"  "%BK%\DEFAULT.bak"  >nul
echo   hives copied: SYSTEM / SOFTWARE / DEFAULT

reg load HKLM\PE_SYSTEM   "%WINDRV%\Windows\System32\config\SYSTEM"   >nul 2>&1
reg load HKLM\PE_SOFTWARE "%WINDRV%\Windows\System32\config\SOFTWARE" >nul 2>&1
reg export "HKLM\PE_SYSTEM\ControlSet001\Services" "%BK%\Services_all.reg" /y >nul 2>&1
reg export "HKLM\PE_SOFTWARE\Microsoft\Windows\CurrentVersion\Run" "%BK%\Run_all.reg" /y >nul 2>&1
reg export "HKLM\PE_SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run" "%BK%\Run_WOW64.reg" /y >nul 2>&1
reg unload HKLM\PE_SYSTEM   >nul 2>&1
reg unload HKLM\PE_SOFTWARE >nul 2>&1
echo   registry exported: Services_all.reg / Run_all.reg / Run_WOW64.reg

echo.
echo === Inventory: 360 files/drivers present ===
if exist "%WINDRV%\Program Files (x86)\360" (echo   [dir] Program Files (x86)\360) else (echo   [--] no Program Files (x86)\360)
if exist "%WINDRV%\ProgramData\360safe"      (echo   [dir] ProgramData\360safe) else (echo   [--] no ProgramData\360safe)
dir /b "%WINDRV%\Windows\System32\drivers\360*.sys" 2>nul
dir /b "%WINDRV%\Windows\System32\drivers\IOMap64.sys" 2>nul
echo.
echo STEP 0 done. Now run 10-REMOVE-SERVICES.bat
pause
