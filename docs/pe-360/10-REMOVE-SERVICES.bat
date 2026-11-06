@echo off
chcp 65001 >nul
setlocal EnableExtensions
REM ============================================================================
REM  STEP 10: Remove 360 service / driver keys from the OFFLINE registry
REM  Loads SYSTEM hive, deletes 360* + ZhuDongFangYu + Q360AMPPL + dsmainsrv + IOMap
REM ============================================================================
set "WINDRV=C:"
if not exist "%WINDRV%\Windows\System32\config\SYSTEM" (
  echo [ERROR] Windows drive not found. Edit WINDRV.
  pause & exit /b 1
)

reg load HKLM\PE_SYSTEM "%WINDRV%\Windows\System32\config\SYSTEM" >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Cannot load SYSTEM hive. Close other tools and retry.
  pause & exit /b 1
)

echo.
echo === STEP 10: delete 360 service keys (offline) ===
for %%C in (ControlSet001 ControlSet002) do (
  for %%S in (360AntiAttack 360AntiHacker 360AntiHijack 360AntiSteal 360Box64 360Camera 360elam64 360FsFlt 360netmon 360Sensor 360Hvm 360CondrvFix 360SelfProtect 360Safetray 360Safemon ZhuDongFangYu Q360AMPPL dsmainsrv IOMap) do (
    reg query "HKLM\PE_SYSTEM\%%C\Services\%%S" >nul 2>&1 && (
      reg delete "HKLM\PE_SYSTEM\%%C\Services\%%S" /f >nul 2>&1
      echo   deleted: %%C\Services\%%S
    )
  )
)

echo.
echo === Also scanning for any OTHER 360* service keys ===
for %%C in (ControlSet001 ControlSet002) do (
  for /f "tokens=*" %%K in ('reg query "HKLM\PE_SYSTEM\%%C\Services" 2^>nul ^| findstr /i "360"') do (
    reg delete "%%K" /f >nul 2>&1
    echo   deleted (wildcard): %%K
  )
)

reg unload HKLM\PE_SYSTEM >nul 2>&1
echo.
echo STEP 10 done. Now run 20-REMOVE-RUN.bat
pause
