@echo off
setlocal EnableExtensions
set "WINDRV=C:"
echo === VERIFY: leftovers ===
echo.
echo [1] directories:
for %%%%D in ("%WINDRV%\Program Files (x86)\360" "%WINDRV%\Program Files\360" "%WINDRV%\ProgramData\360safe" "%WINDRV%\Users\Administrator\AppData\Roaming\360safe") do (
  if exist %%%%D (echo   STILL EXISTS: %%%%D) else (echo   clean: %%%%D)
)
echo.
echo [2] driver files:
dir /b "%WINDRV%\Windows\System32\drivers\360*.sys" 2>nul
dir /b "%WINDRV%\Windows\System32\drivers\IOMap64.sys" 2>nul
echo.
echo [3] services (offline hive):
reg load HKLM\PE_SYSTEM "%WINDRV%\Windows\System32\config\SYSTEM" >nul 2>&1
reg query "HKLM\PE_SYSTEM\ControlSet001\Services" /f 360 /k 2>nul | findstr /i "360 ZhuDong Q360 dsmainsrv IOMap"
reg unload HKLM\PE_SYSTEM >nul 2>&1
echo.
echo [4] autostart (offline hive):
reg load HKLM\PE_SOFTWARE "%WINDRV%\Windows\System32\config\SOFTWARE" >nul 2>&1
reg query "HKLM\PE_SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run" 2>nul | findstr /i "360"
reg unload HKLM\PE_SOFTWARE >nul 2>&1
echo.
echo If all clean -> exit PE and reboot. Then run:
echo   C:\Ops\computer\Deny-360Install.ps1 -Apply
pause