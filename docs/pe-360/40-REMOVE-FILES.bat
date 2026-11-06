@echo off
setlocal EnableExtensions
set "WINDRV=C:"
echo === STEP 40: delete 360 files (Windows is OFFLINE, drivers not loaded) ===
set "P1=%WINDRV%\Program Files (x86)\360"
set "P2=%WINDRV%\Program Files\360"
set "P3=%WINDRV%\ProgramData\360safe"
set "P4=%WINDRV%\ProgramData\360"
set "P5=%WINDRV%\Users\Administrator\AppData\Roaming\360safe"
set "P6=%WINDRV%\Users\Administrator\AppData\Roaming\360se6"
set "P7=%WINDRV%\Users\Administrator\AppData\Local\360Chrome"
set "P8=%WINDRV%\Users\Default\AppData\Roaming\360safe"
for %%%%D in ("%P1%" "%P2%" "%P3%" "%P4%" "%P5%" "%P6%" "%P7%" "%P8%") do (
  if exist %%%%D (
    rd /s /q %%%%D 2>nul
    if exist %%%%D ( echo   [WARN] still exists: %%%%D ) else ( echo   deleted dir: %%%%D )
  )
)
echo.
echo --- driver files ---
for %%%%F in ("%WINDRV%\Windows\System32\drivers\360AntiAttack64.sys" "%WINDRV%\Windows\System32\drivers\360AntiHacker64.sys" "%WINDRV%\Windows\System32\drivers\360AntiHijack64.sys" "%WINDRV%\Windows\System32\drivers\360AntiSteal64.sys" "%WINDRV%\Windows\System32\DRIVERS\360Box64.sys" "%WINDRV%\Windows\System32\Drivers\360Camera64.sys" "%WINDRV%\Windows\System32\DRIVERS\360elam64.sys" "%WINDRV%\Windows\System32\DRIVERS\360FsFlt.sys" "%WINDRV%\Windows\System32\DRIVERS\360netmon.sys" "%WINDRV%\Windows\System32\drivers\360Sensor64.sys" "%WINDRV%\Windows\System32\drivers\IOMap64.sys") do (
  if exist %%%%F ( del /f /q %%%%F 2>nul & echo   deleted: %%%%~nxF )
)
echo.
echo --- shortcuts / start menu ---
del /f /q "%WINDRV%\Users\Administrator\Desktop\360*.lnk" 2>nul
del /f /q "%WINDRV%\Users\Public\Desktop\360*.lnk" 2>nul
rd /s /q "%WINDRV%\ProgramData\Microsoft\Windows\Start Menu\Programs\360安全卫士" 2>nul
rd /s /q "%WINDRV%\ProgramData\Microsoft\Windows\Start Menu\Programs\360软件管家" 2>nul
echo.
echo --- prefetch (if enabled) ---
del /f /q "%WINDRV%\Windows\Prefetch\*360*.pf" 2>nul
echo STEP 40 done. Now run 99-VERIFY.bat
pause