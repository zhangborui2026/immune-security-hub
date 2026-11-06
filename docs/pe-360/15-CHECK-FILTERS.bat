@echo off
setlocal EnableExtensions
set "WINDRV=C:"
echo === STEP 15: check 360 filter-driver attachments (READ ONLY) ===
echo Loading SYSTEM hive...
reg load HKLM\PE_SYSTEM "%WINDRV%\Windows\System32\config\SYSTEM" >nul 2>&1
if errorlevel 1 ( echo [ERROR] cannot load SYSTEM hive & pause & exit /b 1 )

echo.
echo [A] Services referencing 360 drivers:
reg query "HKLM\PE_SYSTEM\ControlSet001\Services" /s /f "360" 2>nul | findstr /i "360FsFlt 360Box 360Anti 360netmon 360Sensor 360elam" | findstr /i "ImagePath"
echo.
echo [B] UpperFilters / LowerFilters containing 360:
reg query "HKLM\PE_SYSTEM\ControlSet001\Control\Class" /s /f "360" 2>nul | findstr /i "UpperFilters LowerFilters"
echo.
echo [C] Volume / disk class filter lists (manual review needed):
reg query "HKLM\PE_SYSTEM\ControlSet001\Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}" /v UpperFilters 2>nul
reg query "HKLM\PE_SYSTEM\ControlSet001\Control\Class\{71a27cdd-812a-11d0-bec7-08002be2092f}" /v UpperFilters 2>nul
echo.
echo [D] FltMgr instances:
reg query "HKLM\PE_SYSTEM\ControlSet001\Services\FltMgr\Instances" 2>nul | findstr /i "360"
echo.
echo IMPORTANT:
echo   If any UpperFilters/LowerFilters value lists 360FsFlt (or 360Box64),
echo   remove ONLY that name from the list before deleting files:
echo     regedit  -^>  load hive C:\Windows\System32\config\SYSTEM as PE_SYSTEM
echo              -^>  HKLM\PE_SYSTEM\ControlSet001\Control\Class\...\UpperFilters
echo              -^>  edit the multi-string, delete the 360 entry
echo              -^>  unload hive
echo.
reg unload HKLM\PE_SYSTEM >nul 2>&1
echo Press any key to continue to 20-REMOVE-RUN.bat
pause
