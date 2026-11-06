@echo off
setlocal EnableExtensions
set "WINDRV=C:"
set "TASKS=%WINDRV%\Windows\System32\Tasks"
echo === STEP 30: delete 360 scheduled task files ===
if not exist "%TASKS%" ( echo   [skip] Tasks dir not found & pause & exit /b 0 )
del /f /q "%TASKS%\QihooGetWordSearchFatch" 2>nul && echo   deleted: QihooGetWordSearchFatch
for /f "tokens=*" %%%%F in ('dir /b /a-d "%TASKS%" 2^>nul ^| findstr /i "360 qihoo"') do (
  del /f /q "%TASKS%\%%%%F" 2>nul && echo   deleted: %%%%F
)
echo.
echo === Also check Tasks subfolders ===
dir /b /s "%TASKS%\*" 2>nul | findstr /i "360 qihoo"
echo STEP 30 done. Now run 40-REMOVE-FILES.bat
pause