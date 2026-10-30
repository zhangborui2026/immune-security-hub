@echo off
rem ===================================================================
rem P4 honeypot daily report SFTP pull (WinSCP, SSH key auth).
rem Entry point for Task Scheduler. Retry loop lives here; one attempt
rem is performed by sync_daily.ps1 (PowerShell handles Unicode paths).
rem ps1 normalizes result: 0 = connected OK (missing dates tolerated);
rem 2 = connection/auth/host-key/network failure -> retry.
rem Any other nonzero (unexpected ps1 crash) must ALSO retry, not pass.
rem ==================================================================
setlocal
set "SCRIPT_DIR=%~dp0"
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
rem Production defaults: 300s between tries, 6 total attempts (1 + 5 retries).
rem Override via env P4_ATTEMPTS / P4_WAITSEC (used for testing).
if not defined P4_ATTEMPTS set /a P4_ATTEMPTS=6
if not defined P4_WAITSEC set /a P4_WAITSEC=300
set /a WAITN=%P4_WAITSEC%+1

for /L %%I in (1,1,%P4_ATTEMPTS%) do (
    echo.
    echo [%%I/%P4_ATTEMPTS%] %DATE% %TIME% starting SFTP daily report sync...
    "%PS%" -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%sync_daily.ps1"
    if errorlevel 1 (
        if %%I LSS %P4_ATTEMPTS% (
            echo [%%I/%P4_ATTEMPTS%] connection failed. Retrying in %P4_WAITSEC% seconds...
            rem ping delay works in headless Task Scheduler (timeout returns instantly there)
            %SystemRoot%\System32\ping.exe -n %WAITN% 127.0.0.1 >nul
        ) else (
            echo [%P4_ATTEMPTS%/%P4_ATTEMPTS%] all attempts failed. See scripts\logs\sync_*.log
            exit /b 2
        )
    ) else (
        echo [%%I/%P4_ATTEMPTS%] sync finished successfully.
        exit /b 0
    )
)
exit /b 2
