@echo off
chcp 65001 >nul
title Aegis 验证包 - 一键验证
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Run-Validation.ps1" %*
if errorlevel 1 (
  echo.
  echo [失败] 请把本窗口截图和 C:\AegisValidation\logs 目录发回。
)
pause
