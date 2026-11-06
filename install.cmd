@echo off
chcp 65001 >nul
title Aegis-Immune 一键安装
echo.
echo 正在以管理员权限安装 Aegis-Immune ...
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install-Aegis.ps1" %*
echo.
echo 安装脚本已结束（详细报告见 C:\Ops\INSTALL-REPORT.md）
pause
