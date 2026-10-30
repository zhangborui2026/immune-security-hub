' PopupBlocker.vbs - launch PopupBlocker.ps1 hidden (no console window)
Option Explicit
Dim WshShell, ps1, cmd
Set WshShell = CreateObject("WScript.Shell")
ps1 = "C:\Ops\computer\PopupBlocker.ps1"
cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & ps1 & """"
WshShell.Run cmd, 0, False