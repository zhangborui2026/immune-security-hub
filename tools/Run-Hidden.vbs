' Aegis-Immune：无窗口运行 PowerShell 脚本（任务计划用 wscript 调起，避免闪窗）。
' 用法：wscript.exe Run-Hidden.vbs "C:\Ops\computer\X.ps1" -Arg1 -Arg2 ...
Option Explicit
Dim sh, cmd, i, args
If WScript.Arguments.Count < 1 Then WScript.Quit 2
cmd = "powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File """ & WScript.Arguments(0) & """"
args = ""
For i = 1 To WScript.Arguments.Count - 1
    args = args & " """ & WScript.Arguments(i) & """"
Next
If args <> "" Then cmd = cmd & args
Set sh = CreateObject("WScript.Shell")
sh.Run cmd, 0, False
