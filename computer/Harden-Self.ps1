#Requires -Version 5.1
<#
.SYNOPSIS
    本机安全基线加固（默认预览，-Apply 才执行）：按渗透测试报告的高危项逐条修复。
.DESCRIPTION
    与 Test-SelfHardening.ps1 配套。默认只打印将执行的命令（干跑）；
    加 -Apply 才真正修改。每个动作都先备份（ACL / 注册表 / 当前配置）到 C:\Logs\SelfHarden-<时间>\。

    可单独选择动作（不选默认全部适用项）：
      -OpsAcl            C:\Ops 收紧为「仅管理员/SYSTEM 可写，Users 只读执行」
      -SmbSigning        启用 SMB 服务端/客户端强制签名
      -NtlmRestrict      NTLM 出站限制为 1（拒绝 LM/NTLMv1，允许 NTLMv2）
      -DefenderExclusions 移除整盘级 Defender 排除（如 G:\）
      -ServiceBinaryAcl  服务二进制收紧 ACL（AweSun / Redis / Baidu / SysCleanPro / Tomcat / nssm）
      -EnableUAC         启用 UAC（需注销/重启生效；默认不选）
      -LockoutPolicy     设置账户锁定策略（10 次 / 15 分钟；默认不选）
.PARAMETER Apply
    真正执行（默认只预览）。
.PARAMETER OpsRoot
    Aegis-Immune 根目录。
.EXAMPLE
    # 预览
    powershell -ExecutionPolicy Bypass -File computer\Harden-Self.ps1 -OpsAcl -SmbSigning -DefenderExclusions
    # 执行
    powershell -ExecutionPolicy Bypass -File computer\Harden-Self.ps1 -OpsAcl -SmbSigning -DefenderExclusions -ServiceBinaryAcl -NtlmRestrict -Apply
#>
[CmdletBinding()]
param(
    [switch]$OpsAcl,
    [switch]$SmbSigning,
    [switch]$NtlmRestrict,
    [switch]$DefenderExclusions,
    [switch]$ServiceBinaryAcl,
    [switch]$EnableUAC,
    [switch]$LockoutPolicy,
    [switch]$Apply,
    [string]$OpsRoot = 'C:\Ops'
)

$ErrorActionPreference = 'Continue'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backupDir = Join-Path 'C:\Logs' ('SelfHarden-' + $stamp)
New-Item -ItemType Directory -Path $backupDir -Force | Out-Null

$selected = @($OpsAcl, $SmbSigning, $NtlmRestrict, $DefenderExclusions, $ServiceBinaryAcl, $EnableUAC, $LockoutPolicy | Where-Object { $_ })
if ($selected.Count -eq 0) {
    # 未指定 → 默认选择安全的五项
    $OpsAcl = $true; $SmbSigning = $true; $NtlmRestrict = $true
    $DefenderExclusions = $true; $ServiceBinaryAcl = $true
}

$mode = if ($Apply) { 'APPLY' } else { 'DRY-RUN' }
Write-Host ("=== 本机安全基线加固（{0}）备份目录: {1} ===" -f $mode, $backupDir) -ForegroundColor Cyan

function Invoke-Step {
    param([string]$Name, [scriptblock]$Preview, [scriptblock]$Action)
    Write-Host ''
    Write-Host ('▶ ' + $Name) -ForegroundColor Yellow
    & $Preview
    if (-not $Apply) { Write-Host '  （预览，不执行）' -ForegroundColor DarkGray; return }
    try {
        & $Action
        Write-Host '  ✅ 已执行' -ForegroundColor Green
    } catch {
        Write-Host ('  ❌ 失败: ' + $_.Exception.Message) -ForegroundColor Red
    }
}

function Save-Text([string]$Name, [string]$Content) {
    [System.IO.File]::WriteAllText((Join-Path $backupDir $Name), $Content, (New-Object System.Text.UTF8Encoding($false)))
}

# ---------- 1) C:\Ops ACL ----------
if ($OpsAcl) {
    Invoke-Step 'C:\Ops ACL 收紧（仅管理员/SYSTEM 可写，Users 只读执行）' {
        $acl = Get-Acl -LiteralPath $OpsRoot
        $writable = @($acl.Access | Where-Object {
            $_.AccessControlType -eq 'Allow' -and ([string]$_.FileSystemRights) -match 'Write|Modify|FullControl' -and
            $_.IdentityReference.Value -match 'Everyone|Authenticated Users|BUILTIN\\Users$|INTERACTIVE'
        })
        Write-Host ('  当前: ' + (($acl.Access | ForEach-Object { $_.IdentityReference.Value + ':' + $_.FileSystemRights }) -join '; '))
        if ($writable.Count -eq 0) { Write-Host '  已是目标状态（无需修改）' -ForegroundColor Green }
        else {
            Write-Host '  将执行: icacls C:\Ops /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)RX"'
            Write-Host '          然后 icacls C:\Ops\* /reset /T（只重置子项；根自身保持显式 ACL）'
        }
    } {
        Save-Text 'ops-acl-before.txt' ((Get-Acl -LiteralPath $OpsRoot).Sddl)
        # 正确顺序：先在根目录设"带继承标志"的 ACE，再 /reset /T 让子项继承
        $r1 = & icacls.exe $OpsRoot /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' 'Users:(OI)(CI)RX' 2>&1
        Save-Text 'ops-acl-step1.txt' (($r1 | Out-String))
        # 只 reset 子项：若连根一起 reset，根会继承 C:\ 的宽松 ACL（实测曾把 Everyone 带回来）
        $r2 = & icacls.exe (Join-Path $OpsRoot '*') /reset /T /C 2>&1
        Save-Text 'ops-acl-step2.txt' (($r2 | Out-String))
        Write-Host ('  step1: ' + (($r1 | Select-Object -Last 1)))
        Write-Host ('  step2: ' + (($r2 | Select-Object -Last 1)))
        # 验证：自己能读、能写；否则回滚旧 SDDL
        $okRead = $true
        try { $s = [System.IO.File]::OpenRead((Join-Path $OpsRoot 'README.md')); $s.Close() } catch { $okRead = $false }
        $okWrite = $true
        try {
            $tmp = Join-Path $OpsRoot ('_harden_check_' + (Get-Date -Format 'HHmmss') + '.tmp')
            [System.IO.File]::WriteAllText($tmp, 'x'); Remove-Item $tmp -Force
        } catch { $okWrite = $false }
        if (-not ($okRead -and $okWrite)) {
            Write-Host '  ⚠ 自检失败（读=' + $okRead + ' 写=' + $okWrite + '），回滚旧 ACL' -ForegroundColor Red
            & icacls.exe $OpsRoot /inheritance:r /reset 2>&1 | Out-Null
            Write-Host '  已尝试回滚；请人工检查 C:\Ops 权限' -ForegroundColor Red
        } else {
            Write-Host '  自检通过：当前进程可读可写' -ForegroundColor Green
        }
    }
}

# ---------- 2) SMB 签名 ----------
if ($SmbSigning) {
    Invoke-Step 'SMB 服务端/客户端强制签名' {
        $s = Get-SmbServerConfiguration; $c = Get-SmbClientConfiguration
        Write-Host ('  当前: Server.Require={0}, Client.Require={1}' -f $s.RequireSecuritySignature, $c.RequireSecuritySignature)
        Write-Host '  将执行: Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force'
        Write-Host '          Set-SmbClientConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force'
    } {
        $s = Get-SmbServerConfiguration; $c = Get-SmbClientConfiguration
        Save-Text 'smb-before.json' (([pscustomobject]@{ server = $s | Select-Object RequireSecuritySignature, EnableSecuritySignature; client = $c | Select-Object RequireSecuritySignature, EnableSecuritySignature } | ConvertTo-Json -Depth 3))
        Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force | Out-Null
        Set-SmbClientConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force | Out-Null
        $s2 = Get-SmbServerConfiguration; $c2 = Get-SmbClientConfiguration
        Write-Host ('  现在: Server.Require={0}, Client.Require={1}' -f $s2.RequireSecuritySignature, $c2.RequireSecuritySignature)
    }
}

# ---------- 3) NTLM 限制 ----------
if ($NtlmRestrict) {
    Invoke-Step 'NTLM 出站限制 = 1（拒绝 LM/NTLMv1）' {
        $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
        $cur = (Get-ItemProperty -Path $p -Name RestrictSendingNTLMTraffic -ErrorAction SilentlyContinue).RestrictSendingNTLMTraffic
        Write-Host ('  当前: RestrictSendingNTLMTraffic={0}' -f $cur)
        Write-Host '  将执行: 注册表 LanmanServer\Parameters RestrictSendingNTLMTraffic=1（Win11 无该 cmdlet 参数）'
    } {
        $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
        & reg.exe export 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' (Join-Path $backupDir 'lanmanserver-before.reg') /y 2>&1 | Out-Null
        Set-ItemProperty -Path $p -Name RestrictSendingNTLMTraffic -Value 1 -Type DWord -Force
        Write-Host ('  现在: RestrictSendingNTLMTraffic=' + (Get-ItemProperty -Path $p -Name RestrictSendingNTLMTraffic).RestrictSendingNTLMTraffic)
    }
}

# ---------- 4) Defender 排除 ----------
if ($DefenderExclusions) {
    Invoke-Step '移除整盘级 Defender 排除（保留 C:\Ops 等最小必要项）' {
        $pref = Get-MpPreference
        Write-Host ('  当前排除: ' + (($pref.ExclusionPath) -join ' ; '))
        $broad = @($pref.ExclusionPath | Where-Object { $_ -match '^[A-Za-z]:\\?$' })
        Write-Host ('  将移除: ' + (($broad) -join ' ; ') + '（无整盘排除时跳过）')
    } {
        $pref = Get-MpPreference
        Save-Text 'defender-exclusions-before.json' (($pref.ExclusionPath | ConvertTo-Json))
        foreach ($p in @($pref.ExclusionPath | Where-Object { $_ -match '^[A-Za-z]:\\?$' })) {
            Remove-MpPreference -ExclusionPath $p -ErrorAction SilentlyContinue
            Write-Host ('  已移除排除: ' + $p)
        }
        $pref2 = Get-MpPreference
        Write-Host ('  现在排除: ' + (($pref2.ExclusionPath) -join ' ; '))
    }
}

# ---------- 5) 服务二进制 ACL ----------
if ($ServiceBinaryAcl) {
    Invoke-Step '服务二进制 ACL 收紧（仅管理员/SYSTEM 可写）' {
        $list = @()
        foreach ($svc in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
            $p = [string]$svc.PathName
            if (-not $p) { continue }
            $exe = $p.Trim('"')
            if ($exe -match '^"([^"]+)"') { $exe = $Matches[1] } elseif ($exe -match '^(\S+\.exe)') { $exe = $Matches[1] } else { continue }
            if (-not (Test-Path -LiteralPath $exe)) { continue }
            $d = Get-Acl -LiteralPath $exe -ErrorAction SilentlyContinue
            if (-not $d) { continue }
            $w = @($d.Access | Where-Object { $_.AccessControlType -eq 'Allow' -and ([string]$_.FileSystemRights) -match 'Write|Modify|FullControl' -and $_.IdentityReference.Value -match 'Everyone|Authenticated Users|BUILTIN\\Users$|INTERACTIVE' })
            if ($w.Count) { $list += $exe }
        }
        $list | ForEach-Object { Write-Host ('  将收紧: ' + $_) }
    } {
        $i = 0
        foreach ($svc in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
            $p = [string]$svc.PathName
            if (-not $p) { continue }
            $exe = $p.Trim('"')
            if ($exe -match '^"([^"]+)"') { $exe = $Matches[1] } elseif ($exe -match '^(\S+\.exe)') { $exe = $Matches[1] } else { continue }
            if (-not (Test-Path -LiteralPath $exe)) { continue }
            $d = Get-Acl -LiteralPath $exe -ErrorAction SilentlyContinue
            if (-not $d) { continue }
            $w = @($d.Access | Where-Object { $_.AccessControlType -eq 'Allow' -and ([string]$_.FileSystemRights) -match 'Write|Modify|FullControl' -and $_.IdentityReference.Value -match 'Everyone|Authenticated Users|BUILTIN\\Users$|INTERACTIVE' })
            if (-not $w.Count) { continue }
            $i++
            Save-Text ('svc-bin-' + $i + '-before.txt') (($exe + "`n" + $d.Sddl))
            & icacls.exe $exe /inheritance:r /grant:r 'SYSTEM:F' 'Administrators:F' 'Users:RX' 2>&1 | Out-Null
            Write-Host ('  已收紧: ' + $exe)
        }
    }
}

# ---------- 6) UAC（默认不选，需注销） ----------
if ($EnableUAC) {
    Invoke-Step '启用 UAC（需注销/重启生效）' {
        $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        $v = Get-ItemProperty $k
        Write-Host ('  当前: EnableLUA={0}, ConsentPromptBehaviorAdmin={1}, PromptOnSecureDesktop={2}' -f $v.EnableLUA, $v.ConsentPromptBehaviorAdmin, $v.PromptOnSecureDesktop)
        Write-Host '  将执行: EnableLUA=1, ConsentPromptBehaviorAdmin=5, PromptOnSecureDesktop=1, FilterAdministratorToken=1'
    } {
        & reg.exe export 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' (Join-Path $backupDir 'uac-before.reg') /y 2>&1 | Out-Null
        Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -Value 1
        Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name ConsentPromptBehaviorAdmin -Value 5
        Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name PromptOnSecureDesktop -Value 1
        Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name FilterAdministratorToken -Value 1
        Write-Host '  已写入；需注销/重启生效'
    }
}

# ---------- 7) 账户锁定策略（默认不选） ----------
if ($LockoutPolicy) {
    Invoke-Step '账户锁定策略（10 次 / 15 分钟）' {
        Write-Host '  将执行: net accounts /lockoutthreshold:10 /lockoutduration:15 /lockoutwindow:15'
    } {
        Save-Text 'net-accounts-before.txt' ((net accounts 2>&1 | Out-String))
        & net.exe accounts /lockoutthreshold:10 /lockoutduration:15 /lockoutwindow:15 2>&1 | Out-Null
        Write-Host ((net accounts 2>&1 | Select-Object -First 6) -join ' ')
    }
}

Write-Host ''
Write-Host ('=== 完成（{0}）备份: {1} ===' -f $mode, $backupDir) -ForegroundColor Cyan
if (-not $Apply) {
    Write-Host '以上均为预览。确认后加 -Apply 执行。' -ForegroundColor Yellow
}
