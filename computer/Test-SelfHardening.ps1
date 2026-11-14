#Requires -Version 5.1
<#
.SYNOPSIS
    本机安全基线自检（只读）：把渗透测试报告里的高/中危项转成可重复执行的检查点。
.DESCRIPTION
    只读检查，不修改任何系统配置。输出结构化结果（JSON）与人类可读表格。
    检查项：
      1. UAC 是否启用（EnableLUA / ConsentPromptBehaviorAdmin / PromptOnSecureDesktop）
      2. C:\Ops 是否被 Everyone/Authenticated Users 可写（应为仅管理员可写）
      3. SMB 服务端/客户端是否强制签名；SMB1 是否关闭；NTLM 限制
      4. Defender 排除项是否包含宽目录（C:\Ops、G:\ 等）
      5. 关键服务二进制是否可被普通用户改写（AweSun、nssm 等）
      6. Print Spooler 是否运行；是否存在已安装打印机
      7. 是否只有单一管理员账户；账户锁定策略
      8. BitLocker 系统盘是否加密
    退出码：0 = 无 FAIL；1 = 有 FAIL（便于 CI/计划任务告警）。
.PARAMETER OpsRoot
    Aegis-Immune 根目录（默认 C:\Ops）。
.PARAMETER OutFile
    JSON 输出路径（默认 C:\Logs\SelfHardening-<日期>.json）。
.PARAMETER Quiet
    只输出一行摘要。
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File computer\Test-SelfHardening.ps1
#>
[CmdletBinding()]
param(
    [string]$OpsRoot = 'C:\Ops',
    [string]$OutFile = '',
    [switch]$Quiet
)

$ErrorActionPreference = 'Continue'
if (-not $OutFile) {
    $dir = 'C:\Logs'
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $OutFile = Join-Path $dir ('SelfHardening-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.json')
}

$checks = @()

function Add-Check {
    param([string]$Id, [string]$Title, [string]$Level, [bool]$Pass, [string]$Detail, [string]$Fix, [switch]$Warning)
    if ($Warning) { $Pass = $true }
    $script:checks += [pscustomobject]@{
        id = $Id; title = $Title; level = $Level
        pass = $Pass; warning = [bool]$Warning; detail = $Detail; fix = $Fix
    }
}

# ---------- 1) UAC ----------
$uac = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue
$enableLua = [int]($uac.EnableLUA)
$consent = [int]($uac.ConsentPromptBehaviorAdmin)
$secure = [int]($uac.PromptOnSecureDesktop)
$uacOk = ($enableLua -eq 1) -and ($consent -in 2, 4, 5) -and ($secure -eq 1)
Add-Check 'UAC' 'UAC 已启用（管理员边界存在）' 'high' $uacOk `
    ('EnableLUA={0}, ConsentPromptBehaviorAdmin={1}, PromptOnSecureDesktop={2}' -f $enableLua, $consent, $secure) `
    'EnableLUA=1, ConsentPromptBehaviorAdmin=2/4/5, PromptOnSecureDesktop=1（需注销/重启生效）'

# ---------- 2) OpsRoot ACL ----------
$opsWritable = $false
$opsDetail = '目录不存在'
$aclDetail = @()
if (Test-Path -LiteralPath $OpsRoot) {
    $acl = Get-Acl -LiteralPath $OpsRoot
    foreach ($ace in $acl.Access) {
        $who = $ace.IdentityReference.Value
        $rights = [string]$ace.FileSystemRights
        $aclDetail += ($who + ':' + $rights)
        if ($ace.AccessControlType -eq 'Allow' -and $rights -match 'Write|Modify|FullControl') {
            if ($who -match 'Everyone|Authenticated Users|Users$|INTERACTIVE') { $opsWritable = $true }
        }
    }
    $opsDetail = if ($opsWritable) { '存在普通用户/Everyone 可写 ACE' } else { '仅管理员/SYSTEM 可写' }
}
Add-Check 'OPS_ACL' ($OpsRoot + ' 仅管理员可写') 'high' (-not $opsWritable) `
    ($opsDetail + ' [' + (($aclDetail | Select-Object -First 6) -join '; ') + ']') `
    ('icacls ' + $OpsRoot + ' /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)RX" /T')

# ---------- 3) SMB ----------
$smb = Get-SmbServerConfiguration -ErrorAction SilentlyContinue
$smbClient = Get-SmbClientConfiguration -ErrorAction SilentlyContinue
$smbSign = ($smb.RequireSecuritySignature -eq $true) -and ($smbClient.RequireSecuritySignature -eq $true)
$smb1 = ($smb.EnableSMB1Protocol -eq $false)
$ntlmRestrict = [int]((Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Name RestrictSendingNTLMTraffic -ErrorAction SilentlyContinue).RestrictSendingNTLMTraffic)
$smbOk = $smbSign -and $smb1
Add-Check 'SMB_SIGN' 'SMB 强制签名（服务端+客户端）' 'high' $smbSign `
    ('Server.Require={0}, Client.Require={1}' -f $smb.RequireSecuritySignature, $smbClient.RequireSecuritySignature) `
    'Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force; Set-SmbClientConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force'
Add-Check 'SMB1' 'SMBv1 已关闭' 'high' $smb1 ('EnableSMB1Protocol={0}' -f $smb.EnableSMB1Protocol) `
    'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart'
Add-Check 'NTLM' 'NTLM 出站限制（建议 2 = 仅 NTLMv2）' 'medium' ($ntlmRestrict -ge 1) `
    ('RestrictSendingNTLMTraffic={0}' -f $ntlmRestrict) `
    '注册表 LanmanServer\Parameters RestrictSendingNTLMTraffic=1/2（Win11 无该 cmdlet 参数；2=仅 NTLMv2）'

# ---------- 4) Defender 排除 ----------
$pref = Get-MpPreference -ErrorAction SilentlyContinue
$exPaths = @($pref.ExclusionPath | Where-Object { $_ })
$broadEx = @($exPaths | Where-Object { $_ -match '^[A-Za-z]:\\?$' -or $_ -match '^[A-Za-z]:\\[^\\]+\\?$' })
Add-Check 'DEFENDER_EXCL' 'Defender 排除项不含整盘/宽目录' 'high' ($broadEx.Count -eq 0) `
    ('排除: ' + (($exPaths) -join ' ; ')) `
    'Remove-MpPreference -ExclusionPath <宽目录>；保留最小必要（如 C:\Ops 需权衡 AMSI 误报）'

# ---------- 5) 服务二进制可写 ----------
$writableSvcs = @()
foreach ($svc in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
    $p = [string]$svc.PathName
    if (-not $p) { continue }
    $exe = $p.Trim('"')
    if ($exe -match '^"([^"]+)"') { $exe = $Matches[1] }
    elseif ($exe -match '^(\S+\.exe)') { $exe = $Matches[1] }
    else { continue }
    if (-not (Test-Path -LiteralPath $exe)) { continue }
    $dacl = Get-Acl -LiteralPath $exe -ErrorAction SilentlyContinue
    if (-not $dacl) { continue }
    foreach ($ace in $dacl.Access) {
        if ($ace.AccessControlType -eq 'Allow' -and ([string]$ace.FileSystemRights) -match 'Write|Modify|FullControl') {
            if ($ace.IdentityReference.Value -match 'Everyone|Authenticated Users|BUILTIN\\Users$|INTERACTIVE') {
                $writableSvcs += ($svc.Name + ' -> ' + $exe)
                break
            }
        }
    }
}
Add-Check 'SVC_BIN' '服务二进制不可被普通用户改写' 'high' ($writableSvcs.Count -eq 0) `
    ($(if ($writableSvcs.Count) { ($writableSvcs -join '; ') } else { '全部仅管理员/SYSTEM 可写' })) `
    'icacls <exe> /inheritance:r /grant:r "SYSTEM:F" "Administrators:F" "Users:RX"'

# ---------- 6) Print Spooler ----------
$spooler = Get-Service Spooler -ErrorAction SilentlyContinue
$printers = @(Get-Printer -ErrorAction SilentlyContinue)
$spoolerOk = (-not $spooler) -or ($spooler.Status -ne 'Running') -or ($printers.Count -gt 0)
Add-Check 'SPOOLER' 'Print Spooler 运行但无打印机（建议禁用）' 'medium' $spoolerOk `
    ('Spooler={0}, 打印机数={1}' -f $spooler.Status, $printers.Count) `
    'Stop-Service Spooler; Set-Service Spooler -StartupType Disabled（需要打印时再开）'

# ---------- 7) 管理员账户与锁定策略 ----------
$admins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue)
$enabledAdmins = @($admins | Where-Object { $_.Name -notmatch 'Administrator$' })
$netAccounts = (net accounts 2>&1) -join "`n"
$lockout = if ($netAccounts -match 'Lockout threshold:\s+(\S+)') { $Matches[1] } else { '?' }
Add-Check 'ADMIN_ACCOUNTS' '管理员账户数量与锁定策略' 'medium' ($lockout -ne 'Never' -and $enabledAdmins.Count -le 2) `
    ('管理员组: ' + (($admins | ForEach-Object { $_.Name }) -join ', ') + '; 锁定阈值=' + $lockout) `
    'net accounts /lockoutthreshold:10 /lockoutduration:15 /lockoutwindow:15；减少管理员账户'

# ---------- 8) BitLocker ----------
$bl = Get-BitLockerVolume -MountPoint 'C:' -ErrorAction SilentlyContinue
$blProt = if ($bl) { [string]$bl.ProtectionStatus } else { 'Unknown' }
$blWarning = $true
$blDetail = if (-not $bl) {
    'C: ProtectionStatus=Unknown（无法判断：Get-BitLockerVolume 不可用）→ WARNING，不计入 FAIL'
} elseif ($blProt -eq 'On') {
    'C: ProtectionStatus=On'
} else {
    ('C: ProtectionStatus=' + $blProt + '（未启用；按用户决定记录为 WARNING，不计入 FAIL）')
}
Add-Check 'BITLOCKER' '系统盘 BitLocker 已加密' 'medium' ($blProt -eq 'On') $blDetail `
    'Enable-BitLocker -MountPoint C: -EncryptionMethod XtsAes256 -UsedSpaceOnly（需 TPM/恢复密钥，谨慎）' -Warning:$blWarning

# ---------- 输出 ----------
$result = [pscustomobject]@{
    time = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssK')
    host = $env:COMPUTERNAME
    opsRoot = $OpsRoot
    checks = $checks
    fail = @($checks | Where-Object { (-not $_.pass) -and (-not $_.warning) }).Count
    pass = @($checks | Where-Object { $_.pass }).Count
    warnings = @($checks | Where-Object { $_.warning }).Count
    verdict = if (@($checks | Where-Object { (-not $_.pass) -and (-not $_.warning) }).Count -eq 0) { 'PASS' } else { 'FAIL' }
}
$json = $result | ConvertTo-Json -Depth 5
[System.IO.File]::WriteAllText($OutFile, $json, (New-Object System.Text.UTF8Encoding($false)))

if ($Quiet) {
    Write-Host ('基线自检: ' + $result.verdict + '（通过 ' + $result.pass + ' / 失败 ' + $result.fail + ' / 警告 ' + $result.warnings + '）→ ' + $OutFile)
} else {
    Write-Host '=== 本机安全基线自检 ===' -ForegroundColor Cyan
    foreach ($c in $checks) {
        if ($c.warning) { $color = 'Yellow'; $mark = 'WARN' }
        elseif ($c.pass) { $color = 'Green'; $mark = 'PASS' }
        else { $color = 'Red'; $mark = 'FAIL' }
        Write-Host ('  [{0}] {1,-12} {2}' -f $mark, $c.id, $c.title) -ForegroundColor $color
        if (-not $c.pass) {
            Write-Host ('        现状: ' + $c.detail) -ForegroundColor DarkGray
            Write-Host ('        修复: ' + $c.fix) -ForegroundColor Yellow
        }
    }
    Write-Host ''
    Write-Host ('结论: ' + $result.verdict + '（通过 {0} / 失败 {1} / 警告 {2}）  报告: {3}' -f $result.pass, $result.fail, $result.warnings, $OutFile) `
        -ForegroundColor $(if ($result.fail -eq 0) { 'Green' } else { 'Red' })
}
exit $(if ($result.fail -eq 0) { 0 } else { 1 })
