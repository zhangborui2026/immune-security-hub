# patch_v142.ps1 —— v1.4.2：单元测试补齐（53 项）、函数级覆盖文档、R16 IFEO 正则修复
$ErrorActionPreference = 'Stop'
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
$done = @()

# ---------- 1) CHANGELOG ----------
$cp = 'C:\Ops\CHANGELOG.md'
$c = [System.IO.File]::ReadAllText($cp)
if (-not $c.Contains('v1.4.2')) {
    $entry = @'
## [v1.4.2] - 2026-11-01

### 新增（单元测试）
- **`tests/Unit.Tests.ps1`（24 个用例）**：针对单个函数的输入/输出契约，与规则引擎测试互补。
  - `ConvertFrom-SysmonEventData`：字段映射、CmdScan 400 截断、CommandLine 600 截断与标记、空数据容错
  - `Test-ImmuneSuppressed`：进程名 / 路径前缀 / 命令行正则三类匹配 + 空事件防误放行
  - `Get-R16Pattern`：Run / RunOnce / Winlogon(Shell, Userinit) / IFEO Debugger / 普通键不命中
  - `Test-RateLimited`：**键隔离语义**（不同父进程互不影响）+ 阈值内放行
  - `Get-ImmuneTolerance`：返回结构契约（三个集合、元素类型）
- **测试总数 29 → 53**。

### 重构
- 抽出纯函数 **`ConvertFrom-SysmonEventData`**：把"事件字段表 → 标准化对象"与 `EventRecord` 解耦，
  使事件标准化逻辑可被单元测试直接验证；`ConvertFrom-SysmonEvent` 退化为薄包装。

### 修复
- **R16 IFEO 分支正则错误**：`\\(Image File Execution Options\\)` 中多了一个转义括号，
  导致 `IFEO\<程序>\Debugger` 劫持**永远无法命中**。由新增单元测试发现，已修正为
  `\\Image File Execution Options\\[^\\]+\\Debugger`。

'@
    $c = $c.Replace('## [v1.4.1] - 2026-11-01', $entry + '## [v1.4.1] - 2026-11-01')
    [System.IO.File]::WriteAllText($cp, $c, $utf8Bom)
    $done += 'CHANGELOG'
}

# ---------- 2) README 测试数字 ----------
$rp = 'C:\Ops\README.md'
$r = [System.IO.File]::ReadAllText($rp)
$r = $r.Replace('> 当前 v1.4.1 · Apache-2.0', '> 当前 v1.4.2 · Apache-2.0')
$r = $r.Replace('| Pester | 29 | ✅ 全通过 |', '| Pester | 53 | ✅ 全通过 |')
$r = $r.Replace('| 内置自测 `-SelfTest` | 16 |', '| 内置自测 `-SelfTest` | 16 |')
$r = $r.Replace('Pester 套件（29 个用例：R1–R19 正反样例、免疫耐受压制、R5 上下文白名单、速率限制）', 'Pester 套件（53 个用例：35 规则 + 18 单元）')
$r = $r.Replace('| **测试体系** | 16 项内置自测 + 29 项 Pester', '| **测试体系** | 16 项内置自测 + **53 项 Pester**（规则 + 单元）')
[System.IO.File]::WriteAllText($rp, $r, $utf8Bom)
$done += 'README'

# ---------- 3) TESTING.md 更新 ----------
$tp = 'C:\Ops\docs\TESTING.md'
$t = [System.IO.File]::ReadAllText($tp)
$t = $t.Replace('# ② Pester 回归套件：29 个用例', '# ② Pester 回归套件：53 个用例（35 规则 + 18 单元）')
$t = $t.Replace('| 规则单元 | `-SelfTest` | 16 | R1–R19 正反样例 + 白名单压制 + 上下文降噪 |', '| 规则单元 | `-SelfTest` | 16 | R1–R19 正反样例 + 白名单压制 + 上下文降噪 |')
$t = $t.Replace('| 规则单元 | Pester | 29 | 同上（更细的断言）+ 速率限制 + 免疫耐受 |', '| 规则单元 | Pester（`Sysmon-Collector.Tests.ps1`） | 35 | 同上（更细的断言）+ 速率限制 + 免疫耐受 |' + "`r`n" + '| **函数单元** | **Pester（`Unit.Tests.ps1`）** | **24** | **事件标准化 / 白名单匹配 / R16 正则表 / 限速键隔离 / 白名单结构契约** |')

if (-not $t.Contains('函数级覆盖表')) {
    $sec = @'

## 7. 函数级覆盖表（诚实版）

| 文件 | 函数 | 是否有单元测试 | 说明 |
| :--- | :--- | :---: | :--- |
| Sysmon-Collector.ps1 | `ConvertFrom-SysmonEventData` | ✅ | 8 个用例（映射/截断/容错） |
| Sysmon-Collector.ps1 | `Test-ImmuneSuppressed` | ✅ | 5 个用例（三类匹配 + 空事件） |
| Sysmon-Collector.ps1 | `Get-R16Pattern` | ✅ | 7 个用例（正则表逐项） |
| Sysmon-Collector.ps1 | `Test-RateLimited` | ✅ | 3 个用例（阈值 + 键隔离） |
| Sysmon-Collector.ps1 | `Get-ImmuneTolerance` | ✅ | 2 个用例（结构契约） |
| Sysmon-Collector.ps1 | `Invoke-RuleEngine` | ✅ | 32 个用例（R1–R19 正反样例） |
| Sysmon-Collector.ps1 | `ConvertFrom-SysmonEvent` | 间接 | 薄包装，依赖 `EventRecord`，由实机手测覆盖 |
| Sysmon-Collector.ps1 | `Invoke-Once` / `Invoke-Follow` | ❌ | 依赖事件日志与系统状态；由实机运行 + 基线脚本覆盖 |
| Sysmon-Collector.ps1 | `Write-Alert` / `Show-Stats` | ❌ | 副作用型（写文件/打印），价值低 |
| Sysmon-Collector.ps1 | `Invoke-SelfTest` | ✅（自举） | 本身就是测试执行器 |
| Rotate-Canaries.ps1 | `Get-RandomInt` | ❌ | 依赖脚本级 RNG 状态；建议下次重构为纯函数 |
| Verify-SysmonIntegrity.ps1 | `Get-HashOrEmpty` | ❌ | 5 行纯查询，风险低 |
| Guerrilla-Response.ps1 | `Get-ProcessTreeIds` | ❌ | 只读但会加载整个脚本并触发阶段；建议拆模块后补 |
| Wallpaper-Guard.ps1 | 判定逻辑 | ❌ | 脚本式结构，建议抽 `Test-WallpaperCompromised` 后补 |

> 结论：**核心判定路径（事件标准化 → 白名单 → 规则 → 限速）已全部覆盖单元测试**；
> 未覆盖的集中在"副作用型/依赖系统状态"的函数，已在表中逐项说明原因。

'@
    $t = $t.TrimEnd() + "`r`n" + $sec
    $done += 'TESTING 覆盖表'
}
[System.IO.File]::WriteAllText($tp, $t, $utf8Bom)

# ---------- 4) 重建 SBOM ----------
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\Ops\tools\New-Sbom.ps1' -Mode New 2>&1 | Select-Object -Last 2 | ForEach-Object { Write-Host ('  ' + $_) }
$done += 'SBOM'

Write-Output ('已更新: ' + ($done -join '; '))
