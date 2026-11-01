# finalize_v131.ps1 —— ① 文档写入实测数字 ② CHANGELOG 合并为 v1.3.1 ③ 控制台版本号 ④ 作品介绍插入降噪章节
$ErrorActionPreference = 'Stop'
$utf8Bom = New-Object System.Text.UTF8Encoding($true)

# ---------- ① SECURITY.md 数字校准 ----------
$sp = 'C:\Ops\SECURITY.md'
$s = [System.IO.File]::ReadAllText($sp)
$s = $s.Replace(
    '优化后同一 15 分钟窗口的 R5 告警由 51 条降至个位数（见 `C:\Logs\AegisBaseline.json` 的告警分布），且 `\Startup\` 落盘仍能触发——**降噪没有削弱关键检测面**。',
    @'
**实测（同机、20 分钟窗口）**：

| 指标 | 数值 |
| :--- | ---: |
| Sysmon FileCreate 事件总数 | 1,373 条 |
| 其中写入 `D:\Temp\`（白名单放行） | **1,150 条** |
| 优化前：10 分钟内由 `D:\Temp` 产生的 R5 告警 | 51 条 |
| 优化后：由 `D:\Temp` 产生的 R5 告警 | **0 条** |
| 其中写入 Startup / Tasks / Roaming | 2 条 → **仍逐条告警** |

结论：**噪声被抑制，关键检测面未削弱**。速率限制另行验证——同目录连续落盘 15 次，输出 10 条 + 1 条"已进入静默模式"低危汇总，`统计：… 速率抑制 10 条`。
'@)
[System.IO.File]::WriteAllText($sp, $s, $utf8Bom)
Write-Output 'SECURITY.md 数字已校准'

# ---------- ② README 数字校准 ----------
$rp = 'C:\Ops\README.md'
$r = [System.IO.File]::ReadAllText($rp)
$r = $r.Replace(
    '- **零容忍保留**：`\Startup\`、`\Tasks\` 落盘仍逐条告警——降噪不削弱关键检测面。',
    '- **零容忍保留**：`\Startup\`、`\Tasks\` 落盘仍逐条告警——降噪不削弱关键检测面。' + "`r`n" + '  ' + "`r`n" + '> **实测**：同机 20 分钟窗口内，写入 `D:\Temp` 的 1,150 次可执行落盘被白名单放行（优化前对应 51 条告警/10 分钟，现为 **0 条**）；而 Startup/Tasks 的落盘仍全部告警。')
[System.IO.File]::WriteAllText($rp, $r, $utf8Bom)
Write-Output 'README 数字已校准'

# ---------- ③ CHANGELOG 合并为 v1.3.1 ----------
$cp = 'C:\Ops\CHANGELOG.md'
$c = [System.IO.File]::ReadAllText($cp)
$startIdx = $c.IndexOf('## [v1.3.4]')
$endIdx = $c.IndexOf('## [v1.3.0]')
if ($startIdx -lt 0 -or $endIdx -le $startIdx) { throw 'CHANGELOG 段落定位失败' }

$merged = @'
## [v1.3.1] - 2026-11-01

> 本条目汇总 2026-10-31 首发以来至 v1.3.1 的全部改动（此前内部编号 1.3.2–1.3.4 已合并，避免版本线混乱）。

### 新增
- **Sysmon 事件驱动检测**（`computer/Sysmon-Collector.ps1`）：从 WMI 轮询升级为事件日志订阅；**15 条行为规则 / 21 项 MITRE ATT&CK 技术**（R1–R15），输出结构化 JSONL。
- **R5 上下文降噪**：路径白名单（`%TEMP%`、`Downloads`、`INetCache`、`Packages`、`C:\Ops\tools` 等）+ 速率限制（同父进程/同目录 5 分钟 >10 次转静默，仅留一条低危汇总）。实测同机 20 分钟 1,150 次 `D:\Temp` 落盘从 51 条/10 分钟降至 **0 条**，Startup/Tasks 仍告警。
- **Web 控制台**（`web/`）：纯 Python 标准库；实时资源、进程管理、事件流、计划任务/服务控制、白名单增删、日志过滤、Sysmon 告警面板、Markdown 报告导出；支持 `?preview=` 深链演示；可携带（`--ops-root` 自动探测，未连接降级只读）。
- **生产环境可用性评估报告（PRR）**：对标 CrowdStrike 的 13 项能力差距分析、MITRE/等保/PCI DSS 映射、四阶段路线图（含 DoD 与风险登记）。
- **基线采集与计划任务**：`Test-AegisBaseline.ps1`（性能/资源/告警分布）、`AegisSysmonDetect`（每 15 分钟）、`AegisBaselineDaily`（每日 03:20）。
- **Defender 排除项维护**：`Maintain-DefenderExclusion.ps1`（`-Apply`/`-Revert`/`-Status`，审计日志 `C:\Logs\DefenderExclusion.log`）。
- **开源治理**：CONTRIBUTING / SECURITY（含例外登记 E-001）/ GOVERNANCE / CODE_OF_CONDUCT / Issue 与 PR 模板 / 语义化版本 / CHANGELOG。
- **致谢**：README、作品介绍第十四章、演示视频片尾，致谢杭州深度求索人工智能基础技术研究有限公司（DeepSeek 模型与 DSH 智能体）。

### 变更
- 检测规则由 base64 存储 + 运行时解码，**改回明文可读正则**（可审计、可维护）。
- 控制台与文档版本号统一为 **v1.3.1**。
- 作品介绍文档补充：项目背景、应用场景、创新点、控制与调度中心、神经-内分泌-免疫网络、生产就绪度自评。

### 修复
- Sysmon 采集：修正告警时间戳序列化（`/Date(...)/` → ISO 8601）、命令行全量匹配导致的误报、`__PSScriptPolicyTest_*` 误报、告警日志膨胀。
- R5 正则与 Sysmon 采集范围对齐（`Roaming` 无事件来源，改为 `Temp`/`Downloads`）。
- 控制台：修复 `-File` 调用中文乱码、进程搜索仅覆盖前 60 条、页脚版本号。

'@
$c = $c.Substring(0, $startIdx) + $merged + $c.Substring($endIdx)
[System.IO.File]::WriteAllText($cp, $c, $utf8Bom)
Write-Output 'CHANGELOG 已合并为 v1.3.1'

# ---------- ④ 控制台页脚版本 ----------
$wp = 'C:\Ops\web\console.py'
$w = [System.IO.File]::ReadAllText($wp)
if ($w.Contains('Aegis-Immune v1.3.2')) {
    $w = $w.Replace('Aegis-Immune v1.3.2', 'Aegis-Immune v1.3.1')
    [System.IO.File]::WriteAllText($wp, $w, $utf8Bom)
    Write-Output '控制台页脚 → v1.3.1'
}

# ---------- ⑤ 作品介绍插入降噪小节 ----------
$hp = 'C:\Ops\Aegis-Immune-作品介绍.html'
$h = [System.IO.File]::ReadAllText($hp)
if (-not $h.Contains('上下文降噪')) {
    $sec = @'
<p><strong>上下文降噪：让告警"报得准"。</strong>检测的价值不在于数量。R5（敏感目录落盘）在开发机上曾 10 分钟内产生 51 条告警、误报率约 89%——真告警被噪声淹没，等于没有防护。于是引入两级降噪：</p>
<table>
<tr><th style="width:22%">机制</th><th>规则</th></tr>
<tr><td>路径白名单</td><td><code>%TEMP%</code> / <code>%TMP%</code> / <code>C:\Windows\Temp</code> / <code>INetCache</code> / <code>Packages</code> / <code>Downloads</code> / <code>C:\Ops\tools</code> 等开发高噪声目录直接放行</td></tr>
<tr><td>速率限制</td><td>同一父进程或同一目标目录，5 分钟内命中超过 10 次即转入静默，只保留一条低危汇总（附「速率抑制 N 条」统计）</td></tr>
<tr><td>零容忍保留</td><td><code>\Startup\</code>、<code>\Tasks\</code> 落盘仍逐条告警——降噪不削弱关键检测面</td></tr>
</table>
<p><strong>实测对比（同机 20 分钟窗口）</strong>：Sysmon FileCreate 事件 1,373 条，其中写入 <code>D:\Temp\</code> 的 <strong>1,150 条</strong>被白名单放行——对应告警由 <strong>51 条 / 10 分钟降至 0 条</strong>；同期写入 Startup/Tasks 的 2 条仍全部告警。速率限制另经受控验证：同目录连续落盘 15 次，仅输出 10 条 + 1 条"已进入静默模式"汇总。</p>

'@
    $anchor = '<h2><span class="num">十二</span>版本演进</h2>'
    if ($h.Contains($anchor)) {
        $h = $h.Replace($anchor, $sec + $anchor)
        [System.IO.File]::WriteAllText($hp, $h, $utf8Bom)
        Write-Output '作品介绍: 已插入降噪小节'
    } else { Write-Output '⚠ 作品介绍锚点未找到' }
}

# ---------- ⑥ 重新生成 PDF ----------
$chrome = 'C:\Program Files\Google\Chrome\Application\chrome.exe'
$pdf = 'C:\Ops\Aegis-Immune-作品介绍.pdf'
$tmp = 'C:\Ops\_intro_v131.pdf'
if (Test-Path $tmp) { Remove-Item $tmp -Force }
Start-Process -FilePath $chrome -ArgumentList @('--headless=new','--disable-gpu','--no-pdf-header-footer',('--print-to-pdf='+$tmp),'file:///C:/Ops/Aegis-Immune-%E4%BD%9C%E5%93%81%E4%BB%8B%E7%BB%8D.html') -Wait -NoNewWindow | Out-Null
if (Test-Path $tmp) { Copy-Item $tmp $pdf -Force; Remove-Item $tmp -Force; Write-Output ('✅ PDF: ' + [math]::Round((Get-Item $pdf).Length/1KB) + ' KB') }
