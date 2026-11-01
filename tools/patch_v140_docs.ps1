# patch_v140_docs.ps1 —— v1.4.0：文档与版本号更新（阶段三 M1/M2 + SBOM）
$ErrorActionPreference = 'Stop'
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
$done = @()

# ---------- 1) CHANGELOG v1.4.0 ----------
$cp = 'C:\Ops\CHANGELOG.md'
$c = [System.IO.File]::ReadAllText($cp)
if (-not $c.Contains('v1.4.0')) {
    $entry = @'
## [v1.4.0] - 2026-11-01

### 新增（阶段三 M1：注入与篡改检测）
- **Sysmon 采集扩容**：新增 `CreateRemoteThread`(ID 8)、`ProcessAccess`(ID 10，仅 lsass)、`ProcessTampering`(ID 25)，配置已热应用（`Configuration updated.`）。
- **R17 远程线程注入**（T1055.002）：来源≠目标，目标为高价值进程或来源来自临时目录即告警。
- **R18 lsass 内存访问**（T1003.001）：排除系统组件正常访问，按 `GrantedAccess` 读取权限位判定。
- **R19 进程篡改**（T1055.012）：识别影像替换 / 镂空（hempaderping）。
- 规则总数 **15 → 19**；ATT&CK 技术 **21 → 23 项**。

### 新增（阶段三 M2：内核驱动工程骨架）
- `driver/` —— minifilter（Create 前置阻断）+ 进程内核回调 + 通信端口协议 + INF + `build.ps1`。
- `docs/Stage3-Kernel-Roadmap.md` —— M0–M4 路线图、可行性评估、DoD、风险与答辩口径。
- **诚实标注**：本机无 VS/WDK/签名证书，驱动**未编译**，不计入"已实现"能力。

### 新增（供应链完整性）
- `tools/New-Sbom.ps1` —— 生成 `sbom.json`（103 个受控文件的 SHA-256 + 依赖清单）并支持 `-Mode Verify` 校验。
- 实测：**103/103 一致，0 篡改、0 缺失**。

### 修复
- **自我噪音**：`-WindowStyle Hidden -File C:\Ops\...` 自调用触发 R2，已加入免疫耐受 `cmdlinePatterns`。
- SBOM 中文路径乱码：git 输出改用 `ProcessStartInfo` + UTF-8 显式解码；JSON 读取显式 `-Encoding UTF8`。

### 测试
| 套件 | 结果 |
| :--- | :--- |
| 内置自测 `-SelfTest` | **16 / 16** |
| Pester | **29 / 29** |
| SBOM 校验 | **103 / 103** |

'@
    $c = $c.Replace('## [v1.3.7] - 2026-11-01', $entry + '## [v1.3.7] - 2026-11-01')
    [System.IO.File]::WriteAllText($cp, $c, $utf8Bom)
    $done += 'CHANGELOG v1.4.0'
}

# ---------- 2) README ----------
$rp = 'C:\Ops\README.md'
$r = [System.IO.File]::ReadAllText($rp)
$r = $r.Replace('15 条行为规则 / 21 项 ATT&CK 技术', '19 条行为规则 / 23 项 ATT&CK 技术')
$r = $r.Replace('| Pester | 23 | ✅ 全通过 |', '| Pester | 29 | ✅ 全通过 |')
$r = $r.Replace('| `-SelfTest` | 12 | ✅ 全通过 |', '| `-SelfTest` | 16 | ✅ 全通过 |')
$r = $r.Replace('R1–R16 正反样例', 'R1–R19 正反样例')
$r = $r.Replace('| ② 绕过 R1–R16 |', '| ② 绕过 R1–R19 |')

if (-not $r.Contains('内核级路线（阶段三）')) {
    $sec = @'
## 🧩 内核级路线（阶段三）

用户态体系只能"事后发现"，对手的第一选择是让检测器看不见（直接系统调用、进程镂空、关闭 ETW）。
阶段三分两步走，**只把验证过的写成"已完成"**：

| 里程碑 | 内容 | 状态 |
| :--- | :--- | :--- |
| M0 | 可行性评估（工具链/签名/虚拟化） | ✅ 完成 → 本机无 WDK、CPU 虚拟化关闭、无 EV 证书 |
| **M1** | **注入与篡改检测**：Sysmon 8/10/25 + R17–R19 | ✅ 完成，自测 16/16、Pester 29/29 |
| M2 | 驱动工程骨架（minifilter + 进程回调 + 通信协议） | 🟡 代码就绪，**未编译** |
| M3 | 编译/签名/加载验证 + Driver Verifier | ⬜ 阻塞于 WDK 与 EV 证书 |

详见 [`docs/Stage3-Kernel-Roadmap.md`](docs/Stage3-Kernel-Roadmap.md) 与 [`driver/README.md`](driver/README.md)。

## 📦 供应链完整性（SBOM）

```powershell
tools\New-Sbom.ps1 -Mode New      # 生成 sbom.json（103 文件 SHA-256 + 依赖清单）
tools\New-Sbom.ps1 -Mode Verify   # 校验：任何篡改/缺失即非零退出
```

实测结果：**103/103 一致，0 篡改、0 缺失**。零第三方运行时依赖（PowerShell 5.1 + .NET；控制台用 Python 标准库）。

'@
    $anchor = '## 🙏 致谢'
    $r = $r.Replace($anchor, $sec + $anchor)
    $done += 'README 阶段三/SBOM 章节'
}
[System.IO.File]::WriteAllText($rp, $r, $utf8Bom)

# ---------- 3) PRR 阶段状态 ----------
$pp = 'C:\Ops\Production-Readiness-Review.md'
if (Test-Path $pp) {
    $p = [System.IO.File]::ReadAllText($pp)
    if (-not $p.Contains('阶段三（进行中）')) {
        $sec = @'

## 阶段三（进行中）：内核级能力

| 里程碑 | 内容 | 状态 |
| :--- | :--- | :--- |
| M0 | 可行性评估 | ✅ 本机无 VS/WDK、`VirtualizationFirmwareEnabled=False`、无 EV 证书 |
| M1 | 注入/篡改检测（Sysmon 8/10/25 + R17–R19） | ✅ 自测 16/16、Pester 29/29、实机已采到 EventID 10 |
| M2 | 驱动工程骨架 | 🟡 源码/INF/构建脚本就绪，**未编译**（工具链缺失，`build.ps1 -Mode Check` 退出码 2） |
| M3 | 编译签名与稳定性验证 | ⬜ 阻塞：WDK 安装、EV 证书、Driver Verifier 24h、虚拟机环境 |
| M4 | 策略下发用户态侧 | ⬜ 待 M3 |

**结论**：阶段三的"可观测性"部分已完成并验证；"事前阻断"部分受限于工具链与签名外部依赖，
故本报告不将其计入生产可用能力，仅作为设计就绪度（M2）记录。

'@
        $p = $p.TrimEnd() + "`r`n" + $sec
        [System.IO.File]::WriteAllText($pp, $p, $utf8Bom)
        $done += 'PRR 阶段三'
    }
}

# ---------- 4) 文档索引 ----------
$r = [System.IO.File]::ReadAllText($rp)
if (-not $r.Contains('Stage3-Kernel-Roadmap')) {
    $old = '- [红队推演：APT 攻击面分析](./docs/Threat-Model-APT-红队推演.md)'
    $new = $old + "`r`n- [阶段三：内核级防御路线图](./docs/Stage3-Kernel-Roadmap.md)　—— M0–M4 与诚实状态" + "`r`n- [内核驱动工程骨架](./driver/README.md)　—— minifilter / 进程回调 / 通信协议（未编译）"
    if ($r.Contains($old)) { $r = $r.Replace($old, $new); [System.IO.File]::WriteAllText($rp, $r, $utf8Bom); $done += '文档索引' }
}

Write-Output ('已更新: ' + ($done -join '; '))
