# [实战锤炼] R16 规则真实拦截 IFEO 劫持 & 修复两个隐形工程 Bug

> **v1.4.4 · 2026-11-01**
>
> 本项目不仅通过了 **62 项自动化测试**，更经历了一次**真实的 IFEO 后门注入测试**，
> 成功实现了 **EDR 级的捕获与回滚**。

---

## 一、实弹测试：一次真实的 IFEO 后门注入

作者在本机真实执行了 ATT&CK **T1547.001** 的教科书手法——把 `sethc.exe`（粘滞键）的调试器指向 `cmd.exe`：

```bat
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe" ^
        /v Debugger /d "C:\Windows\System32\cmd.exe" /f
```

效果：在登录界面连按 5 次 Shift，即可弹出 SYSTEM 权限的命令行——攻击者最常用的"留后门"路径之一。

**结果是两层独立防御先后生效：**

| 层级 | 结果 |
| :--- | :--- |
| **Windows Defender** | 弹出「发现威胁」并处置 —— 第一层防御 |
| **Sysmon** | 采集到 **EventID 13**，`TargetObject` 与 `Details` 完整 |
| **Aegis-Immune R16** | **命中 2 条 HIGH 告警**（12:06:04 / 12:06:17），落盘 `C:\Logs\Sysmon-Alerts.jsonl`，控制台可见 |

![控制台告警截图](https://gitee.com/zhangborui_2026/immune-security-hub/raw/main/docs/images/console-r16-alert.png)

> 上图为 Web 控制台「事件驱动告警」原始截图；上方四条 R2 为**修复白名单加载前**的自我噪声，恰好构成前后对照。

**处置与回滚（已执行并复核）：**

```powershell
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe"
# → ERROR: 键或值不存在（退出码 1）✅
```

- 全盘扫描 `IFEO`（含 WOW6432Node）：**设置了 `Debugger` 的项 = 0**
- `sethc.exe` 签名校验：**Valid（Microsoft Windows）**，文件未被替换

---

## 二、实弹测试揪出的两个"隐形"工程 Bug

> 这两条都不是"功能没写"，而是"写了但没生效"——比缺功能更危险。

### Bug ① Sysmon 配置漏采 IFEO → R16 的 IFEO 分支是**死代码**

| 项 | 内容 |
| :--- | :--- |
| 现象 | 规则 R16 含 IFEO 正则，但实测时**一条告警都没有** |
| 根因 | Sysmon 配置的 `RegistryEvent` 只 `include` 了 `\CurrentVersion\Run`，**未采集 `Image File Execution Options`** → 事件根本没进日志，规则无从匹配 |
| 修复 | 补齐采集项：`Image File Execution Options` 与 `\Winlogon\`；热应用配置（`Configuration updated.`） |
| 验证 | 复测：Sysmon 采到 EventID 13，R16 命中 2 条 HIGH 告警 |

### Bug ② 免疫白名单**从未生效**：把"函数库"当"脚本"调用

| 项 | 内容 |
| :--- | :--- |
| 现象 | 检测时 `白名单压制 0 条`，而自己的计划任务持续触发 R2 告警 |
| 根因 | `Load-Immunity.ps1` 是**函数库**（只定义 `Get-ImmunityTolerance` 等函数，不返回值）；检测器却用 `& $loader` 直接调用，拿到 `$null` → 白名单恒为空 |
| 修复 | 改为 **dot-source + `Get-ImmunityTolerance`**，正确取回扁平化白名单 |
| 验证 | 白名单加载 **45 个进程 / 19 条路径 / 22 条命令行模式**；单次检测压制 **1,505 条**自我噪声，**0 误报** |

![噪声清零截图](https://gitee.com/zhangborui_2026/immune-security-hub/raw/main/docs/images/console-noise-zero.png)

---

## 三、这次实弹测试证明了什么

| 维度 | 证据 |
| :--- | :--- |
| **检测有效性** | 真实攻击手法 → 真实告警（不是构造的样例数据） |
| **防御纵深** | Defender + Aegis 双独立取证，互为印证 |
| **可回滚** | `reg query` 退出码 1、全盘 IFEO 扫描 0 残留、`sethc.exe` 签名有效 |
| **工程可信** | 62 项自动化测试全绿；两个"隐形 bug"由实测发现并修复 |
| **诚实记录** | 缺陷、修复过程、验证方法全部公开在 `CHANGELOG.md` 与 `docs/TESTING.md` |

---

## 四、本版变更

### 修复
- Sysmon 配置新增 `Image File Execution Options`、`\Winlogon\` 注册表采集项
- 免疫白名单加载方式修正（dot-source + `Get-ImmunityTolerance`），白名单首次真正生效
- README 头部排版修复（历史遗留的重复版本行，共 30 处）

### 文档与媒体
- 作品介绍 PDF：第十一章新增实弹测试证据（两张截图）
- 答辩 PPT：**16 页**，新增第 11 页「实测：我自己执行了一次 IFEO 劫持」
- 演示视频 **v10（5 分 09 秒）**：新增实弹测试场景
- README：新增「实测证据」章节与两张截图

### 测试
| 套件 | 结果 |
| :--- | :--- |
| 内置自测 | 16 / 16 |
| Pester | **62 / 62** |
| 本地 CI | 5 / 5 |
| SBOM | 128 文件哈希锁定 |

---

**许可**：Apache-2.0 · **平台**：Windows 10/11 + 阿里云 ECS
