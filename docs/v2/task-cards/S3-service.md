# 任务卡 S3 · 服务化 + 自愈 + 安装/卸载

## 你的唯一产出

`AegisEngine.exe` 能作为 Windows 服务安装、开机自启、崩溃 30 秒内自恢复、可干净卸载，
且**无人登录（Session 0）时仍产生告警**。

---

## 环境事实（不用调研）

| 项 | 值 |
|---|---|
| 工作副本 | `C:\Ops-wt\S3`（分支 `v2-S3-service`） |
| 分支基线 | **必须从 `v2-S2-rules` 合入后的最新 `v2` 派生**（依赖 S1 采集层 + S2 规则层） |
| Python | `C:\Tools\Miniconda3\python.exe` — **禁止裸调 `python`** |
| git | `C:\Tools\Git\cmd\git.exe` |
| PowerShell | `powershell.exe`（5.1，没有 pwsh 7） |
| 权限 | **已是 Administrator**，直接 `sc.exe create` 可用，无需提权申请 |
| Sysmon | `Sysmon64` Running，配置在 `tools/sysmon/aegis-sysmon.xml` |
| 参考实现 | `computer/Guardian.ps1`、`Install-Aegis.ps1`、`computer/Uninstall-Aegis.ps1` |

## 允许修改

`service/`（新建）、`installer/`（新建）、`tools/verify-elevated.ps1`

## 禁止修改

检测规则、任何 `.ps1`（保留作基准）、`collector/`、`core/rules_win.py`、`web/console.py`、`docs/v2/baseline/`。

## 任务

1. **服务注册**：首选 `pywin32` 的 `win32serviceutil`（`& 'C:\Tools\Miniconda3\python.exe' -m pip install pywin32`）。
   过渡方案可用 NSSM（注意携带 license，且第三方 exe 会进杀软视野）——**首选 pywin32**。
   - `SERVICE_START_NAME` = `LocalSystem`，`START_TYPE` = `AUTO_START`
   - SCM 恢复策略：崩溃后自动重启（失败重启间隔 ≤ 30 s）
2. **自愈迁移**（对标 `computer/Guardian.ps1`，注意其中第 175-190 行原为 `nssm install` + `Start-Service`）：
   - 服务被停 → 拉起
   - 配置被改 → 按基线回滚
   - Sysmon 配置异常 → 重装配置
3. **安装验收迁移**：`Install-Aegis.ps1` 的 **8 项验收**改为 Python 实现。
4. **卸载流程**：`sc stop` → `sc delete` → `sysmon64 -u` → 清计划任务（如有残留）→ 删残留目录。

## 硬性设计约束（写进注释，不接受再讨论）

1. **引擎不能是 Electron 的子进程。** UI 关闭后防护必须继续；用户未登录时防护必须工作。
2. **UI 不继承引擎权限。** Electron 以普通用户运行，通过 Token 访问接口。
3. **权限只在安装时申请一次。** 不允许每次启动弹 UAC，**不允许用计划任务「最高权限」绕过**。

## 验收（已是管理员，直接跑）

```powershell
sc.exe query AegisEngine      # 期望 STATE: RUNNING
sc.exe qc AegisEngine         # 期望 START_TYPE: AUTO_START, SERVICE_START_NAME: LocalSystem
Stop-Process -Name AegisEngine -Force; Start-Sleep 35; sc.exe query AegisEngine   # 期望自行恢复 RUNNING
```
- **锁屏/无人登录状态下仍产生告警**：用计划任务触发一个 R2 事件验证。
- **关闭 Electron 窗口后，告警继续写入**（若 S5 尚未就绪，可用直接调 API 代替并注明）。
- 卸载后三项检查干净：
```powershell
sc.exe query AegisEngine                                   # 应报 1060（服务不存在）
schtasks /query /fo LIST | Select-String -Pattern "Aegis"   # 应为空
& "$env:ProgramFiles\Sysmon\sysmon64.exe" -c                # 应报未安装
```

## 附：一次提权跑完全部检查

按任务书附录 B 建 `tools/verify-elevated.ps1`（顶部 `param([switch]$RunTests)`），
输出 JSON 到 `docs/v2/verify-elevated.json`。本机已是管理员，**一次跑完，不要反复弹 UAC**。

## 卡住时

输出 `BLOCKED` + 阻塞点 + 3 个备选方案。
**不要用计划任务绕过权限**；**不要为了让服务起来而放宽检测**。
