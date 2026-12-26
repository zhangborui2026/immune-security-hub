# Aegis-Immune v2.0.5 发布说明（代码整合）

- 日期：2026-12-26
- 状态：**main 代码整合完成；安装器尚未生成；干净机复测尚未执行**
- 下载：v2.0.5 安装包尚不存在；v2.0.4 仍是最新已发布安装包
- 签名：v2.0.5 候选仍没有受信任代码签名证书

## 主要变化

### 检测后的用户态处置闭环

- `AegisEngine` 的 high/medium 检测告警自动送分析：已配置 provider 时调用智能体，AI 不可用或调用失败时，高等级规则与 R7 按规则降级。
- 恶意候选写入 Web/桌面的“待确认处置”面板；没有用户确认时不执行破坏性动作。
- 确认后执行进程树终止和/或文件隔离；进程执行前复核 PID 当前镜像，文件隔离前校验 SHA256，并拒绝系统关键进程、项目组件、受保护目录与符号链接。
- 审计文件：`%ProgramData%\Aegis-Immune\logs\response-audit.jsonl`。
- API 批准必须带 `confirm=true`，并需要 Token、同源 Origin、JSON Content-Type。
- 边界：这是用户态、检测后的确认处置，**不是执行前阻断**，也不是防 `taskkill`。

### 自保护与安装

- 独立 `AegisWatchdog` 服务；SCM 恢复间隔 1/2/5 秒。
- 10 分钟内 3 次重启进入 5 分钟熔断，写 `restart-circuit-open` / `restart-circuit-closed` 审计事件。
- 安装器在新建看门狗失败时回滚，不删除已有的看门狗服务。
- 保留 PR #7 的 Sysmon 验签下载、任务精确计数和安装目录联接。

### PR #6 功能整合

- 合并 PR #6 的 Windows 原生防护编排、Watchdog 自保护巡检和组件降级修复。
- 合并 PR #6 的 AMSI 安全规则字符串：合并树的 v1 `computer/Sysmon-Collector.ps1 -SelfTest` 在本机实测 **16 通过 / 0 失败**；合并前 PR #7 版本会被 Defender/AMSI 直接拒绝解析（`ScriptContainedMaliciousContent`）。
- 合并 PR #6 的可选 `computer/Maintain-DefenderExclusion.ps1 -IncludeScriptExtension` 开关，默认不启用。
- **默认策略采用 PR #7 的显式开关**：`Install-Aegis.ps1` 不静默修改 Defender；原生防护需要 `-EnableNativeProtection`/`-StrictNativeProtection`，样本上报还需要 `-AllowSampleSubmission`。这是对 PR #6“默认开启”的冲突解决结果，不是隐藏未合并。
- R7 扩展为临时/用户目录和白加黑 DLL 加载检测（Sysmon EID 7 的 Signed/SignatureStatus）。

## 未完成与限制

- 没有内核自保护驱动；v2.0.5 不包含 `AegisSelfProtect`。内核级防 `taskkill` 需要 **EV 代码签名证书 + Microsoft 内核驱动签名/证明**，保留在 `future/kernel-selfprotect-v3` 分支继续整理。
- 未生成 v2.0.5 安装器；未完成干净机安装、升级、卸载复测。复测步骤见 [CLEAN-MACHINE-RETEST-v2.0.5](v2/CLEAN-MACHINE-RETEST-v2.0.5.md)。
- **v1 CIV 脚本仍被 AMSI 拦截**：`Invoke-CIVResponse.ps1` 在本机被 Defender 识别为 `Trojan:Win32/MpTamperSrvDisableAV.L`，`tests/CIV.Tests.ps1` 无法加载；本次 PR #6 修复的是 `Sysmon-Collector.ps1`（SelfTest 16/16）。不要在没有用户明确同意时添加全机 `.ps1` 扩展名排除。
- PR #7 已撤回，不再作为合并入口；PR #6、PR #7 的代码内容通过本地集成合并进入 main。
- 不再在 README 固化滚动测试总数；所需测试以目标提交的 CI 或实际命令输出为准。
