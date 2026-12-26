# Aegis-Immune v2.0.5 干净机复测清单（待执行）

> 状态：**尚未执行**。本清单是交给其他人在干净 Windows 10/11 x64 机器上执行的
> 验收步骤，不是“已通过”的证据。执行前请先快照虚拟机。
>
> 前提：全新系统，没有旧版 Aegis-Immune、Sysmon 或残留 C:\Ops；管理员权限；
> 有可用的 v2.0.5 安装包/候选构建。当前版本号为 v2.0.5，但**安装包尚未生成**。

## 0. 禁止事项

- 不要安装内核自保护驱动；v2.0.5 不含 `AegisSelfProtect`。
- v2.0.5 已并入 AMSI 安全的规则字符串（PR #6）；不要自行关闭 Defender/AMSI。`.ps1` 扩展名排除是 `Maintain-DefenderExclusion.ps1 -IncludeScriptExtension` 的高风险可选项，默认不启用，必须用户明确同意。
- 不要跳过用户确认直接查杀。AI 只能生成候选，确认权在人。
- 不要使用真实业务数据或真实攻击载荷；使用下方无害测试。

## 1. 干净安装与卸载

1. 运行 v2.0.5 安装器（若安装包还未生成，先由发布负责人生成；不要用旧 v2.0.4 包替代）。
2. 检查服务和驱动：
   ```powershell
   Get-Service AegisEngine,AegisConsole,AegisWatchdog,Sysmon64 | Format-Table Name,Status,StartType
   sc.exe query AegisSelfProtect      # 必须不存在（1060）
   ```
3. 预期：三个 Aegis 服务均为 Running/AUTO_START；没有内核自保护服务。
4. 卸载 -> 重启 -> 重装，确认没有残留服务/任务；确认失败看日志。
5. 记录安装时间、版本、文件哈希、安装器是否签名。

## 2. 检测 → 自动分析 → 待确认（不执行）

准备一条无害的 R2 告警：在测试机 PowerShell 中执行一次编码命令，内容只是休眠：

```powershell
$code = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Start-Sleep -Seconds 120'))
$p = Start-Process powershell.exe -PassThru -ArgumentList '-NoProfile','-EncodedCommand',$code
$p.Id
```

1. 等几秒，打开桌面端/网页的“待确认处置”面板。
2. 记录：规则、目标 PID/镜像、AI 分析（或“规则降级”）和拟执行动作。
3. **此时不要点确认**；确认进程仍在运行。
4. 如果主机配置了 AI provider：确认服务实际发起了分析请求；若未配置：确认面板
   标注 `rule_fallback`，而不是假装 AI 已分析。
5. 点“拒绝”一个同类待确认项；确认它只归档、不执行任何动作。

## 3. 用户确认后的真实动作

1. 再生成一条同上 R2 待确认项。
2. 点“确认执行”。过程应是：
   - API 需要 `confirm=true`；
   - `kill` 实际终止目标 PID/进程树；
   - 结果和失败原因写回待确认记录与审计。
3. 验证：
   ```powershell
   Get-Process -Id <pid> -ErrorAction SilentlyContinue   # 应不存在
   Get-Content "$env:ProgramData\Aegis-Immune\logs\response-audit.jsonl" -Tail 20
   ```
4. 另外测试一次文件隔离（可选，有测试 DLL 时）：
   - 用无害、未签名的测试 DLL 触发 R7（或直接以测试待确认项验证）；
   - 确认后原文件被移入隔离区，保留 SHA256 元数据；
   - 拒绝时原文件不得变化。

## 4. 自愈、限速和熔断

1. 结束 AegisEngine 进程，确认 SCM/Watchdog 会拉起。
2. 10 分钟内重复结束 3 次，确认告警出现 `restart-circuit-open`，随后冷却行为符合
   5 分钟熔断。
3. 结束 AegisWatchdog 进程，确认 SCM 恢复（这是用户态恢复，不是防 taskkill）。
4. 检查 `logs/watchdog.log`、`logs/alerts.jsonl` 和 `response-audit.jsonl`。

## 5. 已知未解决项（不得记为通过）

- **v1 CIV PowerShell 脚本**：PR #6 的 AMSI 安全字符串已修复 `Sysmon-Collector.ps1`
  （本机 SelfTest 16/16）；但 `Invoke-CIVResponse.ps1` 在本机仍被 Defender 以
  `Trojan:Win32/MpTamperSrvDisableAV.L` 拒绝，`tests/CIV.Tests.ps1` 仍失败。
  需要代码签名/厂商误报处理/迁移到 v2 采集；不要自行加全机 `.ps1` 扩展名排除。
- **安装器签名**：v2.0.5 候选仍无受信任 EV 签名，不能声明生产就绪。
- **内核/执行前阻断**：不在 v2.0.5 范围；不能据此宣称防 taskkill 或拦住所有攻击。
- **干净机安装包**：截至目前尚未生成/验证，因此本清单状态是待执行。

## 6. 汇报格式

```markdown
## Aegis-Immune v2.0.5 干净机复测报告
- 机器/系统/PowerShell/是否管理员：
- 安装包：路径、SHA256、签名状态：
- 服务：AegisEngine/AegisConsole/AegisWatchdog/Sysmon64：
- 无内核服务：
- 检测→待确认→拒绝→确认→审计：逐项 PASS/FAIL（附命令输出）
- 安装/卸载/重装：
- 自愈/限速/熔断：
- 已知未解决项是否仍存在：
- 结论：PASS/FAIL，不能省略失败与未测项
```
