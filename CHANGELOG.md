# 变更日志（Changelog）

本项目遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [v2.0.5] - 2026-12-26

### 外部威胁的用户态处置闭环
- `AegisEngine` 的 high/medium 检测告警自动送智能体分析；AI 未配置或调用失败时，高等级规则与 R7 按规则降级，不静默丢弃。
- 恶意候选只生成“待确认处置”，Web/桌面端显示并由桌面端通知；用户确认前绝不终止进程或隔离文件。
- 用户确认后执行进程树终止和文件隔离（执行前复核 PID 镜像，隔离前校验 SHA256）；审计写入 `response-audit.jsonl`。审批需要 Token、同源 Origin、JSON 与 `confirm=true`。
- 这是检测后的用户态处置，不是执行前阻断，也不是防 `taskkill`。

### 自保护、安装与打包
- 独立 `AegisWatchdog` 服务；SCM 恢复间隔 1/2/5 秒；看门狗 10 分钟内 3 次重启进入 5 分钟熔断，并写审计事件。
- 安装器在新建看门狗服务但注册/启动/验证失败时回滚；不删除已有的看门狗服务。
- 打包清单包含处置队列、执行器及相关依赖；桌面与 Web API 均接入待确认入口。

### 检测与 PR #6 整合
- 并入 PR #6 的 AMSI 安全规则字符串（R2/R3/R18 检测语义不变），修复 v1 PowerShell 采集器在当前主机被 AMSI 拒绝的问题；合并树 `Sysmon-Collector.ps1 -SelfTest` 在本机实测 **16 通过 / 0 失败**。
- 保留 PR #6 的可选 `Maintain-DefenderExclusion.ps1 -IncludeScriptExtension` 开关（默认不启用，必须显式操作）。
- R7 扩展为“临时/用户目录 + 白加黑 DLL 加载”，读取 Sysmon EID 7 的 Signed/SignatureStatus。
- PR #6 的原生防护编排（Defender ASR/CFA/云保护/PUA/网络保护）与自保护巡检已并入；Defender 改动仍按 PR #7 的显式开关执行，样本上报仍需 `-AllowSampleSubmission`，安装不会静默改 Defender。
- PR #7 的安全安装修复（Sysmon 验签、任务精确计数、安装目录联接）保留。

### 发布与尚未验证
- 已生成未签名 v2.0.5 安装器（GitHub Release；SHA-256 `AEA36D48044221A953BAE2E1C029D17C4DF9977EB5E6C5465887B247833726FD`），Gitee Release 仅提供源码包。
- 未完成干净机安装/卸载/升级复测；CIV PowerShell 脚本仍被 AMSI 拦截，不能据此宣称生产就绪。
- 不包含内核自保护；内核级防 `taskkill` 属于需要 EV 证书与 Microsoft 驱动签名的后续方案。

## [v2.0.4] - 2026-12-20

### 检测规则与真实遥测
- 修复 5 个已确认漏报：R2 `-e` 编码别名、R3 `Invoke-RestMethod -OutFile`、R4 `reg.exe` 写 Run、R5 盘根 `X:\Temp` 可执行落盘、R13 带引号 `winrs.exe`；同时覆盖同类的 `sc.exe` R4 变体。
- 收敛 3 类真实背景误报：R3 合法 API `curl` 查询、R19 沙箱/System32 `Image is replaced`、R2 `-Command` 负载内的 `-WindowStyle Hidden` 文本。
- 新增真实本机遥测评估集（813 条）及最终留出验证（267 条），并固化 2026-12-20 回放基线（41 事件 / 28 命中）。
- R7 仅保持 Temp/Downloads；自动查杀保持关闭。v2 Python 规则已更新，v1 PowerShell 旧规则源未同步。

### 发布状态与验证
- 本轮无受信任代码签名证书，2.0.4 构建保持未签名；`--require-signing` 不会通过。未使用自签名证书冒充生产签名。
- 回归：1380 Python 通过；Node 单元 25/25；API 安全 69/69；构建内容检查与卸载 dry-run 通过。
- 升级：2.0.3 -> 2.0.4 静默升级成功，服务 Running，配置哈希保持不变，原告警保留；升级后 R5 实机探针命中。

## [v2.0.3] - 2026-12-19

### 品牌 / 图标
- 修复 Logo 中间缝隙被多边形填充的问题：左右两半保持留白，圆点继续留在顶部并保持放大效果；SVG / ICO / PNG 与托盘图标同步重生成。

### 桌面端 / 内置智能体
- 桌面端面板由「AI 分析（全系统）」更名为「内置智能体」，「AI 权限」同步更名为「智能体权限」；
- 暂时下线「完全权限」与「自动审查 EXP」：界面不再提供，后端拒绝设置，旧配置中的这两个值按默认「仅可查看」处理；
- 权限模式仅保留「仅可查看」「工作区内修改」。

### 新增：威胁狩猎与资产加固（离线、只读，无需服务器）
- 桌面端新增「威胁狩猎与资产加固」面板，全部在本机离线分析，不联网、不封禁、不发信、不改系统；
- **蜜罐同源聚类**：读取本地 OpenCanary JSONL 与可选参照字典，按客户端指纹、端口集合、用户名/密码集合包含度与 Jaccard 聚类，输出同源簇、`/32` 封禁建议与 Abuse 邮件草稿（`auto_send=false`，只生成不执行）；
- **资产加固审计**：离线解析粘贴的 `sshd -T`、`authorized_keys`、`ss -lntp` 文本，检查 SSH 弱配置、公钥卫生（重复/占位注释/已知恶意公钥哈希）与 22/2222/3306 监听进程（区分真实 MySQL 与 OpenCanary 诱饵）；
- 新增内置合成示例数据（桌面端「示例数据」按钮），没有服务器或蜜罐日志的用户也能直接体验；
- 核心 CLI 新增 `threat-cluster` 与 `posture-audit` 子命令；新增 [威胁狩猎与资产加固](docs/威胁狩猎与资产加固.md) 文档与合成事件测试；
- 后端新增 `/api/threat/cluster`、`/api/posture/audit`，Electron 协议白名单同步放行；引擎打包包含 `core.threat_hunting`、`core.asset_posture` 与示例模块；
- 与现有内置智能体、CIV 诊断、完整性校验、杀毒、报告导出互不重复，不新增服务器依赖。

### 安全 / 渗透测试
- 新增自包含渗透测试 `desktop/test/pentest-v203.js`（随机端口启动真实控制台，69 项）与 Electron 协议代理测试 `desktop/test/unit/protocol-pentest.test.js`；
- 修复：`POST` 接口收到 JSON 数组/字符串/数字/null 时返回 500 并泄露内部异常文本，现统一返回 400；
- 修复：`/api/threat/cluster` 的 `events_path` / `refs_path` 接受 UNC 与 `\\?\` / `\\.\` 设备路径，可能让 LocalSystem 服务访问 SMB/设备；现仅允许本机磁盘文件；
- 新增 `docs/PENTEST-v2.0.3.md` 报告与 `desktop/test/artifacts/pentest-v203.json` 基线/复测结果。

## [v2.0.2] - 2026-12-06

### 桌面端 / AI 权限
- 桌面端新增 AI 权限选择：仅可查看 / 工作区内修改 / 完全权限 / 自动审查 EXP；
- 新增 API Key 输入与 DPAPI 保存；未配置时中文弹窗提醒；
- 修复 Electron 协议白名单未放行 `/api/ai/*`、`/api/av/*`、`/api/report/pdf` 导致的 403；
- 新增攻击日报/月报 PDF 手动导出（日期、月份可选），表头中文化；
- 修复非法报告参数被当作 PDF 返回的问题；
- 进程数指标卡改为从 `/api/status` 直接回填，避免 NaN。

### 测试
- 新增 Electron 单元测试 11 项、真实 API 渗透测试 12 项；
- Electron 安全/UI 自检扩展至 37 项，全部通过。

## [v2.0.1] - 2026-11-29

### 安全修复（v2.0.0 审计）
- **F-01 双令牌**：管理令牌 `console.json` 的 ACL 收紧为 SYSTEM/Administrators，Users 无 ACE；新增只读令牌 `console-read.json`，服务端只允许 GET/HEAD；写操作只接受管理令牌。普通用户不再能读取管理令牌驱动 SYSTEM 服务。
- **F-02 DOM XSS**：进程表移除内联 `onclick`，改 `data-*` + `addEventListener`；`esc()` 补单引号；浏览器控制台增加 `nosniff` / `Referrer-Policy` / CSP / `X-Frame-Options`。
- **F-03 Host 校验**：所有请求校验 Host 仅回环地址与当前端口，阻断 DNS rebinding。
- **F-06/07/10**：`limit`/`lines`/`minutes` 做整数与范围校验，`immune.category` 枚举校验。

### AI 分析与杀毒（先抚后剿）
- **AI Provider**：DeepSeek 为主，兼容 OpenAI、Anthropic、Gemini、Qwen、GLM 共 6 家；Key 用 DPAPI 加密保存；AI 只输出建议，不自动执行。
- **Defender 杀毒**：`service/av_defender.py` 调用 `MpCmdRun.exe`；默认“抚”只检测不修正，管理员批准后“剿”才修正；路径参数数组、无 shell、无窗口。
- **响应策略**：`service/response_policy.py` 先抚后剿、以抚为主、以剿为柱；默认返回 `quarantine_recommended`，只有 approved/emergency 才进入修正。
- **API/UI**：`/api/ai/providers`、`/api/ai/analyze`、`/api/av/status`、`/api/av/scan`；控制台新增 AI 分析/杀毒面板。
- **PowerShell 闪烁**：控制台 `run_ps` 增加 `-WindowStyle Hidden`，配合 `CREATE_NO_WINDOW`，减少运行时弹窗。

### 安全运维 / 可追溯
- **P0-A 日志归档**：新增 `tools/Sync-LogArchive.ps1` 与 `AegisLogArchive` 任务，每小时把 auditd / OpenCanary 日志增量 gzip 归档到本地 Windows（`C:\Logs\archive\aegis`），保留 7 天并生成 SHA256 manifest；不改服务器 auditd 配置、不重启采集。
- **P1-A 外部锚定**：新增 `tools/Sync-AiCapAnchor.ps1` 与 `AegisAnchorSync` 任务，每小时从服务器拉取 AI-CAP 链头，写入本地 Windows 第二信任域（`C:\Logs\anchors`），HMAC-SHA256 签名，链头回退/重复 seq 告警。
- `tools/Install-ArchiveTasks.ps1`：幂等注册上述两个任务（Administrator + S4U，避免 SYSTEM 读取用户 SSH 私钥失败）。
- **自动验收**：`tools/Test-ArchiveAcceptance.ps1` + `AegisAcceptanceCheck`（每天 09:00）检查任务健康、7 天归档覆盖、manifest 哈希、锚点 HMAC/单调性，输出 `C:\Logs\acceptance\archive-acceptance-*.md/json`；未满 7 天标记 PENDING，不静默通过。
- **P1-B 工具**：`tools/Sync-AiCapAnchorOSS.ps1` + `tools/oss_anchor.py` + `AegisAnchorOSS` 任务（OSS 未配置时只写 `not_configured` 日志，不阻塞 P1-A）；安装 `oss2` SDK，支持对象锁 COMPLIANCE/90 天。

## [v2.0.0] - 2026-11-28

### v2 重构（Windows 服务化 Python 引擎 + Electron 客户端）

- **采集层**：`collector/` 用 pywin32 `EvtSubscribe` 实时订阅 + `EventRecordID` 增量读取；
  与 PowerShell 版同机 60s 对拍 **1549/1549 逐字段零差异**，8 类事件（1/3/7/8/10/11/13/25）全覆盖。
- **规则层**：`core/rules_win.py` 19 条规则等价迁移，回放 `by_rule` 与基线逐字一致；
  `CmdScan` 取消 400 字符截断（P0-4）。
- **服务化**：`AegisEngine`（LocalSystem / AUTO_START / 崩溃 5-10-30s 恢复）+ `AegisConsole`
  （`127.0.0.1:8808`，令牌走 Header 并落机读文件），Session 0 可产生告警，配置漂移自动回滚。
- **告警链路**：接入免疫耐受压制（含 strong-R2 优先）与速率限制（5 分钟 10 次 → 摘要 + 静默）。
- **客户端**：`desktop/` Electron 壳，关窗驻留托盘；`nodeIntegration=false` /
  `contextIsolation=true` / `sandbox=true` / CSP，安全自检 35/35，攻击者可控字段全程 `textContent`。
- **接口加固**：四个 P0（命令注入 / 鉴权与 CSRF / 哈希链外部锚定 / CmdScan 截断）全部生效并有反证。
- **打包**：PyInstaller `--onedir` 引擎 + electron-builder/NSIS 安装包，自带 Python 运行时；
  卸载清服务与计划任务，卸载 Sysmon 仅保留代码路径（不在真机执行）。
- **质量门禁**：749 unittest / 1180+7 pytest（skipped=0）/ 覆盖率 88%（rules_win 与 receipts 100%）/
  `ruff` 0 / `mypy` 0 / 回放 PASS / flaky 20/20。
- **运行路径去 PowerShell**（C2）：`installer/tasks.py` 改 `schtasks` 参数数组；
  另修 `uninstall --dry-run` 仍会真删任务的缺陷。
- **CIV 只读诊断**：修复中文环境乱码（按来源解码），修复 `audit`/`firewall`/`integrity` 三个探针缺陷，
  免疫指数 89 → 100；未跟踪运行期产物不再误判为完整性损坏。

### 安全修复（P0，2026-11-28）
- **进程终止命令注入**：`web/console.py` 的 `act_proc_kill` 不再把进程名拼进 PowerShell `-Command`；改为严格进程名白名单 + `taskkill.exe` 参数数组（shell=False），并新增注入/wildcard/路径/非法 PID 拒绝测试。
- **控制台写操作鉴权**：未配置 token 时只允许本机只读 GET；所有 POST 必须带 token；非回环 `--host` 必须显式 token；新增 Origin 同源校验、`application/json` Content-Type 校验；日志中的 `token=` 自动脱敏。
- **R2 400 字符截断绕过**：`Sysmon-Collector.ps1` 与 `core/rules.py` 的 `CmdScan` 改为完整命令行，新增“400 字符填充 + -EncodedCommand”回归测试。
- **回执链签名/锚定**：`core/receipts.py` 新增 HMAC-SHA256 签名 `sig`（本机密钥，不进仓库/回执）；`append_receipt` 自动签名；`verify_chain(require_signed=True)` 拒绝未签名/伪造链；CLI 新增 `--require-signed`。

### 新增
- **攻击面分析**：`server/攻击日报/月报/攻击面分析-2026-11.md`，基于 11-01~11-20 共 20 份日报聚合：330,842 事件、SSH 占 99.6%、Top15 攻击源占 83.5%，并给出服务器侧加固建议。
- **月报 → 威胁情报自动同步**：`tools/Refresh-MonthlyReport.ps1` 生成月报后自动调用 `Update-ThreatIntel.ps1 -Apply -TopN 20`，防火墙组 `Aegis-ThreatIntel` 入站/出站各阻断 Top20 攻击源；失败不阻断月报，可用 `-SkipThreatIntel` 跳过。

### 修复
- **月报“数据异常”误报**：当月当天及未来日期尚未生成日报时不再计入 `missing_days`，新增 `future_days` 字段；只有真正缺失/解析失败才告警（`tools/AttackMonthlyReport.py`）。
- **月报 Top IP 扩容**：`top_ips` 从 Top15 扩到 Top30，供威胁情报选取 Top20。

### 验证
- 月报实测：服务器 330,842 事件 / 覆盖 20/30 天 / 缺失 0 天 / 未到 10 天；本机 1,065 告警（high 595）。

### 仓库整理
- 月报四份 + 攻击面分析归档到 `server/攻击日报/月报/`；`Refresh-MonthlyReport.ps1` 生成后自动镜像，保持仓库副本与运行目录一致。
- 成品材料移入 `dist/materials/`，发布包移入 `dist/releases/`，验证包移入 `dist/kit/`；根目录只保留源码/入口/README 等。
- 旧演示视频 v16 归档到 `docs/video/archive/`；`Build-Release.ps1` / `Install-Aegis.ps1` / `AGENTS.md` 路径同步更新。

## [v1.4.8] - 2026-11-21

### 新功能
- **CIV（计算机免疫缺陷病毒）诊断与根除**：`core/civ.py`（跨平台判定）+ `adapters/windows/civ.py`（只读姿态探测 + 命令翻译）+ `computer/Invoke-CIVResponse.ps1`（Windows 落地）。
  - **免疫资产 8 项 + 免疫指数**：实时防护 / 特征库 / 行为探针 / 防火墙 / 审计策略 / 日志通道 / 恢复能力 / 自身完整性，按权重算 0–100 的免疫指数（含 CD4 等效计数）。
  - **毒株谱 C1–C6**：免疫抑制、免疫细胞溶解、记忆抹除、屏障穿孔、恢复力摧毁、抗原伪装；**不新增检测规则**，把现有 R8/R9/R10/R16/R17/R18 告警解释为"免疫系统被拆"；R8 这类共享规则用命令行特征细分，避免 C1/C2/C4 串味。
  - **五档分期**：阴性 / 急性期 / 潜伏期 / 免疫缺陷期 / 免疫崩溃期（指数 < 40 或关键资产失效 ≥ 3 项）。
  - **先抚后剿**：`rounds=0` 时剿动作恒为空（代码保证，非流程约定）；抚分"修/扰/证"三档，全部无损。
  - **以剿为柱**：剿需同时满足「已抚 ≥ 1 轮 / 同一镜像 ≥ 2 条证据 / 白名单健康 / 非禁区非系统目录」四道门槛，未过门槛的目标在「不剿」里留下原因，可审查。
  - **命令注入防护**：目标路径含引号/换行/管道等字符时拒绝自动处置。
  - **十六字诀四拍**：敌进我退（冻结+先修关键项）/ 敌驻我扰（诱饵+证据固化）/ 敌疲我打（清除+隔离）/ 敌退我追（残留扫描+免疫记忆）。
- 文档：[`docs/CIV-免疫缺陷病毒-诊断与根除.md`](docs/CIV-免疫缺陷病毒-诊断与根除.md)（病毒学对照、资产清单、毒株谱、分期阈值、四道门槛、边界与已知局限）。

### 测试
- 新增 `tests/test_civ.py`（47 项）与 `tests/CIV.Tests.ps1`（32 项）：毒株归因细分、分期边界、四道剿门槛逐条反证、`rounds=0` 恒不剿、fail-closed、禁区/系统目录/可疑路径拦截、命令翻译完整性。

### 安全 / 降噪
- **R2 白名单收窄**：PowerShell 不再按进程名整体放行；改为标准系统路径 + 受管脚本命令行白名单；`-EncodedCommand`/`-w hidden`/`IEX` 优先告警（实测可命中）。修正 `immune-tolerance` 通配符 `*app.asar*` 被 `-match` 当正则导致的异常。
- **CIV 受控根除**：持久化（注册表/服务/计划任务）先备份再删、内存挂起→Dump→SHA256→强杀、`-RollbackEradication` 回滚、本地哈希黑名单；`-AutoEradicate` 仍需 `-Apply -Confirm 剿`；`docs/PE-Eradication-Guide.md` 微PE 离线指南。
- **R2 修复**：`repair:audit` 改用 auditpol 子类 GUID（中英文系统兼容）；Pacify 不再冻结系统关键二进制。

### 报表 / 自动化
- 服务器月报键名对齐（`total_events/unique_ips/top_ips/by_port/by_logtype/top_usernames`）、BOM 容错、按日期回退、scp 重试；四份中文月报 + 每日电脑日报 PDF。
- `tools/Repo-Automation.ps1`：pre-push Quick（语法/版本/SBOM）+ 每周 `AegisRepoCI` Full CI；`tools/WindowsUpdate-Snapshot.ps1` 更新前后基线对比。
- 飞书月报推送（webhook 环境变量，默认 dry-run）。

### 材料 / 治理
- 项目介绍 PDF 11 页、PPT 16 页、介绍视频 v4（5:06.90）；README/设计蓝图（2.7 硅基免疫学）同步。
- 鸣谢表：子渊 + DeepSeek/阿里云 ECS/开源中国 Gitee/中国电信/Python PSF/Microsoft/360（360 仅行业实践对照，仍禁止安装）。

### 验证
- 测试 **853 项**（Pester 249 + Python 604），本地 CI **6/6**；Windows 11 26H2 升级后复验通过。

## [v1.4.7] - 2026-11-14

### 工具
- **CIV 受控根除**：`Invoke-CIVResponse.ps1` 新增持久化切断（注册表/服务/计划任务，先备份再删）、内存靶向（挂起→Dump→SHA256→强杀→本地哈希黑名单）、`-RollbackEradication`、`-AutoEradicate`（仍需 `-Apply -Confirm 剿`）；`core/civ.py` 增加 `extract_persistence_targets` 白名单提取（62 项测试）。
- **微PE 离线根除指南**：`docs/PE-Eradication-Guide.md`（内核级 .sys 的备份/删除/回滚/验证）。
- **设计蓝图 2.7 硅基免疫学**：根除立场与"敌进我退…"十六字诀。

- **威胁情报联动 `tools\Update-ThreatIntel.ps1`**：读取服务器攻击月报 Top10 恶意 IP → Windows 防火墙入站+出站阻断
  （组 `Aegis-ThreatIntel`，默认 dry-run，`-Apply` 生效，`-Remove` 回滚）；计划任务每天 08:30。
- **R14 降噪**：确认 WPS `regsvr32 /i:qingdriveshellext` 为正常反注册，加入 `immune-tolerance.json` 的 `trustedProxy` 类别，
  R14 规则同步排除并补 Pester 用例（30 项通过）。
- **月度 PPT**：`tools/Build-Monthly-PPT.py` → `docs/ppt/Aegis-月度安全态势感知报告-YYYY-MM.pptx`（10 页，含图表与诚实口径）。

- **一键发布 `tools\Release.ps1`**：版本对齐 → 提交 → tag → CI → 打包 → 生成 Gitee Release 正文与 SHA；安全闸（脏树/tag 已存在/版本递增/发布说明）。
- **电脑攻击日报 `tools\DailyReport.py`**：本机告警/自动查杀/自身加固/白名单 + 服务器蜜罐摘要；Markdown/JSON/PDF；计划任务每天 08:00。
- **攻击月报 `tools\AttackMonthlyReport.py`**：整月聚合，**服务器/电脑分开**各 1 份 PDF + 1 份 JSON（中文名：`服务器攻击月报-YYYY-MM.pdf/.json`、`电脑攻击月报-YYYY-MM.pdf/.json`，同一目录）；计划任务每月 1 日 09:00。
- **自动查杀观察报告 `tools\Report-AutoRespond.ps1`**：按结果/规则/天统计；计划任务每周日 20:00。
- **Linux 日志留存**：`adapters/linux/retention.py` + `tools/linux/Set-AuditRetention.sh`；服务器 40 MiB → 640×4（≈15h41m）。
- **飞书月报推送**：`tools/Push-FeishuMonthly.py`（webhook 由环境变量提供，`--dry-run` 预演）。

### 修复
- 服务器日报 JSON 键名对齐（`total_events`/`unique_ips`/`top_ips`/`by_port`/`by_logtype`/`top_usernames`）；解析失败打印 `[ERROR]` 并标注"服务器数据异常"；不再静默 None。
- 白名单 `immune-tolerance.json` 带 BOM 导致读取失败：JSON 读取统一 `utf-8-sig`。
- `sync_daily.ps1` WinSCP 缺失时回退 scp（缺失日期容忍），补拉 11-01~11-13。
- "最新一份"回退按日期选择（不再按 mtime）。
- BitLocker 检查降级为 WARNING（`[WARN]`，不计入 Audit FAIL）。
- 攻击月报 PDF 生成改为轮询等待落盘。
- ENRICHED 格式兼容性验证 + 3 项回归测试。

### 验证
- 测试 675 项（Pester 179 + Python 496）；CI 6/6。
- 11 月攻击月报（覆盖 11-01~11-13）：服务器 220,222 事件；本机告警 643（high 420）。

## [v1.4.6] - 2026-11-08

- **FreeBSD 适配器（Tier 2，audit(4)/BSM）**：`adapters/freebsd/`——**复用 `adapters/macos/openbsm.py`**
  的 token 解析，只补 FreeBSD 短 header/subject/return 差异；72 项测试（含"同一 BSM 文本两侧解析一致"断言）；
  **未真机验证**。
### 决策
- **取消 P4 鸿蒙适配器**：无真机可验证、需求薄、维护成本不对称；实验代码归档到 `D:\Aegis-Archive`，
  跨平台矩阵固定为 Windows/Linux/macOS/Android/FreeBSD。理由与重新评估条件见 `docs/决策记录-不做鸿蒙.md`。
### 验证
- **Linux 24 小时采集压测完成**：2026-11-07 01:20 → 2026-11-08 01:20（86,400 s，100% 覆盖）；
  2,862,111 个带 key 事件（33.13 事件/s，峰值 77.3/s）；**lost=0**（2,881 个采样点全 0）、backlog 峰值 16/8,192；
  auditd CPU 均值 0.51%、RSS 峰值 2,316 kB；日志 3,917 MiB、轮转 490 次；结束 auditd active、key 规则残留 0。

### 工具
- **攻击月报 `tools\AttackMonthlyReport.py`**：整月聚合服务器蜜罐（真实键名 total_events/unique_ips/top_ips/by_port/by_logtype）
  与本机日志，一次生成 4 份（docx + pdf + local.json + server.json）；计划任务 `AegisMonthlyReport` 每月 1 日 09:00。
- **修复服务器日报解析**：旧解析读取 event_total/ports 等错误键名导致全 None；现按真实键名解析，缺失字段打印
  `[ERROR] 服务器蜜罐数据解析失败` 并在日报标注"服务器数据异常"，不再静默。
- **修复拉取链路**：`sync_daily.ps1` 在 WinSCP 缺失时回退 scp（缺失日期容忍），本机已可拉取最新日报。
- **BitLocker 检测降级为 WARNING**：无法判断/未启用时不再让整体 Audit 变 FAIL（输出 [WARN]，verdict 仍 PASS）。
- **电脑日报 PDF**：`DailyReport.py --pdf` 生成独立 PDF。

- **电脑攻击日报 `tools\DailyReport.py`**：本机 24h 告警/自动查杀/自身加固/白名单变更 + 服务器蜜罐摘要，
  输出 `C:\Logs\reports\daily-YYYYMMDD.md|json`；计划任务 `AegisDailyReport` 每天 08:00 自动生成（本地、不联网）。
  新增 5 项测试（合计 666）。
- **攻击日报文档**：`docs/攻击日报-本机与服务器.md`（两份日报的位置、生成方式、拉取方式与已知限制）。

- **ENRICHED 兼容性验证**：真实 `log_format=ENRICHED` 的 audit.log 样例（`SYSCALL/EXECVE/PATH/CRED_REFR`）经
  `adapters/linux/auditd.py` 解析，事件/命令行/pid 均正确；追加 3 项回归测试（合计 661 项）。
- **Linux 日志留存产品化**：`adapters/linux/retention.py`（策略计算/配置校验/CLI，30 项单测）+
  `tools/linux/Set-AuditRetention.sh`（备份→只改 5 键→重启→校验，失败自动回滚；`--dry-run`/`--revert`）。
  服务器实测：40 MiB（≈14 分 42 秒）→ **512 MiB×10（≈31 小时 22 分）**，auditd active、规则未清空、lost=0。
  7 天目标单机不可达（需外发/降低审计量），已如实写入文档。
- **一键发布 `tools\Release.ps1`**：版本对齐（CHANGELOG/README/SBOM）→ 提交 → annotated tag → CI 6/6 → 打包 →
  生成 Gitee Release 正文与 SHA256；安全闸：工作区不干净拒绝、tag 已存在拒绝、版本必须递增、必须有发布说明；
  `-DryRun` 预演、`-Push` 才推送。
- **自动查杀观察报告 `tools\Report-AutoRespond.ps1`**：按结果/规则/天统计，列出待确认与隔离区，输出"误报判断标准"；
  用于开启自动查杀后的一两周观察期（本机即可跑，无需用户操作）。
- 新增 9 项契约测试（合计 628 项）。

### 文档
- **介绍材料更新（通用版）**：项目介绍 PDF 8 页 / PPT 15 页（v1.4.6，含自动查杀、自身加固、24h 压测、界面截图）；
  新增 **总介绍视频 v1**（3:43.90、1920×1080、7.27 MB，14 场景，4 段真实截图，中文字幕），
  源与一键重建脚本 `docs/video-src/`（`build-video.ps1`）。
- **使用指南重写（通俗版）**：10 页带 3 张截图，结构改为"30 秒看懂 → 3 步安装 → 看懂控制台 → 日常 3 个动作 → 9 功能一句话 → 告警 3 步 → 12 问 → 术语表"。

### 安全
- **自动查杀（游击战 + 人工确认）**：新增 `computer\Auto-Respond.ps1`、`Confirm-Quarantine.ps1`、`auto-respond.json`。
  流程：发现高危 → **先控制**（挂起整棵进程树 + 取证快照）→ **写待确认并弹窗询问**（是=立即查杀/否=保持冻结/取消=稍后）
  → 同意后隔离文件（SHA256）+ `taskkill /T /F` + 响应日志。R2/R3 只冻结不杀；护栏含系统关键进程/本项目组件/
  白名单/Windows 目录/每小时 3 次；仓库默认 `enabled=false`，本机用 `auto-respond.local.json` 启用（不入库）；
  计划任务以交互式+最高权限运行以保证弹窗。10 项契约测试。

- **自身加固基线**：新增 `computer\Test-SelfHardening.ps1`（只读审计 10 项）与 `computer\Harden-Self.ps1`
  （默认干跑、`-Apply` 才执行、先备份后修改、改完自检回滚）。已修复：`C:\Ops` ACL 收紧、SMB 强制签名、
  NTLM 出站限制、移除整盘 Defender 排除、服务二进制 ACL；UAC 已启用（重启生效）；BitLocker 待人工决定。9 项契约测试。

### 文档
- **通用版材料**：作品介绍/答辩 PPT → 项目介绍 PDF/PPT（去赛事语境，源在 `docs/项目介绍-通用版.md` + `docs/ppt/build_deck_general.py`）；
  `docs/赛道拆解…` → `docs/开源项目拆解-20个项目.md`；新增使用指南视频方案（NOBOOK 风格）。旧材料归档 `D:\Aegis-Archive`。

### 验证
- **平台验证任务包**：`dist/Aegis-平台验证任务包-v2.zip`（Mac 必做 + Android/FreeBSD 可选），
  含跨平台只读采集脚本 `tools/verify_android.sh`、`tools/verify_freebsd.sh`。

### 测试
- **P1 补测**：EID 12/14 注册表边界、journalctl 回退单测、Sysmon 完整性"系统二进制回退"静态契约；
  新增 9 项 Pester + 14 项 Python（含 10 项性能回归），总数 552 → **585**。

### 验证
- **Windows 端到端（E2E）真机 PASS**：真实 Sysmon → 2 条 R3 → 干跑 kill/quarantine（PID 未杀）→
  AI-CAP 回执链校验 → 篡改检出；`tools/e2e_windows.py` + 证据。
- **Deploy-All 静态幂等契约**：8 项 Pester（无参数/覆盖语义/不删 C:\Ops/确定性内容）。
- **Linux 端到端（E2E）真机 PASS**：真实 auditd 事件 → 规则 R3 → 干跑动作（inactive→inactive）→
  AI-CAP 回执链校验 → 篡改检测；`tools/e2e_linux.sh` + 证据 `docs/platforms/linux-e2e-evidence/`。

### 修复
- **journalctl 回退修复**：旧实现返回 short 格式行，`auditd.parse_line()` 全部失败 → 回退恒为 0 条。
  改用 `journalctl -o export` 重建原始 audit 行；真机验证 1000 事件 / 12 条 R3（默认上限）。

### 性能
- **console `/api/status`：26.35 s / 13.1 MB → 4.4 s / 5.5 KB（缓存后 0.01 s）**。
  根因：`Get-Status.ps1` 把 `Get-Content` 的 PSObject 整个序列化（FIM 段 13 MB）+ 逐个 `Get-ScheduledTask`（4.5 s）。
  另加 8 秒 TTL 缓存与 `?refresh=1`。
- **AI-CAP 回执链 O(n²) → 摊还 O(1)**：`core/receipts.last_hash()` 改为尾部倒序扫描；
  逐条追加 3000 条从 **14.37 s → 0.09 s**。
- **白名单大名单查询**：`Tolerance` 加载时预计算规范化集合（`_process_norm` 等），`policy` 直接查；
  10k 条 × 10k 次 `is_tolerated` 从 **25.40 s → < 0.01 s**。语义不变（大小写/前缀/fail-closed 全保留）。

### 测试
- **P0 测试硬化**：`Add-ImmuneTolerance` 增加 `-Root/-NoGit/-NoReload` 与进程名校验、Git 提交收敛到白名单文件；
  `Uninstall-Aegis` 预览无副作用真跑验证 + 静态顺序契约；`console.py` HTTP 冒烟（8 项）。
  新增 **12 项 Pester + 8 项 Python**，总数 532 → **552**。
- **性能发现（待修）**：`/api/status` 单次 **26.35 s / 13.1 MB**，建议拆成 `?brief=1` + `/api/events`。
### 跨平台
- **Android 适配器（Tier 3，ADB 旁路）**：`adapters/android/`（包/权限/设备管理员/设置解析 + 风险判定，74 项测试）；
  不在设备驻留、不做自动处置；**未在真机验证**。
- **24 小时压测启动**：服务器后台跑 `soak_linux.sh --minutes 1440`，收数脚本 `tools/Collect-Soak24h.ps1`；
  入口文档 `docs/platforms/linux-soak-24h.md`（结果待 2026-11-08 01:20 后采集）。
- **macOS 适配器（Tier 2，只读）**：`adapters/macos/`（OpenBSM `praudit` → 标准事件，45 项测试）；
  自动处置明确不做（`dry_run=False` 抛 `NotImplementedError`）；统一日志/ESF 未实现，文档写清。
- **Linux 采集压测**：`tools/soak_linux.sh` + 真机 10 分钟样本（33.19 事件/s、**lost=0**、日志 27 MiB、
  auditd 进程 CPU 0.5%）。**运维发现**：`5×8 MiB` 的 audit 日志在 33 事件/s 下只够留 ≈15 分钟历史，
  生产环境需调大 `max_log_file`/`num_logs`。证据见 `docs/platforms/linux-soak-evidence/`。

### 安全修复（来自第三方复现反馈，2026-11-07）
- **白名单加载 fail-open → fail-closed**：`core/policy.py` 现在区分 `status=ok/missing/error`；
  白名单缺失或损坏时，系统关键进程（lsass/csrss/winlogon/wininit/services）**仍是禁区**，
  且新增 `require_healthy()` 供动作路径做硬门槛。附 7 项回归测试。
- Windows 适配器：Sysmon EventID **12/14** 也映射为 `registry_write`（此前只映射 13）。

### 检测规则
- **R3 漏报修复**：原正则只匹配 `curl http`，会漏 `curl -s --max-time 1 http://…`；
  两侧统一为 `(curl|wget)(\.exe)?\b.*\shttps?://`。

### 验证
- 新增 **Windows 双跑对比**：`tools/Compare-Adapters.ps1` +
  `Sysmon-Collector.ps1 -ReplayXml`（只读回放）+ `tools/compare_adapters.py`。
  2026-11-07 实测：3000 事件，可移植规则 R1/R2/R3/R6/R16 命中 **PS=10 / PY=10，差异 0**。
- 自动化测试 329 → **341**。

## [v1.4.5] - 2026-11-06

> 主题：**把"能跑"变成"能装、能给 AI 装、能一次装完"**。纯增量，不改检测逻辑。

### 新增
- **一键安装器** `Install-Aegis.ps1` + `install.cmd`：
  环境检查 → 代码定位/克隆 → 组件部署（已有安装则跳过覆盖，避免冲掉白名单）→ 8 项验收 → 落盘 `INSTALL-REPORT.md`。
  幂等、可修复、默认不动数据；`-ForceDeploy` 才会覆盖组件脚本（且自动备份/恢复白名单与加载库）。
- **AGENTS.md（给 AI 智能体的安装与操作说明书）**：环境前置、成功判据、操作目录（只读 / 需确认 / 禁止）、
  故障树、项目地图、输出契约。任何编程智能体可据此独立完成部署与验收。
- **发布包构建器** `tools/Build-Release.ps1`：自动读版本 → 跑 CI → `git archive` 源码树 →
  追加四份 PDF 与 PPT → 生成 `MANIFEST.txt` / `SHA256SUMS.txt` → 打 zip 并输出 SHA256。
- **《使用指南》附录 D**：懒人路径——把 `AGENTS.md` 交给 DeepSeek Harness / 腾讯 WorkBuddy / 字节 Trae。
- **卸载器** `computer/Uninstall-Aegis.ps1`：默认预览、先备份任务 XML、保留数据，`-Confirm` 才执行。

### 测试
- 自动化测试 **62 → 118（Pester）→ 143（+25 Python）**：
  - `tests/Production.Tests.ps1`（44 项）：白名单匹配、进程判定、受保护路径、回执哈希链、SBOM 排除规则、注入扫描、安全契约；
  - `tests/Hardening.Tests.ps1`（12 项）：360 哨兵/清创/拦截/演示脚本的回归；
  - `tests/test_console.py`（25 项）：控制台路径、JSONL 解析、日志读取、**资源路径防穿越**、路由分发。
- 本地 CI **5 → 6 步**（新增 Python 单元测试；解释器探测会先验证 `--version`）。

### 修复
- **`asset_path()` 目录穿越**：`../secret.txt` 可逃出 assets 目录；改为 `basename` 归一化（3 行），并加 3 条穿越用例。
- **文档假命令**：`使用指南` 曾写 `Deploy-All.ps1 -Uninstall`（该参数不存在），改为真实卸载器。
- **CI 脚本 BOM 丢失**：脚本化改 `.ps1` 时丢 BOM 会导致 PowerShell 5.1 按 ANSI 读取、中文乱码语法崩；已修复并重申规则。

### 文档与发布
- 新增 `docs/benchmark.md`（三窗口实测：吞吐 85–89 事件/秒、Sysmon 19 MB、CPU 占空比 1.2%，并**标注 2000 条采集上限**）。
- 新增 `docs/赛道拆解-20个入围项目.md`、`docs/扩展规则.md`、`docs/事件复盘-360-回归.md`。
- README 新增「一键演示」「和别的方案比」「比赛结束后的收尾：测试 62 → 143」章节；英文 `README.en.md`。
- 演示视频 **v16（7 分 06 秒）**：s13 旁白更新为「补到 143 项，还顺手修了三行真正的漏洞」。
- 发布包可一键安装：解压到 `C:\Ops` → 右键 `install.cmd` 以管理员运行 → 打开控制台。

## [v1.4.4] - 2026-11-01

### 实测：自己对自己执行一次 IFEO 劫持（真实捕获）
在本机真实执行 `reg add "...\Image File Execution Options\sethc.exe" /v Debugger /d cmd.exe`
（ATT&CK T1547.001 教科书手法），结果：

| 层级 | 结果 |
| :--- | :--- |
| Windows Defender | 弹出「发现威胁」——第一层防御生效 |
| Sysmon | 采集到 EventID 13 注册表写入（TargetObject / Details 完整） |
| **Aegis R16** | **命中并落 HIGH 告警**（12:06:04 / 12:06:17 两条），控制台可见 |

### 修复（这次实测直接暴露的两个真 bug）
- **Sysmon 未采集 IFEO**：配置只含 `\CurrentVersion\Run`，导致 R16 的 IFEO 分支形同死代码。
  已补 `Image File Execution Options` 与 `\Winlogon\` 采集项并复测通过。
- **免疫白名单从未生效**：`Load-Immunity.ps1` 是函数库，检测器却用 `&` 直接调用（不返回值），
  白名单恒为空。改为 dot-source + `Get-ImmunityTolerance` 后：白名单加载 **45 进程 / 19 路径 / 22 命令行模式**，
  单次检测**压制 1,396 条自我噪声、0 误报**。

### 媒体与文档
- 作品介绍 PDF：第十一章新增实测证据图（控制台原始截图）。
- 答辩 PPT：新增第 11 页「实测：我自己执行了一次 IFEO 劫持」（共 16 页）。
- README：新增「实测证据」章节与截图。
- 演示视频 **v10（5 分 09 秒）**：新增实测场景。

## [v1.4.3] - 2026-11-01

### 新增（测试，生产代码零改动）
- **Pester 用例 53 → 62**：新增 `Get-RandomInt`（金丝雀随机源）与 `Get-ProcessTreeIds`（进程树展开）两组单元测试。
- 采用**「源码提取函数定义 + 作用域内 dot-source」**方式测试：不执行生产脚本、不引入测试接缝、不改任何运行逻辑。
- 递归有效性用**确定性验证**：测试内自行拉起子进程，断言其出现在进程树中（替换原先依赖 explorer 子进程的不稳定用例）。

### 决策记录（为什么不做"100% 全函数覆盖"）
外部架构评审建议：已交卷版本不宜重构核心代码。本项目采纳该建议：
- **未采用** `-LoadOnly` 测试接缝：实测 `return` 在 dot-source 时会终止调用方文件，属高危改动，已回滚；
- **未重构** `Wallpaper-Guard` 判定逻辑：该脚本每 2 分钟运行、依赖系统状态，改动收益低于风险；
- 保留 `docs/TESTING.md` 的**诚实缺口清单**（副作用型/依赖系统状态/需拆分模块），明确写出"怎么补"。

### 验证
| 项目 | 结果 |
| :--- | :--- |
| 生产目录改动 | **0 个文件**（`git status` 可证） |
| 自测 | 16 / 16 |
| Pester | **62 / 62** |
| 计划任务 | 4 个全部 Ready |
| SBOM | 重新生成并校验通过 |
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
## [v1.4.1] - 2026-11-01

### 新增（工程化与开源治理补齐）
- **CI 流水线**：`.github/workflows/ci.yml`（GitHub Actions）+ `.workflow/ci.yml`（Gitee Go）。
- **本地 CI 执行器**：`tools/Run-Local-CI.ps1` —— 与 CI 等价，产出 `docs/ci/ci-report-<时间戳>.json` + `ci-report-latest.md` 入库，作为可审查的执行证据（本机实测 **5/5 通过，9.1 s**）。
- **架构文档** `docs/ARCHITECTURE.md`（分层视图 / 数据流 / 设计取舍 / 扩展点）。
- **测试文档** `docs/TESTING.md`（规则↔用例映射 + 未覆盖诚实清单 + 编写约定）。
- **发布流程** `docs/RELEASE-PROCESS.md`（语义化版本策略 + 10 步发布清单 + 打包脚本 + 回滚）。
- **路线图** `docs/ROADMAP.md`（阶段三/四 + 明确不做的事）。
- **版本一致性检查** `tools/Check-Version.ps1`（CHANGELOG / tag / SBOM / README 四处对齐，CI 门禁）。
- **规范文件** `.editorconfig`（PS1 强制 UTF-8 BOM）、`.gitattributes`（换行/二进制/导出策略）、`PSScriptAnalyzerSettings.psd1`。

### 修复
- SBOM 自引用问题：`sbom.json` 生成与比对均排除自身，否则写入后哈希变化导致永久校验失败。
- 本地 CI 报告序列化：PS 5.1 下 `@{ steps = @($List) }` 触发 `Argument types do not match`，改用 `.ToArray()`。
- `Run-Local-CI.ps1` 参数默认值用 `$MyInvocation` 在 param 阶段不可用，改用 `$PSScriptRoot`。

### 说明（关于 CI 平台）
Gitee Go 为**付费增值服务**且模板无 Windows/PowerShell runner；GitHub Actions 需镜像仓库。
因此采用「CI 定义 + 本地 CI 执行器 + 报告入库」的组合，保证可复现、可审查，且零成本。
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
## [v1.3.7] - 2026-11-01

### 变更（游击战战术按红队复盘加固）
- **敌进我退**：`Retreat` 改为**挂起整棵进程树**（按 `ParentProcessId` 递归展开），对抗多进程守护与互相重启。
- **敌驻我扰**：诱饵改为**稀疏文件**（逻辑 8–64 MB、物理近 0，`SparseFile` 属性验证生效），并按目标盘剩余空间**动态调整投放数量**（<5 GB 时最多 8 个），避免 SSD 写入负担。
- **敌退我追**：`Pursue` 优先调用微软签名的 **procdump**（规避内核 Hook 对 `MiniDumpWriteDump` 的篡改），未找到时回落自实现并在日志标注风险。
- **断网**：新增 `-BlockAllOutbound`（切换「阻止全部出站」策略）与 **`-Phase RestoreNetwork`**（一键复位 + 清理按程序规则），策略变更前后均写审计日志。

### 文档
- `docs/Threat-Model-APT-红队推演.md` 新增「6.1 对游击战战术的反制复盘与改进」，并诚实记录三项未解决项（WFP 需驱动、全阻断可被改回、进程树挂起存在竞态）。
## [v1.3.6] - 2026-11-01

### 新增
- **R16 注册表自启动写入规则**（T1547.001）：覆盖 `Run/RunOnce`、`Winlogon` 的 `Shell/Userinit/Notify`、`Explorer\Run` 策略项与 IFEO `Debugger` 劫持。补齐红队推演 攻击路径③ 指出的"注册表持久化无检测"缺口。
- **Pester 自动化测试套件**（`tests/`）：23 个用例覆盖 R1–R16 正反样例、免疫耐受压制、R5 上下文白名单、速率限制；`tests/Run-Tests.ps1` 自动适配 Pester 3/4/5。
- `Sysmon-Collector.ps1` 增加 `-LoadOnly` 开关：仅加载函数供测试引用，不执行主流程。

### 修复
- **R5 白名单改为路径模式匹配**：原先用绝对路径（当前用户），换用户/换机即失效；新增 `$script:R5ExcludePatterns` 覆盖任意用户的 `\AppData\Local\Temp\`、`\Windows\Temp\`、`\Downloads\`、`[A-Z]:\Temp\` 等。

### 测试结果
| 套件 | 结果 |
| :--- | :--- |
| 内置自测 `-SelfTest` | **12 / 12 通过** |
| Pester 套件 | **23 / 23 通过** |
| 真机复测（10 分钟窗口） | 采集 2,000 事件 / **0 条告警**（降噪持续生效） |
## [v1.3.5] - 2026-11-01

### 新增
- **红队推演文档**（`docs/Threat-Model-APT-红队推演.md`）：以定向 APT 视角建模 5 条攻击路径（致盲 Sysmon / 绕过规则 / 欺骗 FIM / 躲避金丝雀 / 反向利用信任链），逐条给出破绽、ATT&CK 编号、加固状态与残余风险。
- **Sysmon 自身完整性校验**（`computer/Verify-SysmonIntegrity.ps1`）：比对配置哈希、二进制哈希、服务与驱动状态、事件通道是否被禁用、注册表服务参数；计划任务 `AegisSysmonIntegrity` 每 30 分钟执行。
- **反侦察金丝雀**（`computer/Rotate-Canaries.ps1`）：轮换时随机化文件名、大小（1–10 MB）、文件头 Magic、修改时间，内容高熵不可压缩，抵抗勒索软件的"反蜜罐"聚类分析。
- **AI 协作安全边界**（`docs/AI-协作安全边界.md`）：7 类破坏性操作必须人工二次确认，并登记本项目的实际确认记录。
- **红队推演章节**：作品介绍文档新增第十二章、答辩 PPT 新增第 9 页、演示视频新增场景。

### 修复
- `Rotate-Canaries.ps1` **此前在部署目录中缺失**（README 与计划任务引用了不存在的文件），本次补齐。

### 变更
- 作品介绍 PDF 增至 **15 章**（1.66 MB）；答辩 PPT 增至 **14 页**；演示视频更新至 **v7（3 分 00 秒）**。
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
## [v1.3.0] - 2026-10-31

### 新增
- **Web 控制与调度中心**（`web/`）：纯 Python 标准库实现，零第三方依赖，本地 `127.0.0.1:8808`，离线可运行。
  - 实时资源（CPU / 内存 / C 盘 + 历史趋势）、进程全量搜索与结束、事件流聚合；
  - 计划任务启停、WatchdogSvc 服务控制、守护进程一键重启；
  - 免疫耐受加白 / 预览 / 回滚，日志关键字过滤，Markdown 巡检报告导出；
  - 可携带设计：`--ops-root` 探测防御系统根目录，未连接时降级为只读视图。
- 开源治理文件：`CONTRIBUTING.md`、`SECURITY.md`、`GOVERNANCE.md`、`CODE_OF_CONDUCT.md`、`.gitee/` Issue 与 PR 模板。

### 变更
- README 新增「控制与调度中心」「贡献与治理」章节；作品介绍文档补充项目背景、应用场景、创新点与控制台章节。

## [v1.2.0] - 2026-10-31

### 新增
- **游击战响应引擎** `Guerrilla-Response.ps1`：敌进我退（NtSuspendProcess 挂起 + netsh 断网）、敌驻我扰（认知欺骗诱饵）、敌疲我打（独占锁 + SHA256 + 隔离区 + 占位符）、敌退我追（内存 Dump + 威胁情报 + WinSCP 云端上传）。
- **服务级看门狗** `WatchdogSvc`（NSSM 包装），不依赖计划任务。
- **Deep-Cleaner**：安全深度清理（白名单 + 预览/执行 + 大文件扫描）。
- **RotateCanaries**（每小时轮换诱饵）+ **MonthlyDeepClean**（每月 1 号 04:00）计划任务。
- Deploy-All 自动下载 NSSM。

### 变更
- 重新设计品牌视觉（墨+铜 / 墨+青），新增 SVG 全套 + favicon。

### 修复
- 修正 FIM 告警阻塞问题（改为非阻塞蜂鸣）。

## [v1.1.0] - 2026-10-31

### 新增
- 免疫耐受清单 `immune-tolerance.json` + 公共加载模块 `Load-Immunity.ps1`；
- 白名单生命周期工具 `Add-ImmuneTolerance.ps1`（预览/新增/回滚/热生效）；
- 完整性监控 `Verify-ImmuneTolerance.ps1`（FIM）；
- 提示词注入扫描器 `Scan-PromptInjection.ps1`；
- 动态诱饵 `Rotate-Canaries.ps1` + `canaries.json`。

## [v1.0.0] - 2026-10-31

### 新增
- 双沙箱架构（computer 本地 / server 阿里云）；
- Guardian / PopupBlocker / Monitor / Cleaner / Watchdog；
- Deploy-All 一键部署；
- Git 基线。