# 生产阻断项修复记录（2026-12-19）

> 对应审计报告：`Aegis-Immune v2.0.3 独立技术与生产就绪审计报告`。
> 本记录只陈述已经复现的结果；未完成的项明确标注“未关闭”，不把流水线已建立等同于证书已取得、时间已经过去或驱动已经验证。
> 修复分支：`fix/production-readiness-blockers`。

## 1. 状态总表

| # | 原阻断项 | 本轮状态 | 证据 / 剩余条件 |
| :---: | :--- | :--- | :--- |
| 1 | 测试与发布校验结果不可信 | **已关闭（仓库门禁）** | Python 1360 非管理员 + 7 管理员只读契约全部通过；Node 25/25；API 69/69；产品范围 `ruff`/`mypy` 0；CI 已加入 Python/Node/API 检查；README 已改为当前口径。Gitee Go 平台实跑尚待观察。 |
| 2 | 部署配置使 R7/R17/R19 不可达 | **已在本机关闭** | Sysmon 配置已应用；`Image loading: enabled`；EID 7/8/25 均已实际产出，引擎分别产生 R7/R17/R19 告警（见 §2）。R7 采集范围限定 Temp/Downloads，仍是已知边界。 |
| 3 | 无真正的事前阻断 | **未关闭（外部条件）** | 本机无 WDK / MSVC / 代码签名证书；`driver/` 仍未编译、未签名、未加载。不能靠改文档或加规则“关闭”。 |
| 4 | 安装包未签名 | **未关闭（外部条件）；门禁已建立** | `Sign-Artifact.ps1` / `Test-ReleaseSignatures.ps1` 已落盘；当前 2.0.3 三件产物门禁结果 **FAIL（3/3 NotSigned）**。需要真实代码签名证书、Windows SDK、RFC3161 时间戳。 |
| 5 | 产品级验证不足 | **部分推进；未关闭** | 已新增离线规则评估器与 37 条合成冒烟集（100% Recall / 0% FPR，仅用于验证评估器）；24h/7d 长稳、干净 Windows 装机、独立标注集与真实误报基线仍未完成。Aegis 服务已于 23:02 重新启动，心跳运行中。 |

**结论不变：** 本轮把“可以立即闭环”的阻断项关闭了，但 **kernel 事前阻断、正式签名、24h/7d 与干净机验证** 仍未完成，因此仍不能宣称生产级 EDR。下一步应冻结“生产可用”表述，按 §5 继续关门。

## 2. Sysmon 配置修复与活体证据

### 2.1 改了什么

- `tools/sysmon/aegis-sysmon.xml`：
  - 新增受限 `ImageLoad`：只收集 `\Temp\` 与 `\Downloads\` 下的 `ImageLoaded`，避免全量 ImageLoad 磁盘/CPU 冲击；
  - `CreateRemoteThread` 由空 include 改为 `SourceImage contains ':\'`，保证 EID 8 可产出；
  - `ProcessTampering` 由空 include 改为 `Image contains ':\'`，保证 EID 25 可产出；
  - 删除重复的空 `<CreateRemoteThread>` 标签（XML 中不得出现重复事件标签）。
- `service/config.py`、`installer/install.py`：`include_image_load` 默认由 `false` 改为 `true`；
- `installer/__main__.py`：保留 `--include-image-load`，新增 `--no-image-load`（降载排障用）；
- 当前主机：更新 `engine-config.json` 与 baseline 的 `include_image_load=true` 及 `sysmon_config_sha256`，启动 `AegisEngine` / `AegisConsole`。

### 2.2 新配置哈希

`C:\Ops\tools\sysmon\aegis-sysmon.xml`：

```text
SHA256 af0cddf3ea8e6f7bc7ab6991333367ed4d160e9fe81e8cee35fbc31153924aef
```

`Sysmon64.exe -c` 实测：`Image loading: enabled`；`ImageLoad`、`CreateRemoteThread`、`ProcessTampering` 均有过滤规则；服务 `Sysmon64` / `AegisEngine` / `AegisConsole` 均为 Running。

### 2.3 规则活体复核

| 规则 | 输入 | Sysmon 事件 | 引擎结果 |
| :--- | :--- | :--- | :--- |
| R7 | 临时目录加载 `D:\Temp\aegis-test-version.dll` | EID 7，RecordID 5301004 | R7 告警，2026-12-19T23:02:54 |
| R17 | 临时副本 `aegis-r17-pwsh.exe` 对另一 PowerShell 进程创建远程线程（仅调用 `Sleep` 的良性测试） | EID 8，RecordID 5301325 | R17 告警，2026-12-19T23:03:34 |
| R19 | 第三方沙箱进程（Doubao sandbox 的 `pwsh.exe`）真实 `Image is replaced` 事件 | EID 25，RecordID 5301176 | R19 告警，2026-12-19T23:03:22 |

> 说明：R19 由本机真实第三方进程事件触发，不是本轮人为注入的进程镂空；这证明“事件面 + 归一化 + R19 + 告警落盘”已全链路打通。R7/R17 的测试是受控良性事件；没有执行真实恶意载荷。  
> 证据文件：`G:\05_Development\deliverables\aegis-live-verification.json`。

### 2.4 仍未解决的检测边界

- R7 只覆盖 Temp/Downloads，且 v1 采集器临时使用仍需 `-IncludeImageLoad`；`C:\ProgramData` 等路径加载仍未覆盖。
- 12 个公开变体中的多数关键字绕过仍未修复；本轮解决的是“部署可达性”，不是“检测稳健性”。
- AMSI、Script Block Logging、内存扫描、ETW 语义行为链仍缺失。

## 3. 测试、静态门禁与 CI 修复

### 3.1 独立复跑结果

| 检查 | 结果 |
| :--- | :--- |
| Python 非管理员 | **1360 passed，7 deselected，20 subtests passed** |
| Python 管理员只读契约 | **7 passed**（真实服务 / Sysmon / 注册表，只读） |
| 桌面端 Node 单元与协议 | **25/25 passed** |
| API 安全与边界 | **69/69 passed** |
| 产品范围 Ruff | **0**（`core collector service web installer tests tools`） |
| mypy | **0**（`core collector web`，17 个源文件） |
| 离线规则冒烟评估 | 37 条合成样本：TP 19 / FP 0 / TN 18 / FN 0；Recall 1.0，FPR 0.0；**仅证明评估器，不代表真实检出率** |

### 3.2 修复的测试契约

- 更新 `installer/tests/test_installer_console.py` 的双令牌夹具：
  - 管理令牌 ACL = SYSTEM/Administrators，无 Users；
  - 只读令牌 ACL = SYSTEM/Administrators + Users 只读；
  - `FakeAclBackend` 增加 `apply_read` / 按文件名返回 ACL；
  - 新增管理/只读两侧非合规 ACL 与失败回滚测试。
- 修复 Ruff 指出的未使用导入、`zip(strict=...)`、单元素切片等产品范围问题。
- `service/ai_providers.py` 为无官方存根的 `win32crypt` 增加类型忽略，`mypy` 清零。

### 3.3 CI 变更

- GitHub Actions（`.github/workflows/ci.yml`）新增 `python-desktop` job：
  - Python 3.13 + pytest/pywin32/ruff/mypy；
  - pytest 非管理员、Ruff、mypy；
  - Node 单元/协议、API 安全脚本。
- Gitee Go（`.workflow/ci.yml`）新增对应的 `python-desktop` stage。
- 旧的 Pester 254 仍属 v1 PowerShell 规则层，本轮没有重跑，不计入 v2 合计。
- README 的“1025 全绿”已改为当前 **1367 Python 测试**（1360 非管理员 + 7 管理员只读契约）口径，并新增 Node/API 计数。

## 4. 签名流水线与门禁

### 4.1 已落盘

- `tools/Test-ReleaseSignatures.ps1`：发布门禁，检查安装器、`Aegis-Immune.exe`、`AegisEngine.exe` 的 Authenticode 状态、时间戳、可选发布者；任一不满足退出码 1。
- `tools/Sign-Artifact.ps1`：用 `signtool` 对单个产物签名；支持证书库 thumbprint（EV 硬件令牌）或 PFX 环境变量；无证书/无工具时失败关闭。
- `tools/build-package.py`：
  - 新增 `--require-signing`；
  - 提供 `AEGIS_SIGN_PFX` / `AEGIS_SIGN_THUMBPRINT` 时，自动在 desktop 打包前签内层 `AegisEngine.exe`；
  - desktop 打包前 `--require-signing` 会校验 3 个产物。
- `desktop/electron-builder.yml`：设置 SHA256 签名与 RFC3161 时间戳服务器。
- `docs/RELEASE-SIGNING.md`：证书到位后的操作步骤与边界。

### 4.2 当前状态

本机无代码签名证书、无 `signtool.exe`。对 2.0.3 现有产物执行门禁：

```text
Aegis-Immune-Setup-2.0.3.exe                         NotSigned
Aegis-Immune.exe (win-unpacked)                      NotSigned
AegisEngine.exe (resources\engine)                   NotSigned
RESULT: FAIL (3 of 3 artifacts not release-ready)
```

证据：`G:\05_Development\deliverables\aegis-signature-gate-2.0.3.json`。

**未关闭：** 必须取得受信任的 Code Signing 证书（建议 EV/云 HSM），安装 Windows SDK，并让上述门禁真正通过。自签名证书只能作流程演练，不能关闭本条。

## 5. 未关闭项：还需要做什么

### 5.1 必须先拿到外部条件的两项

| 项 | 需要什么 | 关闭判据 |
| :--- | :--- | :--- |
| 内核事前阻断 | Windows SDK/WDK + Visual Studio C++ 工具链；EV 证书；测试签名环境；隔离 VM | `driver/` 编译通过；测试签名可在 VM 加载；`fltmc` 可见；拦截 `CreateFile` 实测；Driver Verifier 24h 无 BSOD；卸载/重装 10 次；Microsoft attestation/生产签名通过。**未通过前不得宣称事前阻断。** |
| 正式代码签名 | 受信任 Code Signing 证书；`signtool.exe`；可访问 RFC3161 服务 | 安装器 + 桌面端 exe + 内层引擎全部 Valid、带时间戳；`--require-signing` 返回 0；发布正文附签名证据。 |

### 5.2 验证类工作（本轮只能搭台，不能伪造结果）

1. **24h 与 7d 长稳**：建议先运行 24h 双跑，再根据结果安排 7d：
   ```powershell
   python tools\soak-v2.py run --hours 24 --cycle-minutes 5 --include-image-load `
     --workdir C:\Logs\soak\20261219-24h `
     --out C:\Logs\soak\20261219-24h\result.json `
     --out-md C:\Logs\soak\20261219-24h\report.md
   ```
   验收：流失败 0、事件处理无持续丢失、工作集稳态增长 <10%、CPU/磁盘在预算内、V1/V2 规则差异 ≤1%。7d 使用同一工具延长 `--hours 168` 并以服务心跳/日志留存为独立证据。

2. **干净 Windows 装机**：当前 Hyper-V 功能已启用但无 VM 与安装 ISO；需要准备干净 Windows 11 VM，在**无 Python、无 Node、无历史 C:\Ops** 的条件下运行安装器，验证：
   - 服务注册/启动、Sysmon 事件 7/8/25 可达、控制台可读真实数据；
   - 未安装 Python 也能运行引擎；
   - 卸载/重装/升级/回滚。

3. **独立标注集与真实误报基线**：
   - 采集真实背景流量（开发、浏览器、Office、编译、远程桌面等）并人工标注；
   - 加入真实攻击/红队样本与公开变体，测试集与训练/调参隔离；
   - 固定误报预算下的 Recall/Precision/FPR、每规则漏报、p99 延迟；
   - 当前 `tools/eval_rules.py` 只是评估骨架；37 条合成冒烟集不能当作生产指标。

### 5.3 其他生产化工作（本轮未做）

- **检测质量**：修复 13 条关键字规则的同义改写盲区；加入 Script Block Logging / AMSI / ETW 语义检测 / 内存扫描；R7 扩展到 ProgramData/Public 前必须评估误报与量。
- **响应安全**：建立误报基线与“只挂起不杀”默认；`auto-respond.local.json` 的 killRules 在验证前保持禁用；补误杀恢复/回滚演练。
- **AI 与 MoE**：当前仅外部 LLM 建议，不参与判定；MoE 尚无模型/门控/校准，不应宣传。AI 侧需补提示注入、数据最小化、隐私与成本评测。
- **平台化**：集中 C2、多租户、设备身份、RBAC、HA、灰度更新、SIEM 导出。单机控制台不能支撑企业多终端。
- **发布治理**：签名 tag、可复现构建、依赖锁定/漏洞扫描、SBOM 与发布包一致性、release notes 与 PRR 更新；Gitee/GitHub 分支保护与 CI 必需检查。
- **合规/运营**：独立第三方渗透测试、蓝队演练、事件响应 runbook、日志留存与隐私影响评估、等保/ISO 映射（不自行宣称通过）。
- **已知接口缺口**：`workspace` 权限下 `/api/ai/manage` 的 `scan` 仍接受 `approved/emergency`；应在接口层禁止 AI 工作区触发 Defender 实际修正（该问题在审计报告中列为 P1-4，本轮未改）。

## 6. 本轮改动文件

| 类型 | 文件 |
| :--- | :--- |
| 测试 / 配置 | `installer/tests/test_installer_console.py`、`service/tests/test_service_config.py`、`tests/test_sysmon_config.py`、`tests/test_eval_rules.py`、`tests/fixtures/rule-eval-smoke.jsonl` |
| 检测配置 | `tools/sysmon/aegis-sysmon.xml`、`service/config.py`、`installer/install.py`、`installer/__main__.py` |
| CI / 文档 | `.github/workflows/ci.yml`、`.workflow/ci.yml`、`README.md`、`docs/attack-matrix.md`、`docs/Sysmon-事件驱动采集与规则.md`、`docs/RELEASE-SIGNING.md` |
| 签名 / 打包 | `tools/Sign-Artifact.ps1`、`tools/Test-ReleaseSignatures.ps1`、`tools/build-package.py`、`desktop/electron-builder.yml` |
| 规则评估 | `tools/eval_rules.py` |
| 静态清理 | `service/ai_analyst.py`、`service/ai_providers.py`、`service/threat_demo.py`、`tests/test_ai_permissions.py`、`tests/test_asset_posture.py`、`tests/test_av_ai.py`、`tests/test_console_http.py`、`tests/test_console_threat_http.py`、`tests/test_console_token_policy.py`、`tests/test_desktop_threat.py`、`tests/test_threat_hunting.py`、`tools/oss_anchor.py` |

## 7. 结论

- **已关闭：** 测试/CI 口径、Sysmon 部署可达性（本机活体验证）。
- **已推进但未关闭：** 签名流水线与门禁、规则评估骨架、服务重新运行与心跳。
- **仍未关闭：** 内核事前阻断、正式代码签名、24h/7d 长稳、干净机安装、独立标注集与真实误报基线。
- 在最后三项（内核/签名/验证）关闭前，Aegis-Immune 仍应定位为**可运行、可审计、可试点的工程原型**，不是生产级 EDR。
