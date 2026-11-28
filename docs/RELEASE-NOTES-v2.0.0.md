# Aegis-Immune v2.0.0 发布说明

> 发布日期：2026-11-28
> 上一版本：v1.4.8
> 定位：把 v1 的「PowerShell 为主的源码包」重构为「**Windows 服务化 Python 引擎 + Electron 桌面客户端**」的可安装产品。
> **功能等价优先**：19 条检测规则的判定条件、正则、端口集合、名单逐字保持，不新增检测能力、不改阈值。

---

## 一、为什么有这个版本

v1.4.8 的 Release 附件 `Aegis-Immune-v1.4.8-Release.zip`（4.4 MB / 378 文件）里
`.exe` / `.msi` / `.dll` / `.sys` 数量为 **0** —— 它本质是 `git archive` 出来的源码快照。
用户下载后要自己装 Python、解压到固定目录、右键管理员运行 `install.cmd`。

v2 要解决的就是这件事：**双击安装、双击打开、关窗后防护继续跑。**

---

## 二、架构变化

### v1（重构前）

- 采集与规则由 `computer/Sysmon-Collector.ps1`（79 个 `.ps1`）承担，靠**计划任务轮询**（`-Once -Minutes 20`）。
- 守护靠 `Guardian.ps1` 重装服务；提权靠计划任务「最高权限」。
- 监测器自身用 `powershell.exe -WindowStyle Hidden` 运行，为了不被自己的 R2 命中，
  不得不把 `powershell` 放进白名单 —— **为了让防御能跑而削弱防御**。

### v2（本版本）

```
┌──────────────────────────────────────────────┐
│  Session 0（无人登录也在跑）                    │
│  AegisEngine.exe    ← Windows 服务 / LocalSystem │
│    ├─ EvtSubscribe 实时订阅 Sysmon 通道          │
│    ├─ 19 条规则引擎（Python）                    │
│    ├─ 免疫耐受压制 + 速率限制                    │
│    ├─ 自愈巡检（服务 / 配置 / 通道）             │
│    └─ AI-CAP 收据链（含 HMAC 外部锚定）          │
│  AegisConsole       ← 控制台服务 / 127.0.0.1:8808 │
└──────────────────▲───────────────────────────┘
                   │ 127.0.0.1 + Header Token
┌──────────────────┴───────────────────────────┐
│  用户会话（普通权限）                            │
│  Aegis-Immune.exe（Electron）                   │
│    └─ 只读看板 / 告警浏览 / 证据链 / 受控操作      │
└──────────────────────────────────────────────┘
```

三条设计约束（已写入代码注释）：

1. **引擎不是 Electron 的子进程** —— UI 关闭、用户未登录时防护照常工作；
2. **UI 不继承引擎权限** —— Electron 以普通用户运行，通过 Token 访问接口，UI 被 XSS 拿下攻击面止步于接口层；
3. **权限只在安装时申请一次** —— 不每次启动弹 UAC，也不用计划任务「最高权限」绕过。

### 运行路径零 PowerShell（任务书 C2）

服务、采集、规则、自愈、安装逻辑全部 Python 实现。`.ps1` 仅作为运维排障脚本保留，
**不被服务 / 计划任务 / 安装包调用**，也不使用 `-ExecutionPolicy Bypass`。
本次还把最后一处运行时依赖清掉了：`installer/tasks.py` 的计划任务枚举/删除由 PowerShell 改为 `schtasks.exe` 参数数组。

---

## 三、检测能力：19 条规则等价迁移

| 项 | 结果 |
|---|---|
| 规则条数 | **19 条（R1–R19）**，与 v1 逐条对应 |
| 判定条件 / 正则 / 端口集合 / 名单 | **逐字保持**（26 个正则常量与 PS 源码逐字节比对一致） |
| 回放对比（41 个对抗用例） | `events=41`、命中 **24/24 逐条逐字段一致**，`by_rule` 与基线逐字相同 |
| 13 条已知绕过 | **保持绕过**（修复留给 v3，避免破坏对比基准） |
| 唯一允许的行为偏离 | `CmdScan` 取消 400 字符截断（P0-4）；因此 R2 命中由 2 变 3 |

**采集层**：与 PowerShell 版同机同时段对拍，60 秒窗口 **1549/1549 条逐字段零差异**；
8 类事件（1/3/7/8/10/11/13/25）全部可读，Session 0 环境验证通过。

**告警链路**：接入免疫耐受压制（含「高置信 R2 优先于白名单」）与速率限制
（同一维度 5 分钟内超 10 次 → 输出一条摘要并转入静默，文案与 v1 逐字一致）。

---

## 四、安全加固（四个 P0）

| 编号 | 缺陷 | 处置 |
|---|---|---|
| P0-1 | 进程终止命令注入 | 改为 PID + 镜像名双校验，`taskkill` 走参数数组，`name` 限 `[A-Za-z0-9_.-]{1,64}` |
| P0-2 | 零认证 + CSRF | 写操作强制 Header Token、同源 Origin / `Sec-Fetch-Site` 校验、只收 `application/json`、日志脱敏 |
| P0-3 | 哈希链无外部锚定 | 每日链头摘要写入独立 HMAC 锚点，整链重算返回 `CHAIN_ANCHOR_MISMATCH` |
| P0-4 | CmdScan 400 字符截断 | 全量读取命令行 |

每个 P0 都有**正向挡住**（断言副作用不存在）与**反向回滚变红**双份证据。
另修复 `uninstall --dry-run` 仍会真删计划任务的缺陷。

---

## 五、测试与覆盖率

| 层级 | 结果 |
|---|---|
| 单元测试（unittest） | **749 passed / 0 failed** |
| pytest L1 纯单元 + L3 回放 | **1183 passed / 0 skipped** |
| pytest L2 契约集成（`requires_admin`） | **7 passed** |
| 覆盖率（整体，`--cov-fail-under=85`） | **88.34%** |
| ├ `core/rules_win.py` | 100% |
| ├ `core/receipts.py` | 100% |
| ├ `collector/` | 99–100% |
| └ `web/console.py` | 95% |
| 19 条规则正负样本矩阵 | 19/19 正样本命中、19/19 负样本不命中 |
| flaky（全量连跑 20 次） | 20/20 一致 |
| `ruff check .` | 0 error |
| `mypy core collector web` | 0 error |

---

## 六、安装包

| 项 | 值 |
|---|---|
| 安装包 | `Aegis-Immune-Setup-2.0.0.exe`，**117 MiB** |
| 安装后 | **333.5 MiB**（engine 23.7 + Electron 本体 308.7 + locales 1.1） |
| 目录结构 | `Aegis-Immune.exe` + `resources/app.asar` + `resources/engine/`（PyInstaller `--onedir`，自带 Python 运行时） |
| 运行时依赖 | **用户机器不需要预装 Python** |
| 体积说明 | 主因是 Electron 45.5.0 单体 exe 就有 238.8 MiB；已裁掉多余 locales（55→2，省 47.7 MiB） |

**安装后实测**：`AegisEngine`（Session 0）与 `Aegis-Immune.exe`（用户会话）**分属不同会话**；
看板经 DOM 断言读到真实主机名 / 进程数 / 8 行计划任务（7/7 通过）；
只监听 `127.0.0.1:8808`；卸载后 `sc query AegisEngine` 返回 1060、无 `AegisV2*` 残留任务。

---

## 七、已知限制与残余风险（**如实列出，不做美化**）

1. **R7 / R17 / R19 缺少真机活体验证**：本机部署的 `aegis-sysmon.xml` 里
   `ImageLoad` 关闭、`CreateRemoteThread` 与 `ProcessTampering` 是空 `onmatch="include"`，
   事件 7/8/25 产出恒为 0，因此这三条规则在真机上**从未生效过**（v1 遗留缺陷，非 v2 引入）。
   v2 对这三类事件的**解析与判定已实现且有回放证据**，实时可达性待修配置（排 v3）。
2. **24 小时长稳未跑**：只有 32 分钟试跑，规则层差异 **0（0.0000%）**；
   24h 全量需在配置收敛后重跑。
3. **未在干净 Windows 上验证**：本机是 v1 生产环境，没有第二台干净 Windows 实例。
4. **Sysmon 卸载未在真机执行**：只实现代码 + dry-run 验证（不能停本机检测源）。
5. **未做代码签名**：SmartScreen 会提示未知发布者。
6. **安装包不自带 Sysmon**：仓库没有 Sysmon 二进制，安装器只做只读检测；干净机器需另行部署 Sysmon。
7. **`ruff` 的 0 是在本项目显式声明的规则集下成立**（`ruff.toml` 里 `BLE001`/`UP031` 等
   被 ignore 并逐条写了理由），不等于「所有 ruff 规则全通过」；`mypy` 只覆盖 `core collector web`。
8. **控制台令牌是本机单用户信任模型**：`%ProgramData%\Aegis-Immune\console.json` 对 `Users` 可读，
   能登录本机者即可调用接口 —— 它不是跨用户隔离。
9. **Pester 254 条未在 v2 树上重跑**（它测的是 `.ps1`；worktree 内的 `.ps1` 被执行会被 AMSI 拦截）。
10. **ReDoS 性能断言对 CPU 争用敏感**：空载 R3 约 79–81 ms（阈值 100 ms，余量约 14%），
    但机器被压满时会超 —— 属绝对阈值的物理上限。跑该测试时不要并发构建。

---

## 八、安装 / 升级 / 卸载

### 安装

1. 运行 `Aegis-Immune-Setup-2.0.0.exe`，一路下一步（**最多一次 UAC**）；
2. 桌面出现图标，双击打开看板（无黑窗、无地址栏、无二次弹框）；
3. 关闭窗口 → 托盘常驻，告警继续记录；右键托盘「退出」才真正结束 UI。

安装后注册：`AegisEngine`（LocalSystem / 开机自启 / 崩溃 5-10-30s 自动恢复）、
`AegisConsole`（`127.0.0.1:8808`）、桌面与开始菜单快捷方式。

### 升级（v1 → v2）

- v2 安装到独立目录，**不覆盖** v1 的 `C:\Ops`；v1 的计划任务与脚本保持不动。
- v2 告警写 `%ProgramData%\Aegis-Immune\logs\`，**不污染** v1 的 `C:\Logs\Sysmon-Alerts.jsonl`。
- 确认 v2 稳定后，再按 v1 自带 `Uninstall-Aegis.ps1 -Confirm`（需人工确认）退役 v1。

### 卸载

`设置 → 应用 → Aegis-Immune → 卸载`，或运行 `Uninstall Aegis-Immune.exe`。卸载流程：

`sc stop` → `sc delete`（AegisConsole / AegisEngine）→ 清理 `AegisV2*` 计划任务 → 删残留目录。

**Sysmon 不会被卸载**（避免误伤其他依赖 Sysmon 的工具），需单独处理。
卸载后三项检查应干净：

```powershell
sc.exe query AegisEngine                                   # 应报 1060
schtasks /query /fo LIST | Select-String -Pattern "AegisV2"  # 应为空
```

---

## 九、证据与复现

- 完整验收报告：`docs/v2/Aegis-Immune-v2-报告.pdf`（24 页，文字可搜索）
- 状态总表：`docs/v2/STATUS.md`（阶段完成度 / 门禁 / 已知未完成项）
- 实施期发现：`docs/v2/findings.md`（环境与产品层面的实测事实）
- 各项证据原文：`docs/v2/pytest-L1.txt`、`pytest-L2.txt`、`coverage.txt`、
  `rule-matrix.md`、`p0-reverse.md`、`flaky-check.txt`、`soak-report.md`、`lint-report.md`

复现基线（需 v1.4.8 的 `computer/Sysmon-Collector.ps1` 与 `tests/fixtures/sysmon-evasion-cases.xml`）：

```powershell
python -m unittest discover -s tests -p "test_*.py"
python -m pytest -m "not requires_admin" -q --strict-markers
python -m pytest -m "requires_admin" -q --strict-markers
python tools/replay.py --xml tests/fixtures/sysmon-evasion-cases.xml --out docs/v2/replay-v2.json
python tools/diff-replay.py docs/v2/baseline/replay.json docs/v2/replay-v2.json
```

> 版本说明：本文件版本 `v2.0.0`；`v2.0.0` 的 git tag 由 `tools/Release.ps1 -Version v2.0.0`
> 在合入 `main` 之后创建（提前打 tag 会让仍处于 `v1.4.8` 的 `main` 版本一致性检查失败）。
