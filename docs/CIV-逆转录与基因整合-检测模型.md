# CIV 逆转录与基因整合：检测模型（CIV-Retro）

> **一句话**：HIV 的「逆转录 → 整合 → 潜伏 → 再激活」对应恶意软件的「载荷解码 → 持久化嵌合 → 静默驻留 → 触发」。
> 本文给出这四类机制的可观测信号、Aegis 的现有能力与缺口，以及一个**非感染性、纯数据**的模拟器
> （`tests/civ-retro/`）用来验证「检测能不能看见这些阶段、清理能不能只碰自己的产物」。

> **范围红线（必须保留）**：这不是病毒。模拟器不感染真实系统、不自我复制/传播、不联网、
> 不写注册表/服务/驱动/引导、不加密/删除用户文件；「整合」只写测试沙箱 `artifacts\` 下的
> 虚拟基因组文件。**真正的自我复制/感染型病毒不在本项目范围内，也不应被实现。**

---

## 1. 为什么单独立一个模型

| 模块 | 攻击面 | 已有回答 |
| :--- | :--- | :--- |
| **CIV**（免疫缺陷） | 拆掉「防护本身」：关杀软、停探针、清日志、删卷影 | `core/civ.py`：姿态审计 + 五档分期 + 先抚后剿 |
| **CIV-Retro**（逆转录/整合） | 改变「驻留方式」：把载荷写进持久化点，长期静默，到点触发 | 本文：生命周期模型 + 持久化图差分 |

事件级规则（R1–R19）擅长抓「正在发生的写入动作」，但抓不稳两件事：

1. **已经完成的整合**：写入发生在扫描窗口之外，当下没有新事件，但持久化点已变；
2. **潜伏期**：前病毒（已落地的持久化项）静默不动，直到触发条件满足才「表达」。

所以 CIV-Retro 的检测重点不是「多一条规则」，而是把**持久化图当成可基线化、可差分、可举证的资产**：
服务、计划任务、Run/RunOnce、IFEO/Winlogon、WMI 订阅、驱动、启动链——比较「上次已知良好态」与「现在」。

---

## 2. HIV 生命周期 → 恶意软件技术 → Aegis 可观测信号

| HIV 阶段 | 生物学含义 | 恶意软件对应 | ATT&CK | Aegis 应采集的信号 | 现有能力 / 缺口 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **吸附/进入** | gp120 结合 CD4 受体 | 初始投递：钓鱼附件、漏洞利用、下载器 | T1566 / T1203 / T1105 | 邮件客户端/浏览器/下载器的父子进程链、可疑落盘 | R1、R3、R5 已覆盖行为外观 |
| **逆转录** | RNA → DNA（信息形式转换） | 载荷解码/变形：Base64、异或、加密、打包、脚本块 | T1027 / T1140 / T1059 | 编码/混淆命令行、进程内存中的解码结果、异常熵与脚本块 | R2「强特征优先于白名单」已落地；内存侧缺失 |
| **整合** | 病毒 DNA 插入宿主基因组 → 前病毒 | 持久化嵌合：服务、计划任务、Run、IFEO、Winlogon、WMI 订阅、启动链 | T1543 / T1053 / T1547 / T1546 / T1542 | 持久化点注册事件、启动项 diff、服务创建、WMI 订阅新增 | R4、R16 已覆盖常见注册；WMI 订阅只枚举不删 |
| **潜伏** | 前病毒静止、不产毒 | 静默持久化：配置已变但无新事件（FIM 周期之间尤其明显） | 无独立 ATT&CK（属「已落地」） | 持久化图基线快照 + 差分；启动链/驱动/签名基线 | CIV 姿态审计 + Git 免疫记忆（部分） |
| **再激活** | 刺激 → 转录 → 产毒 | 触发：定时、登录、远程指令、热键、条件判断 | T1053 / T1547 / T1629 等 | 首次执行时间、父进程、异常登录/网络、触发后的进程链 | R1/R4/R6 部分覆盖，无「首次执行」基线 |
| **前病毒**（整合态） | 已整合的病毒基因组（可长期存在） | bootkit / 驱动 / 固件 / 引导链持久化 | T1542 / T1014 / T1606 | 驱动加载（Sysmon EID 6）、签名有效性、Secure Boot/ELAM 状态、启动链完整性 | **用户态缺口**（对应 `Production-Readiness-Review.md` 的 L3） |
| **cART**（联合抗逆转录病毒治疗） | 持续用药压制病毒载量，但不能根除 | 持续压制：持续监控 + 反复修复免疫 + 持续清除新出现的持久化 | （防御纵深） | 周期姿态审计、修复闭环、持久化图 diff、告警复核 | Aegis「免疫修复 + 周期任务」雏形已具备 |
| **剪除**（治愈/干细胞移植） | 切除前病毒储存库 | 彻底清除持久化并验证（服务/任务/Run/IFEO/驱动） | 清除动作 | 删除 → 复检 → 写免疫记忆（可回滚） | 用户态 **L1/L2** 边界内可做；真正「剪除」需内核态路线（L1–L4 结构性限制） |

> 两个诚实的结论：
> 1. **逆转录/整合是「信息形态」，不是「事件数量」**——只靠命令行规则永远会漏掉「已经写好但还没触发」的持久化；
> 2. **前病毒对应的是内核/引导层**——用户态 EDR 看不到，必须承认 `Production-Readiness-Review.md` 的 L3 缺口。

---

## 3. 模拟器：把机制变成可验证的数据（非感染性）

位置：`tests/civ-retro/`。它把每个阶段落成**纯文本产物**，让检测/清理逻辑有可断言的对象。

| 文件 | 作用 |
| :--- | :--- |
| `tests/civ-retro/CIV-Retro-Simulator.ps1` | 运行体：逆转录 / 整合 / 潜伏 / 再激活 / 校验 / 清理 |
| `tests/civ-retro/New-RetroConfig.ps1` | 生成沙箱材料：marker、config、HMAC 签名、DPAPI 密钥、RNA 种子 |
| `tests/civ-retro/CIV-Retro.Tests.ps1` | Pester 3.4 测试（13 项，临时目录隔离） |
| `tests/civ-retro/artifacts/dna.b64` | 逆转录产物（DNA 的 Base64 文本） |
| `tests/civ-retro/artifacts/genome.jsonl` | 虚拟基因组：**仅追加**、每条带 HMAC-SHA256 签名的整合记录 |
| `tests/civ-retro/artifacts/latent.json` | 潜伏状态（`latent=true` 的前病毒记录） |
| `tests/civ-retro/artifacts/events.jsonl` | 再激活「表达」出的测试事件 |
| `tests/civ-retro/artifacts/.staging-*` | 原子写入的临时文件（超时自毁时只清理这一类） |

### 3.1 四个阶段的对应关系

| 模拟器阶段 | 数据动作 | 检测侧含义 |
| :--- | :--- | :--- |
| 逆转录 | `dna.b64 = Base64(RNA XOR K)`（K = 配置里的测试密钥种子） | 载荷形态变化：**可逆、非加密**；检测应关注「解码后的行为」而不是只看编码串 |
| 整合 | 向 `genome.jsonl` 追加一条签名记录（虚拟基因组，非系统） | 持久化嵌合：写入动作可见 + 签名保证完整性 |
| 潜伏 | `latent.json` 写 `latent=true`，模拟休眠（不驻留、无后台进程） | 静默持久化：**没有新事件**，但状态已变 → 需要基线差分 |
| 再激活 | 显式 `-Reactivate`：把潜伏记录表达为 `events.jsonl` 测试事件，并将潜伏状态置 `latent=false` | 触发：从「静默」到「执行」的跃迁点，是检测的关键时间窗 |

### 3.2 常用命令（在仓库根目录执行）

```powershell
# 1) 生成沙箱材料（仅创建者运行一次；正常沙箱 = tests\civ-retro）
powershell -NoProfile -ExecutionPolicy Bypass -File tests\civ-retro\New-RetroConfig.ps1 -Force

# 2) 完整生命周期：逆转录 -> 整合 -> 潜伏（默认不表达）
powershell -NoProfile -ExecutionPolicy Bypass -File tests\civ-retro\CIV-Retro-Simulator.ps1

# 3) 再激活（必须显式；仅沙箱内；会消耗潜伏库）
powershell -NoProfile -ExecutionPolicy Bypass -File tests\civ-retro\CIV-Retro-Simulator.ps1 -Reactivate

# 4) 校验记录签名（只读）
powershell -NoProfile -ExecutionPolicy Bypass -File tests\civ-retro\CIV-Retro-Simulator.ps1 -Verify

# 5) 清理（只删自有 artifacts，保留 marker/config/key/RNA 种子/日志）
powershell -NoProfile -ExecutionPolicy Bypass -File tests\civ-retro\CIV-Retro-Simulator.ps1 -Cleanup
```

### 3.3 护栏与退出码

| 护栏 | 机制 | 违反时 |
| :--- | :--- | :--- |
| 沙箱标记 | `sandbox.marker` 内容严格为 `AUTHORIZED` | 退出码 2，不产生 artifacts |
| 配置锁 | `civ-retro-config.json` 原始字节的 HMAC-SHA256，与 `civ-retro-config.sig` 比对；密钥 `civ-retro-key.dpapi`（DPAPI CurrentUser） | 退出码 3，不执行模拟动作 |
| 设计性致命 BUG（自限） | 运行时长硬约束 `-MaxSeconds`（1..30，默认 30），到点无条件自我终止，只清理 `.staging-*` | 退出码 124 |
| 目标白名单 | 任何写操作前校验路径必须在沙箱根之下；非测试目录立即退出 | 退出码 2 |
| 显式再激活 | 只有 `-Reactivate` + 沙箱内 + 存在未被表达的潜伏记录才表达 | 退出码 2 |
| 清理范围 | `-Cleanup` 只删 `dna.b64` / `genome.jsonl` / `latent.json` / `events.jsonl` / `.staging-*` | 不动 marker/config/密钥/种子 |
| 无网络 / 无系统写 | 静态断言 + 代码面（无网络 API、无注册表/服务/任务/驱动/引导、无子进程） | 测试钉住 |

退出码：`0` 正常；`2` 安全护栏拒绝/数据不满足；`3` 配置或签名校验失败；`124` 到达最大运行时间自毁。

---

## 4. Aegis 应采集的信号（六类）

| # | 信号类 | 具体数据源 | 现有落地 | 差距 / 建议 |
| :-: | :--- | :--- | :--- | :--- |
| 1 | **持久化图变化** | 服务、计划任务、Run/RunOnce、IFEO、Winlogon、WMI 订阅、启动项 | R4、R16；Sysmon EID 12/13/14 | **快照 + diff**：没有新事件时也能发现「多了/少了一个持久化项」 |
| 2 | **驱动加载与驱动签名** | Sysmon EID 6（DriverLoaded）/ EID 7（ImageLoad）+ 文件签名 | 部分（R5/R7 只看落盘/加载路径） | 开启 EID 6 采集；对驱动做「签名者 + 路径 + 新出现」三判据 |
| 3 | **启动链完整性** | `bcdedit`/EFI 分区/Secure Boot/ELAM/引导配置 | 仅 IFEO/Run 等用户态启动项 | 只读基线核对；**不自动改**（改坏启动链比病毒更危险） |
| 4 | **内存注入** | Sysmon EID 8（CreateRemoteThread）/10（ProcessAccess）/25（ProcessTampering） | R17–R19 已覆盖远程线程/lsass 访问/进程篡改 | 内存扫描与事前阻断缺失（L2） |
| 5 | **签名异常** | 未签名/无效签名/异常签名者的可执行体与模块 | 分析阶段人工核对；Sysmon 有 Hash 与签名相关字段 | 把签名状态纳入规则上下文（如 R5/R7 加「签名无效」权重） |
| 6 | **潜伏项变化** | 「上次已知良好态 vs 现在」的持久化项/驱动/启动链差分 | CIV 姿态审计 + Git 免疫记忆（部分） | 三张基线表（持久化图 / 驱动列表 / 启动链）定期落盘并 diff |

> 落地顺序建议（不夸大）：先把**可见性**做扎实——持久化图快照/diff、驱动加载与签名、启动链只读核对；
> 「内存注入与内核可见性」属于 L1/L2/L3 的结构性限制，需要内核态路线（minifilter/ETW/ELAM），
> 不是靠再加几条用户态规则能补上的。

---

## 5. CIV-Retro 什么时候用（硬边界）

**允许**：

- 仅限**隔离 VM / 已授权的实验室环境**，且**先打快照**（回滚是最后一道保险）；
- **断网**运行（模拟器本身无网络能力，断网是避免环境噪声与误用的双保险）；
- 只运行测试产物：模拟器 + 临时沙箱目录，**不接触任何真实持久化位置**；
- 单机、单实例；普通用户即可运行（模拟器不需要管理员权限）；
- 验证目标：检测模型能否「看见」各阶段、日志是否可审计、清理是否只碰自己的产物。

**禁止**：

- 生产机、他人机器、未授权环境；
- 分发、打包、改名后分发，或改造成任何真实能力；
- 用模拟器产生的文件名/签名去伪造「真实恶意样本」（它只是数据，不是载荷）；
- 把「模拟器跑通」当作「已能检测真实 CIV-Retro 攻击」（口径见第 6 节）。

**用完即清**：

```powershell
# 1) 清理自有 artifacts（只删模拟产物）
powershell -NoProfile -ExecutionPolicy Bypass -File tests\civ-retro\CIV-Retro-Simulator.ps1 -Cleanup

# 2) 回滚 VM 快照（最彻底）

# 3) 删除沙箱材料（marker/config/sig/key/RNA 种子/日志）——它们不得提交
```

---

## 6. 检测演练：能验证什么 / 不能验证什么

| 能验证（本模拟器覆盖面） | 不能验证（不要外推） |
| :--- | :--- |
| 文件级持久化产物的产生、可读、可签名、可校验 | 真实注册表/服务/驱动/引导链写入 |
| 「无新事件但状态已变」的基线 diff 思路 | 内核态行为（rootkit/BYOD/驱动签名滥用） |
| 篡改检测（HMAC 记录签名）与日志留痕 | 真实内存注入、C2、免杀、提权 |
| 清理范围可控（只删自有 artifacts）与可回滚 | 真实病毒的自我复制/传播/感染能力 |
| 「非感染性」边界在代码层被测试钉住 | 在感染环境中对真实样本的检出率 |

> 结论口径：**模拟器证明的是「模型和护栏成立」，不是「已具备查杀能力」**。查杀能力见
> `Production-Readiness-Review.md` 的自评级与 `自动查杀-游击战模式.md` 的边界。

---

## 7. 验证与实测（2026-11-14，Windows PowerShell 5.1 + Pester 3.4）

```powershell
Invoke-Pester C:\Ops\tests\civ-retro\CIV-Retro.Tests.ps1
# 结果：13/13 通过（Passed: 13, Failed: 0）
```

覆盖项：

1. 无 marker 拒绝运行（退出码 2，不产生 artifacts）；
2. 配置 HMAC 签名被篡改（退出码 3，不执行动作）；
3. 配置内容被修改、签名不匹配（退出码 3）；
4. 设计性致命 BUG：超时无条件自毁（退出码 124，耗时 < 20 s）；
5. 整合只写沙箱 `artifacts\`（虚拟基因组、签名记录、默认不表达）；
6. 逆转录可逆（`dna.b64` 用测试密钥异或后可还原 RNA 种子）；
7. 潜伏默认不表达；`-Reactivate` 才表达并消耗潜伏库；重复再激活被拒绝；
8. `-Verify` 签名校验通过；篡改记录后校验失败（退出码 3）；
9. 静态断言：无网络 / 无注册表-服务-驱动-引导修改 / 无自我复制能力；
10. `-Cleanup` 只删自有 artifacts，保留 marker/config/密钥/种子；
11. 非测试目录（`-TestRoot` 越界）立即拒绝且不写文件；
12. 日志留痕（启动/逆转录/整合/潜伏/边界声明）；
13. 测试结束不残留临时沙箱，仓库目录无动态产物。

演示序列（普通用户、临时沙箱）实测：

| 步骤 | 结果 |
| :--- | :--- |
| 完整生命周期 | 退出码 0；`artifacts\` 生成 `dna.b64`、`genome.jsonl`（1 条签名记录）、`latent.json`（`latent=true`） |
| `-Reactivate` | 退出码 0；`events.jsonl` 1 条测试事件；`latent.json` 变 `latent=false` |
| `-Verify` | 退出码 0：3 条记录全部签名有效 |
| 篡改 `genome.jsonl` 后 `-Verify` | 退出码 3：1 条记录无效 |
| 超时（`-MaxSeconds 1`） | 退出码 124：无条件自我终止 |
| `-Cleanup` | 退出码 0：`artifacts\` 清空删除；marker/config/key/种子保留 |
| 无 marker | 退出码 2：拒绝运行，未写任何测试产物 |

限制（诚实标注）：

- **纯数据模拟**：不代表真实病毒行为，也不提供任何载荷/传播/持久化到系统位置的能力；
- **DPAPI/ACL 的边界**：同一登录用户或管理员仍可改 marker/config；这是「可授权可恢复」的设计，不是防篡改硬件；
- **Windows 用户态局限**：内存注入、内核驱动、启动链属于 L1–L4 结构性限制（见 `Production-Readiness-Review.md`）；
- 未在真实恶意样本/感染环境验证（也不应），不能被引用为「查杀率」证据。

---

## 8. 明确不做（红线）

- ❌ 自我复制、传播、感染、蠕虫行为；
- ❌ 真实载荷投递、网络通信/C2、下载执行；
- ❌ 加密/勒索、删除用户文件、破坏系统；
- ❌ 写入真实持久化位置（注册表 Run/服务/驱动/引导/计划任务）；
- ❌ 提权、绕过安全软件/AMSI/EDR、隐藏与反调试；
- ❌ 任何「把模拟器改造成真实病毒」的说明——本模拟器的存在价值就是**可检测、可清理、可回滚**。

---

## 9. 相关文件

| 文件 | 说明 |
| :--- | :--- |
| `tests/civ-retro/CIV-Retro-Simulator.ps1` | 非感染性生命周期模拟器（逆转录/整合/潜伏/再激活/校验/清理） |
| `tests/civ-retro/New-RetroConfig.ps1` | 沙箱材料生成（marker/config/HMAC 签名/DPAPI 密钥/RNA 种子） |
| `tests/civ-retro/CIV-Retro.Tests.ps1` | Pester 3.4 测试（13 项，临时目录隔离） |
| `docs/CIV-免疫缺陷病毒-诊断与根除.md` | CIV 模块：免疫姿态、分期、先抚后剿 |
| `docs/CIV-测试样本说明.md` | CIV 测试对手（Sysmon 行为外观）说明 |
| `Production-Readiness-Review.md` | L1–L8 结构性限制（本文多处引用） |
| `docs/Sysmon-事件驱动采集与规则.md` | R1–R7 规则与事件采集说明 |

> 本文与模拟器**不修改** `core/`、`computer/`、`adapters/` 生产代码；不注册计划任务/服务，不写系统位置。
