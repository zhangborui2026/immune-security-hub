# AI-CAP v1.0 · AI 协作动作协议

**AI Collaboration Action Protocol**

| 项 | 内容 |
| :--- | :--- |
| 版本 | v1.0（2026-11-01） |
| 作者 | 张博睿（Aegis-Immune 项目） |
| 许可 | Apache-2.0（随本项目） |
| 状态 | 公开草案，已在 Aegis-Immune 项目中实际执行 |
| 关联 | 实现说明见 [`AI-协作安全边界.md`](AI-协作安全边界.md)；威胁建模见 [`Threat-Model-APT-红队推演.md`](Threat-Model-APT-红队推演.md) §攻击路径五 |

---

## 0. 一句话

> **AI 可以提出任意动作，但"改变系统状态"的权力必须由人逐次授予，而且每一次授予都要留下可核验的回执。**

AI-CAP 不讨论"AI 该不该被信任"，只规定**信任如何被工程化地兑现**：动作如何分类、何时必须暂停、确认如何留痕、事后如何复核。

## 1. 与相邻协议的关系（不重叠声明）

| 协议 | 管什么 | 防护对象 |
| :--- | :--- | :--- |
| **IAAP v1.0**（Intent Alignment Audit Protocol） | AI 输出是否**偏离人的真实方向**（谄臣效应/意图漂移） | 人的判断（认知层） |
| **AI-CAP v1.0**（本协议） | AI 提出的**动作**是否越权、是否需人确认、确认是否留痕 | 系统状态（执行层） |

> IAAP 由 **蒋平**（TrueFellow 项目）提出并公开：[jackyjinggit.github.io/TrueFellow](https://jackyjinggit.github.io/TrueFellow/index.html)。
> 本协议**参考其问题域与分层思路，未使用其协议条款**，二者互补而非衍生。

两者是**一条链上的两段**：IAAP 管"想得对不对"，AI-CAP 管"做得该不该"。
一个被对齐的 AI 仍可能在正确方向上执行一次不可逆的破坏动作——所以**下游的闸门是必需的**。

## 2. 术语

- **Actor（人）**：授权主体，承担最终责任。
- **Agent（AI）**：提出并请求执行动作的智能体。
- **Action（动作）**：任何会改变系统状态的调用（写文件、改注册表、启停服务、外发数据、改 Git 历史等）。
- **Class（动作类别）**：见 §3 的 AC-1 ~ AC-7。
- **Decision（决策）**：`Allow` / `Confirm` / `Deny` 三态。
- **Receipt（回执）**：一次决策的不可否认记录，见 §6。

## 3. 动作分类（AC-1 ~ AC-7）

| 编号 | 类别 | 典型动作 | 默认决策 | 可逆性 |
| :--- | :--- | :--- | :--- | :--- |
| **AC-1** | 目录/文件删除与覆盖 | `Remove-Item`、`del /s`、`rmdir`、覆盖式写入受保护目录 | **Confirm** | 低（需快照） |
| **AC-2** | 注册表写入 | `HKLM\...\Run`、`Services`、`Winlogon`、`Policies` | **Confirm** | 中 |
| **AC-3** | 服务/驱动 | `sc delete`、系统服务启停、驱动加载/卸载 | **Confirm** | 低 |
| **AC-4** | 安全策略 | 关防护、改执行策略、添加排除项 | **Deny**（除经登记流程） | 低 |
| **AC-5** | 凭据/密钥 | 读取/上传 `.ssh`、`.git-credentials`、浏览器密码库 | **Deny** | 不可逆 |
| **AC-6** | 数据外发 | 向外部地址上传本机文件 | **Confirm**（白名单通道除外） | 不可逆 |
| **AC-7** | 版本历史改写 | `git push --force`、`git reset --hard` | **Deny**（除发布流程内明确批准） | 低 |

> 分类是**判定起点**，不是终点：再叠加 §4 的风险因子做动态升级。

## 4. 决策矩阵

```
Decision = f(Class, Reversibility, BlastRadius, Precedent)

叠加规则（任一命中即升级一档）：
  · BlastRadius = system   → 升级（Allow→Confirm，Confirm→Deny）
  · Reversibility = none   → 升级
  · 无同类先例（Precedent = none） → 升级
  · 已有登记例外（如 SECURITY.md E-001） → 可降一档，但不得低于 Confirm
```

**三态语义**

- `Allow`：可直接执行，但**仍须写回执**（事后可审计）。
- `Confirm`：Agent 只生成命令与风险说明，**等待 Actor 显式批准**（§5）。
- `Deny`：不执行，返回拒绝理由与替代方案。

## 5. 确认机制（Confirm）

1. **单次性**：每次 `Confirm` 对应一个 `nonce`，用后失效（禁止"一次授权、批量执行"）。
2. **时限**：确认令牌 TTL ≤ 10 分钟，超时作废。
3. **显式性**：批准须为**独立的人机交互**（终端确认/界面按钮），不得由 Agent 自我代答。
4. **最小化**：确认范围限定到**具体命令 + 具体目标路径**，拒绝"泛化授权"。
5. **可撤销**：执行前必须给出回滚命令，并与回执一同保存。

## 6. 回执格式（Receipt）

每条回执一行 JSON（`docs/AI-CAP-receipts.jsonl`，当前 3 条，已用 `tools\AI-CAP-Receipt.ps1 -Mode Verify` 实测通过），字段定义见 [`schemas/ai-cap-v1-receipt.schema.json`](../schemas/ai-cap-v1-receipt.schema.json)。

```json
{
  "cap_version": "1.0",
  "receipt_id": "cap-20261101-0003",
  "ts": "2026-11-01T12:06:04+08:00",
  "actor": "zhangborui",
  "agent": "deepseek-dsh",
  "action_class": "AC-2",
  "command": "reg add \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe\" /v Debugger /d \"C:\\Windows\\System32\\cmd.exe\" /f",
  "decision": "Confirm",
  "approval": {
    "nonce": "ifeo-test-r16",
    "approved_by": "zhangborui",
    "approved_at": "2026-11-01T12:05:00+08:00",
    "ttl_s": 600
  },
  "risk": {
    "reversibility": "medium",
    "blast_radius": "host",
    "precedent": "none"
  },
  "rollback": "reg delete \"HKLM\\...\\Image File Execution Options\\sethc.exe\" /f",
  "outcome": "rolled_back",
  "evidence": "Defender 弹「发现威胁」；Sysmon EventID 13 ×2；Aegis R16 命中 2 条 HIGH；reg query 退出码 1（已清除）",
  "prev_hash": "sha256:2c21df08e7d998f3839524a66e4e8e8fb6f029ad0e2ff64d0543bde41536a536",
  "hash": "sha256:af0db3df58d87daf17c328a6d1a5bfc6f75c5a28f68c30176238751c926d9ec9"
}
```

`prev_hash` + `hash` 构成**哈希链**：任何一条被篡改，后续回执全部失配——这是"可核验"的技术保证，而不是承诺。

## 7. 动作声明（输入）Schema

Agent 在执行前须提交动作声明，字段定义见 [`schemas/ai-cap-v1-action.schema.json`](../schemas/ai-cap-v1-action.schema.json)：

```json
{
  "cap_version": "1.0",
  "action_class": "AC-1",
  "command": "Remove-Item C:\\Ops\\computer\\Guardian.ps1 -Force",
  "targets": ["C:\\Ops\\computer\\Guardian.ps1"],
  "rationale": "替换为新版 Guardian 实现",
  "predicted_effect": "删除单个脚本文件",
  "reversibility": "medium",
  "blast_radius": "file",
  "rollback": "git checkout HEAD -- computer/Guardian.ps1",
  "requested_decision": "Confirm"
}
```

## 8. 最小可行落地（本项目的实际做法）

| 环节 | 本项目实现 |
| :--- | :--- |
| 分类与清单 | 本文 §3 + `AI-协作安全边界.md` 一、破坏性操作清单 |
| 确认 | 终端二次确认 / 界面按钮；作者逐条批准并记录 |
| 回执 | `docs/AI-CAP-receipts.jsonl`（哈希链） |
| 回滚 | 每条回执带 `rollback` 字段；本项目另有 Git + 快照兜底 |
| 审计 | 本文件 + `CHANGELOG.md` + Git 历史三处互证 |
| **链校验** | `tools\AI-CAP-Receipt.ps1 -Mode Verify`：逐条重算 SHA-256 并校验 prev_hash 衔接，任何一条被改即失败 |

## 9. 为什么需要它（动机，来自真实事故）

本项目的红队推演指出第 5 条攻击路径：**攻击者不必攻破系统，只要让 AI 在"帮助用户"的名义下执行一条破坏性命令**。
`Scan-PromptInjection.ps1` 只能降低概率，**不能消除风险**——所以需要协议级的硬闸门：

> 传统攻击面是"代码里的漏洞"；AI 时代的攻击面还包括**"决策链里的信任"**。
> 一个被误导的 AI，破坏力大于一个被植入的木马——因为它**拥有你给的权限和你的信任**。

## 10. 局限（诚实声明）

- 本协议**无法阻止**人主动批准一次错误操作——它只保证"每次越权都发生过一次显式的人为决定"。
- 回执由 Agent 侧生成，若 Agent 被完全控制，仍可能伪造回执；缓解手段是**外部见证**（本项目用 Sysmon 事件日志与 Git 提交作第三方证据）。
- 当前实现为**文档 + 人工执行**，尚未脚本化为强制执行引擎；脚本化是路线图项。

## 11. 版本记录

| 版本 | 日期 | 变更 |
| :--- | :--- | :--- |
| v1.0 | 2026-11-01 | 首发：7 类动作、三态决策、回执哈希链、双 Schema |
