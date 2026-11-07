# macOS 真机验证：2 分钟、任何人都能跑

> **不需要项目作者本人操作。** 任何一台 Mac（Intel / Apple Silicon 都行）跑一条命令，
> 把两个小文件发回来即可；我们用它跑离线解析，把"未验证"变成"已验证"。

---

## 1. 为什么需要真机

`adapters/macos/` 的解析器目前只用**构造样例**测过（45 项测试）。真实 `praudit -l` 输出在
字段顺序、时间格式、`argument` 下标、路径编码上可能有版本差异——这些只有真样本能暴露。
（Linux 侧就是这么发现"数字 syscall"坑的：离线样例全绿，真机第一跑 0 命中。）

---

## 2. 三步操作

```bash
# ① 取脚本（不需要 clone 整个仓库也可以，任选其一）
git clone --depth 1 https://gitee.com/zhangborui_2026/immune-security-hub.git
cd immune-security-hub

# ② 运行（会提示输入一次 sudo 密码；只读采集，不改系统配置）
bash tools/Verify-MacOS.sh --sanitize

# ③ 把输出目录里的两个文件发回
#     /tmp/aegis-bsm-<时间戳>/summary.txt
#     /tmp/aegis-bsm-<时间戳>/sample.txt
```

**脚本做什么**：检查环境 → 确保 `auditd` 运行 → 后台 `sudo praudit -l /dev/auditpipe` 采 ~6 秒 →
期间跑 4 条无害命令（写/删临时文件、`ls`、回环 curl）→ 停止采集 → 输出行数/sha256/事件统计。
默认 `--sanitize` 会把 `/Users/<你的用户名>` 和用户名替换为 `USER`。

**不会做什么**：不改 `/etc`、不装软件、不联网（只有 127.0.0.1 回环）、不驻留、不上传。

---

## 3. 预期输出（示意）

```text
# Aegis-Immune macOS BSM 采集
time       = 2026-11-07T01:50:00Z
os         = macOS 14.5 (arm64)
python3    = Python 3.11.6
praudit    = /usr/sbin/praudit
auditd     = running
样本行数     = 5000+
样本 sha256  = <64 hex>
事件头数量   = 800+
execve 次数  = 40+
open 次数    = 3+
connect 次数 = 1+
RESULT: PASS — 已采到真实 BSM 样本
```

若 `RESULT: FAIL`：常见原因是 SIP 限制或 `auditd` 被禁用（企业管控机常见）。
把 `summary.txt` 发回来即可，我们会记录这台机器的限制，而不是假装验证过。

---

## 4. 我们拿到样本后会做什么

| 步骤 | 产出 |
| :--- | :--- |
| 1. 用 `adapters/macos` 离线解析真实 `sample.txt` | 事件数、类型分布、命令行重建成功率 |
| 2. 与 `praudit -l` 的字段对照 | 修正字段位置/时间戳/argv 处理 |
| 3. 把样本（脱敏后）作为 fixture 入库 | `tests/fixtures/macos-bsm-sample.txt` + 回归测试 |
| 4. 更新文档 | `docs/platforms/macos.md` 增加"真机验证"章节与 sha256 |

---

## 5. 没有 Mac 的替代方案

| 方案 | 可行性 | 说明 |
| :--- | :--- | :--- |
| **借/找任意一台 Mac** | ✅ 最实际 | 2 分钟，脚本自动脱敏 |
| GitHub Actions `macos-latest` runner | ⚠ 本机无法访问 GitHub（443 被拦），且需要 GitHub 账号与公网仓库 | 若你有 GitHub 账号，我可以把 workflow 写好，你在网页上点一次即可 |
| 交流群求助 | ✅ 可选 | 把本文件"三步操作"贴出去，任何一位群友的 Mac 都能跑；**是否发群由你决定**（你之前说群里不用管，我不会主动发） |
| 保持"未验证" | ✅ 诚实兜底 | 文档已明确标注；Tier 2 只读，误报代价可控 |

---

## 6. 一句话

> 不是"他必须亲自跑"，而是"**任何一台 Mac 跑 2 分钟**"。
> 没有 Mac 就明说"未验证"——**写着未验证，比假装验证过安全**。

---

## 7. 排期（2026-11-07 确认）

朋友有一台 Mac，但**在公司、今天放假**，约定 **2026-11-09（周一）** 代为运行。
可直接转发给对方的三行版：

```text
有空时跑一下（2 分钟，只读采集，需一次 sudo 密码）：
git clone --depth 1 https://gitee.com/zhangborui_2026/immune-security-hub.git && cd immune-security-hub
bash tools/Verify-MacOS.sh --sanitize
跑完把 /tmp/aegis-bsm-<时间>/summary.txt 和 sample.txt 发回即可。不改系统、不联网、不上传。
```

- 收到样本前：macOS 一律标「**未真机验证**」，v1.4.6 说明里也如实写"周一补验"。
- 收到样本后：用 `adapters/macos` 离线解析 → 修正字段 → 脱敏样本入库为 fixture →
  把 `docs/platforms/macos.md` 改为「已验证（macOS 版本/机型/digest）」→ 写进 v1.4.7 说明。

---

## 8. 给朋友的【一次性完整版】（可直接整段转发）

> 背景：用户 **周日 16:00 起离线**，且周一至周五晚上也不在线，所以这一版要**一次做完、无需追问**。

```text
【Aegis-Immune macOS 验证 · 2 分钟 · 只读】
1) 打开终端执行：
   git clone --depth 1 https://gitee.com/zhangborui_2026/immune-security-hub.git
   cd immune-security-hub
   bash tools/Verify-MacOS.sh --sanitize
   （会要一次 sudo 密码；只读 BSM 日志，不改系统、不联网、不上传）

2) 跑完会显示 /tmp/aegis-bsm-<时间>/，请把其中两个文件发回：
   summary.txt  和  sample.txt
   （脚本已自动把用户名/主机名替换成 USER 占位符）

3) 报错不用排查，把终端最后 20 行发回即可：
   · 缺 praudit     → xcode-select --install 后重跑
   · audit -s 失败  → 再跑一次；仍失败就只发 summary.txt（说明是公司管控机）
   · 权限被拒       → sudo bash tools/Verify-MacOS.sh --sanitize

4) 不想 clone 整个仓库：只下载 tools/Verify-MacOS.sh 一个文件，bash 它即可（脚本自包含）。
```

### 对方只做这 4 步就够；我这边收到后一次完成：

| 步骤 | 我做什么 |
| :--- | :--- |
| 1 | 用 `adapters/macos` 离线解析真实 `sample.txt`，记录事件数/命令行重建率 |
| 2 | 与 `praudit -l` 字段对照，修正字段位置/时间戳/argv |
| 3 | 脱敏样本入库为 fixture（`tests/fixtures/macos-bsm-sample.txt`） |
| 4 | 更新 `docs/platforms/macos.md`：从「未真机验证」改为「已验证（版本/机型/digest）」 |
| 5 | 写进 `v1.4.7` 发布说明（v1.4.6 已按"周一补验"如实标注） |

### 若朋友时间紧/无法完成

- 只要发回 `summary.txt`（哪怕 `RESULT: FAIL`）也算有效信息：能证明"这台机器受管控、audit 不可用"，我们会把它写进限制清单，而不是假装验证过。
- 没有样本就保持「未真机验证」——**不伪造**。
