# [一键安装] v1.4.5 · 从"能跑"到"能给 AI 装"

**发布日期**：2026-11-06
**主题**：这个版本不加新能力，只解决一件事——**怎么让别人（或别人的 AI）在 10 分钟内把它装好、验完、用起来。**

---

## 这个版本解决什么问题

v1.4.4 之前，装 Aegis-Immune 需要人读文档、敲命令、自己判断"装没装对"。
v1.4.5 把它变成**一条命令 + 一份验收报告**：

```powershell
powershell -ExecutionPolicy Bypass -File C:\Ops\Install-Aegis.ps1 -OpenConsole
```

装完会生成 `C:\Ops\INSTALL-REPORT.md`，八项验收逐条 PASS/FAIL，附证据。

---

## 新增

### 1. 一键安装器（`Install-Aegis.ps1` + `install.cmd`）

| 阶段 | 做什么 |
| :--- | :--- |
| 0 | 环境检查：Windows 10+ / 管理员（自动提权）/ PowerShell 5.1 / 磁盘 |
| 1 | 定位代码；缺失时可用 `-RepoUrl` 自动克隆 |
| 2 | 组件部署：**已有安装则跳过覆盖**（防止冲掉你的白名单）；`-ForceDeploy` 才重装，且会备份/恢复白名单 |
| 3 | 八项验收：守护进程 / 计划任务 / Sysmon / 自测 / 检测 / Pester / SBOM / 控制台 |
| 4 | 落盘 `INSTALL-REPORT.md`（Markdown 表格 + 证据） |
| 5 | 打印下一步，可选自动打开控制台 |

**幂等**：可重复运行；**安全**：默认不动数据；**如实**：失败项明确列出，不粉饰。

### 2. AGENTS.md —— 给 AI 智能体的详细说明书

不是"给人看的 README"，而是**给智能体看的执行规范**：

- 环境前置检查（含"没有 Python 也能跑"这类现实约束）
- 安装成功判据（8 条，每条给命令与期望输出）
- 操作目录分三级：**只读（随意）/ 需确认（改状态）/ 禁止（不可逆）**
- 故障树：控制台打不开、守护进程掉线、Sysmon 不运行、误报多、白名单失效……
- 汇报契约：保留命令原文、不编造结果、破坏性操作先给"影响 + 回滚"

> 一句话总结在里面：**"你要做的不是帮它变好，而是如实安装、如实验证、如实汇报。"**

### 3. 发布包构建器（`tools/Build-Release.ps1`）

一条命令产出可分发 zip：

```
读版本 → 跑 CI → git archive 源码树 → 追加 4 份 PDF + PPT
      → MANIFEST.txt + SHA256SUMS.txt → zip + SHA256
```

发布包内容（**面向使用者**）：源码树（含安装器）、`AGENTS.md`、使用指南 PDF、发行说明、`MANIFEST.txt` 与 `SHA256SUMS.txt`。
作品介绍 / 设计蓝图 / PRR / 答辩 PPT 属竞赛与评审材料，**默认不打进发布包**（构建时加 `-IncludeContestDocs` 才包含）。

### 4. 《使用指南》附录 D：懒人路径

> 不想敲命令？把 `AGENTS.md` 交给智能体：DeepSeek Harness / 腾讯 WorkBuddy / 字节 Trae。

### 5. 卸载器（`computer/Uninstall-Aegis.ps1`）

默认预览、先备份计划任务 XML、保留 `C:\Ops` 与 `C:\Logs`；`-Confirm` 才执行，`-RemoveFiles` 才删数据。

---

## 测试：62 → 143

| 套件 | 数量 | 覆盖 |
| :--- | ---: | :--- |
| 内置自测 | 16 | 合成事件端到端 |
| 规则回归 | 35 | R1–R19 正反样例 |
| 纯函数 | 27 | 事件标准化/白名单/速率/正则/随机 |
| 加固回归 | 12 | 360 哨兵/清创/拦截/演示 |
| 生产纯函数 | 44 | 白名单匹配、进程判定、受保护路径、回执哈希链、排除规则、注入扫描、安全契约 |
| Python | 25 | 控制台路径/解析/日志/**防穿越**/路由 |

本地 CI：**6 / 6**（新增 Python 单测步骤）。

---

## 修复

| 问题 | 影响 | 修复 |
| :--- | :--- | :--- |
| `asset_path()` 目录穿越 | URL 可能读到 assets 之外文件 | `basename` 归一化（3 行）+ 3 条穿越用例 |
| 文档里的假命令 `Deploy-All.ps1 -Uninstall` | 用户照做会失败 | 改为真实卸载器 |
| 脚本化改 `.ps1` 丢 BOM | PowerShell 按 ANSI 读，中文乱码、语法崩 | 修复并重申「.ps1 必须带 BOM」 |

---

## 升级方式

```powershell
# 已有安装：直接覆盖代码后跑安装器（幂等，不会动白名单）
git -C C:\Ops pull
powershell -ExecutionPolicy Bypass -File C:\Ops\Install-Aegis.ps1
```

## 校验（可复现）

```powershell
tests\Run-Tests.ps1                 # 118 Pester
python -m unittest discover -s tests # 25 Python
tools\Run-Local-CI.ps1              # 6/6
tools\New-Sbom.ps1 -Mode Verify     # 0 篡改 / 0 缺失
```

---

**一句话**：v1.4.4 证明了"它真的能抓到东西"；v1.4.5 证明了"别人也能真的把它装起来"。
