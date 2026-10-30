<div align="center">

# 🛡️ Aegis-Immune

### 双沙箱免疫安全中枢 · Immune Security Hub (ISH)

**分层 · 特异 · 自愈 · 有记忆 · 可审计**

[![PowerShell 5.1](https://img.shields.io/badge/PowerShell-5.1-5391FE?logo=powershell&logoColor=white)](https://microsoft.com/powershell)
[![Windows](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6?logo=windows&logoColor=white)](https://www.microsoft.com/windows)
[![Architecture](https://img.shields.io/badge/Architecture-Dual--Sandbox-8A2BE2)](#)
[![Immune Memory](https://img.shields.io/badge/Immune%20Memory-Git-F05032?logo=git&logoColor=white)](#)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

</div>

---

## 🧬 一句话

> **把人体免疫系统，装进你的电脑。**
>
> 分层防御、特异性识别、免疫自稳、免疫记忆——且**绝不"免疫失调"**。

## 🏗️ 架构

```
┌──────────────────────────┐        ┌──────────────────────────┐
│  computer 沙箱（本地 PC）  │        │  server 沙箱（阿里云 ECS） │
│  Guardian · PopupBlocker  │        │  OpenCanary 蜜罐            │
│  Monitor · Cleaner        │        │  日报分析 · 源码审计        │
│  Watchdog · gdrive-imm.   │        │                            │
└────────────┬─────────────┘        └────────────┬─────────────┘
             │                                    │
             └────────  WireGuard（单向）  ────────┘
                      仅传日志，物理隔离
```

## ⚡ 核心特性

| 🧬 免疫概念 | 🛡️ 工程实现 |
| :--- | :--- |
| 三道防线 | 边界拦截 → 通用查杀 → 精准防御 |
| 免疫耐受 | `immune-tolerance.json` 统一白名单 |
| 免疫自稳 | `Watchdog` 守护进程，死即拉起 |
| 免疫监视 | `Monitor` + 服务器脚本审计 |
| 免疫记忆 | Git 版本控制白名单与脚本 |
| 防免疫失调 | 默认仅告警、限定目录、人工确认 |

## 🚀 快速开始

```powershell
# 1. 一键部署（9 个文件 + 7 个计划任务）
powershell -ExecutionPolicy Bypass -File C:\Ops\computer\Deploy-All.ps1

# 2. 加白名单（自动提交 + 热生效）
C:\Ops\computer\Add-ImmuneTolerance.ps1 <进程名>

# 3. 预览 / 回滚
C:\Ops\computer\Add-ImmuneTolerance.ps1 <进程名> -Preview
C:\Ops\computer\Add-ImmuneTolerance.ps1 <进程名> -Undo
```

## 📦 组件

- **Guardian** — 流氓进程查杀
- **PopupBlocker** — 弹窗拦截
- **Monitor** — 健康监控
- **Cleaner** — 定期清理
- **Watchdog** — 自愈
- **Deploy-All** — 一键部署 / 重装恢复
- **immune-tolerance.json** — 免疫耐受白名单
- **Load-Immunity.ps1** — 白名单公共读取模块
- **Add-ImmuneTolerance.ps1** — 白名单生命周期管理

## 📚 文档

- [免疫安全中枢 · 项目介绍](./免疫安全中枢-项目介绍.md)
- [免疫型安全防御体系设计白皮书](./免疫型安全防御体系设计白皮书.md)

## 📄 License

本项目采用 **Apache License 2.0** 开源许可证，详见 [LICENSE](./LICENSE)。