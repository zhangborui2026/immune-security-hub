# v1.4.8 发布说明

> 状态：**准备发布**（2026-11-21）。基线 v1.4.7（tag `c82b125`）。
> 主题：**CIV 受控根除 + 报表/自动化/安全加固**；平台矩阵不变，内核级（L4）与真机 VM 验证仍属路线图。

## 1. 本版重点

| 类别 | 内容 |
| :--- | :--- |
| **CIV 模块** | `core/civ.py` + `adapters/windows/civ.py` + `computer/Invoke-CIVResponse.ps1`：8 项免疫资产、免疫指数、五档分期、毒株 C1–C6；**先抚后剿、以抚为主、以剿为柱** |
| **受控根除** | 持久化（注册表/服务/计划任务）**先备份再删除→验证**；内存靶向（挂起→Dump→SHA256→强杀）；`-RollbackEradication` 回滚；本地哈希黑名单；`-AutoEradicate` 仍需 `-Apply -Confirm 剿` |
| **控制台 CIV** | `GET /api/civ` 只读诊断；`POST /api/civ/pacify` 仅回环 + `confirm:"pacify"`，**只抚不剿**；页面有 CIV 诊断卡片 |
| **R2 降噪** | PowerShell 不再按进程名整体放行；改为标准路径 + 受管脚本命令行白名单；编码/隐藏窗口优先告警（实测 `-EncodedCommand` 可命中） |
| **报表体系** | 服务器日报 JSON 键名对齐、BOM 容错、按日期回退、scp 重试；电脑日报/月报四份（中文名）、PDF；飞书月报推送 |
| **仓库自动化** | `tools/Repo-Automation.ps1` + pre-push Quick 门禁 + 每周 `AegisRepoCI` Full CI；Windows 更新前后基线快照脚本 |
| **材料更新** | 项目介绍 PDF 11 页 / PPT 16 页 / 视频 v4（5:06.90）；README、设计蓝图（2.7 硅基免疫学）与鸣谢表（7 个单位）同步 |

## 2. CIV：从"诊断"到"受控根除"

- **诊断**：免疫指数 0–100、五档分期（阴性/急性期/潜伏期/免疫缺陷期/免疫崩溃期）、C1–C6 毒株；
- **抚**：修（repair）/扰（contain）/证（freeze），全部无损、可自动；
- **剿的四道门槛**：已抚 ≥ 1 轮、同一镜像 ≥ 2 条证据、白名单健康、目标非禁区非系统目录；任一不满足退回抚并写明原因；
- **根除安全**：删除前必须生成备份（reg export / schtasks XML / sc qc），备份缺失或为空拒绝执行；删后验证；`-RollbackEradication` 可恢复；
- **内存靶向**：挂起进程树 → Dump → SHA256 → 强杀；哈希只写**本地黑名单**，不写 Defender 排除项（排除=放行，方向反了）；
- **不是病毒**：本版不新增任何可传播/自复制代码；`tests/civ-retro` 仅为**非感染性**逆转录/基因整合模拟器（虚拟基因组，沙箱内），仅用于红队验证。

## 3. 报表与自动化

- 服务器日报：键名 `total_events/unique_ips/top_ips/by_port/by_logtype/top_usernames` 对齐；坏 JSON/缺字段打印 `[ERROR]` 并在日报标注「服务器数据异常」；
- 月报四份中文名：`服务器攻击月报-YYYY-MM.pdf/.json`、`电脑攻击月报-YYYY-MM.pdf/.json`；每天 01:15 自动刷新；
- 电脑日报：Markdown/JSON/PDF，每天 08:00；
- 飞书：月报摘要推送（webhook 走环境变量，`--dry-run` 可预演）；
- 仓库自动化：push 前语法/版本/SBOM；每周日 21:00 完整 CI，报告 `C:\Logs\repo-ci\`；
- Windows 更新：`tools/WindowsUpdate-Snapshot.ps1 -Phase Pre|Post` 对比 Sysmon/Defender/防火墙/任务/加固。

## 4. 验证

- 测试：**853 项**（Pester 249 + Python 604），本地 CI **6/6**；
- 真实攻击技术验证：T1218 regsvr32 → R14、T1053 计划任务 → R4；T1059 编码命令在 R2 收窄后已可命中；
- 月报实测（截至 2026-11-21）：服务器 **330,842** 事件 / 覆盖 **20/30 天**（11-01~11-20）；本机 993 告警、自动查杀 8 次；
- Windows 11 **26H2** 升级后复验：Sysmon 完整性 PASS、Defender 实时 True、11+1 个计划任务恢复、防火墙 10 IP 规则保留、自身加固 PASS（BitLocker 仍为 WARN）。

## 5. 已知限制（如实）

1. **内核级（L4）/引导级根除未实现**：需自研驱动 + EV 签名；当前只有用户态 L1/L2 + 微PE 离线指南；
2. **真机 VM 验证未执行**：Hyper-V 未启用、VT-x 仍为 False（需 BIOS 开启）；套件与手册已就绪；
3. **平台矩阵**：Windows/Linux ✅；macOS/Android/FreeBSD 🟡 适配器就绪、**未真机验证**；
4. **BitLocker**：本机 TPM 就绪但 C: 未加密；检查项保持 WARNING；
5. **月报覆盖**：服务器日报按天生成，11-21 报告需 11-22 01:05 才生成；月报 JSON 内 `coverage/missing_days/error_days` 如实记录，不按整月外推；
6. **6 次处置记录是自建演练样本**（`aegis_test_evil.exe` / `aegis_popup_demo.exe`），**不是真实木马**；不宣称"精准查杀 6 次真实木马"；
7. **360 鸣谢仅为行业实践与对抗样本对照**，本项目仍禁止安装 360；
8. 管理员的同权限对手仍可改配置；本模块保证"可审计、可回滚"，不承诺对抗 root/管理员。

## 6. 升级方式

```powershell
git pull
powershell -ExecutionPolicy Bypass -File C:\Ops\Install-Aegis.ps1 -Upgrade
```

- 已有安装只更新代码与任务定义，不迁移数据；
- 升级后建议运行：
  ```powershell
  powershell -File C:\Ops\computer\Test-SelfHardening.ps1
  powershell -File C:\Ops\tools\Repo-Automation.ps1 -Mode Quick
  ```

> 发布包 `Aegis-Immune-v1.4.8-Release.zip` 由 `tools\Release.ps1` 生成；SHA256 见 Release 正文。
