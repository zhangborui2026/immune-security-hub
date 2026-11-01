# v1.4.0 发布说明

> **主题：阶段三启动 —— 从"事后发现"走向"事件可观测 + 内核级阻断的工程准备"**

## 亮点

1. **注入与篡改检测落地**：Sysmon 采集 `CreateRemoteThread`(8) / `ProcessAccess`(10) / `ProcessTampering`(25)，新增 R17–R19 三条规则，规则总数 **19 条 / 23 项 ATT&CK 技术**。
2. **内核驱动工程骨架**：minifilter（Create 前置阻断）+ 进程内核回调 + 通信协议 + INF + 构建脚本，**明确标注未编译**（本机无 WDK）。
3. **供应链完整性**：`sbom.json` + `New-Sbom.ps1 -Mode Verify`，103 个受控文件哈希锁定，**103/103 校验通过**。

## 新增能力

| 规则 | 名称 | ATT&CK | 说明 |
| :--- | :--- | :--- | :--- |
| R17 | 远程线程注入 | T1055.002 | 来源≠目标；目标为 lsass/winlogon 或来源来自临时目录 |
| R18 | lsass 内存访问 | T1003.001 | 排除系统组件，按 `GrantedAccess` 读取权限位判定 |
| R19 | 进程篡改 | T1055.012 | 识别 Image replaced / hollowing |

## 验证结果

| 套件 | 结果 |
| :--- | :--- |
| 内置自测 | **16 / 16 通过** |
| Pester | **29 / 29 通过** |
| SBOM 完整性 | **103 / 103 一致，0 篡改** |
| 真机 15 分钟窗口 | 采集 2,000 事件；EventID 10 已采到 18 条，证明扩容生效 |

## 工程化补齐（本次一并交付）

| 项目 | 文件 |
| :--- | :--- |
| 架构说明 | `docs/ARCHITECTURE.md` |
| 测试说明 | `docs/TESTING.md` |
| 发布流程 | `docs/RELEASE-PROCESS.md` |
| 路线图 | `docs/ROADMAP.md` |
| CI（GitHub Actions） | `.github/workflows/ci.yml` |
| CI（Gitee Go） | `.workflow/ci.yml` |
| 静态检查配置 | `PSScriptAnalyzerSettings.psd1` |
| 编辑器/换行规范 | `.editorconfig`、`.gitattributes` |
| 版本一致性检查 | `tools/Check-Version.ps1` |

## 修复

- 自我噪音：`-WindowStyle Hidden -File C:\Ops\...` 自调用触发 R2，已加入免疫耐受 `cmdlinePatterns`。
- SBOM 中文路径乱码：git 输出改用 `ProcessStartInfo` 显式 UTF-8 解码；JSON 读取显式 `-Encoding UTF8`。

## 已知限制（不掩饰）

- 内核驱动**未编译、未签名**，不计入"已实现"能力（`driver/build.ps1 -Mode Check` 退出码 2）。
- HVCI/VBS 不可用：本机 `VirtualizationFirmwareEnabled=False`，需 BIOS 开启 VT-x/EPT。
- 直接系统调用（Direct Syscall）仍可能绕过 ETW 数据源 —— 属 M3 驱动范畴。

## 下载

`Aegis-Immune-v1.4.0-Release.zip`（约 8.6 MB）—— 含完整源码、文档、演示视频、答辩 PPT。

**许可**：Apache-2.0 · **平台**：Windows 10/11 + 阿里云 ECS
