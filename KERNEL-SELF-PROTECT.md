# 内核级防 taskkill：后续商业/正式版方案入口

- 分支：`future/kernel-selfprotect-v3`
- 目标：用独立的 Windows 内核驱动 `AegisSelfProtect.sys` 保护 Aegis 进程不被
  用户态 `taskkill` / `TerminateProcess` / 打开终止句柄的方式结束。
- **当前状态：源码与构建脚本阶段。未编译、未签名、未在任何机器加载验证，未接入
  v2.0.5 主分支，也没有可发布安装包。**
- **硬前置：EV 代码签名证书 + Microsoft 驱动签名（Partner Center attestation）。**
  普通 Authenticode 签名不足以让 Windows 10 1806+ 接受一个新的内核驱动。

## 为什么它在独立分支

v2.0.5 已确定是用户态方案：检测、自动分析、用户确认后处置、服务自愈与安装回滚。
用户态不能保证挡住管理员/内核级终止，所以 v2.0.5 **不宣称**“防 taskkill”。

内核级防终止属于后续商业/正式版候选，需要：

1. 可用的 Visual Studio C++ + WDK 10 构建环境；
2. 隔离测试虚拟机（开启 `testsigning`，可快照回滚）；
3. EV 代码签名证书；
4. Microsoft Windows Hardware Dev Center / Partner Center attestation 签名；
5. 独立测试、Driver Verifier、干净机加载验收。

没有这些，不得把本分支合入 main，也不得在 README/发布说明/演示里把驱动写成
“已具备防 taskkill 能力”。

## 入口与文件

| 文件 | 用途 |
| :--- | :--- |
| [driver/selfprotect/README.md](driver/selfprotect/README.md) | 驱动设计、边界、构建/签名/安装与验收清单 |
| [driver/selfprotect/AegisSelfProtect.c](driver/selfprotect/AegisSelfProtect.c) | WDM 驱动源码：`ObRegisterCallbacks` 移除终止权限 |
| [driver/selfprotect/AegisSelfProtect.vcxproj](driver/selfprotect/AegisSelfProtect.vcxproj) | x64 WDM 工程 |
| [driver/selfprotect/build.ps1](driver/selfprotect/build.ps1) | 工具链检查、构建、签名步骤 |
| [driver/selfprotect/Manage-SelfProtectDriver.ps1](driver/selfprotect/Manage-SelfProtectDriver.ps1) | 服务安装/启动/停止/卸载与签名拒绝 |
| [driver/README.md](driver/README.md) | 更早的阶段三规划与历史背景 |

## 机制与边界

驱动在进程句柄被打开/复制时，针对受保护映像移除 `PROCESS_TERMINATE`，因此
`taskkill /F /IM AegisEngine.exe` 等用户态路径会被拒绝。它不是：

- boot-chain、ELAM 或 PPL 级保护；
- 管理员停止服务、卸载驱动或更高权限内核攻击的防线；
- 内核审计产品；
- 一个可以绕过签名直接发布的免费能力。

按映像名匹配可能同时保护同名伪造进程，这是需要显式接受的取舍。

## 建设顺序（建议）

1. **环境**：安装 VS2022 C++ 与匹配的 WDK；记录 WDK/VS 版本。
2. **构建**：运行 `driver/selfprotect/build.ps1 -Mode Check`，再 `-Mode Build`；
   产物不能进入正式安装目录。
3. **VM 测试签名**：仅在可恢复快照的隔离 VM 开启 `testsigning`，加载并运行
   Driver Verifier。记录蓝屏/崩溃；未通过就回滚快照。
4. **行为验证**：验证 `taskkill`、`OpenProcess(PROCESS_TERMINATE)`、
   `NtTerminateProcess` 被拒绝；受保护进程自身、SCM 停止服务仍正常；安装、停止、
   删除、重装 10 次无残留。
5. **外部签名**：申请 EV 证书，按 Microsoft Partner Center 流程提交 `.cab`
   做 attestation signing；保存证书、驱动哈希与签名证据。
6. **干净机验收**：在无测试模式的干净 Windows VM 验证安装/加载/卸载/升级；
   未签名的测试构建不能用于这一步。
7. **合并评审**：只有完成 4–6，才讨论从本分支合入 main 和接入安装器。

## 与 v2.0.5 的关系

- 主线 `v2.0.5` 不包含本分支的驱动，`AegisSelfProtect` 不在主线安装器中。
- 本分支基于 v2.0.5 收尾前的快照；正式开发前先 rebase/merge 当前 main，并保持
  驱动的“不在用户态安全声明中”的边界。
- `driver/` 与主线回归测试的“无内核驱动”断言存在有意差异；合并前需要显式
  更新安全声明、安装器、签名门禁与回滚测试。

## 报告口径

后续汇报只能写实际完成的事项。可以写：

> 在内核驱动分支上完成了源码整理和签名前置条件说明。

不能写：

> 已实现防 taskkill。

除非有构建产物、签名证据、VM 行为记录和干净机验收结果。
