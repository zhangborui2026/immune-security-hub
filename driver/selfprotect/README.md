# AegisSelfProtect — 内核级防 taskkill 自保护（后续商业/正式版候选）

> **分支入口与总览：见 [KERNEL-SELF-PROTECT.md](../../KERNEL-SELF-PROTECT.md)。**
>
> **状态：源码阶段，未编译、未签名、未安装、未验证加载。**
> 当前机器没有 WDK，也没有内核驱动证书。不要在本机直接加载未验证驱动。
> 没有受信任签名时，本组件只能作为后续构建目标，不能宣称“已具备防 taskkill 能力”。

## 1. 做什么

`AegisSelfProtect.sys` 是一个独立的 WDM 驱动，注册
`ObRegisterCallbacks(PsProcessType)`，在**进程句柄打开/复制**时移除
`PROCESS_TERMINATE`，因此 `taskkill /F /IM AegisEngine.exe`、
`TerminateProcess`、`NtTerminateProcess` 等用户态终止路径会得到
`ACCESS_DENIED`。它不依赖用户态 Watchdog，也不使用 SSDT hook 或用户态 API hook。

保护镜像（按 `PsGetProcessImageFileName` 的映像名匹配）：

- `AegisEngine.exe`（AegisConsole 共用该映像）
- `AegisWatchdog.exe`
- `Aegis-Immune.exe`
- `AegisConsole.exe`（预留独立控制台程序名）

设计边界：

- 只过滤用户态句柄操作（`KernelHandle == 0`）；内核句柄不受影响。
- 受保护进程自己打开自己的句柄不受影响。
- 不阻止 SCM 正常停止服务、管理员卸载驱动或更高权限的内核攻击。
- 这是**进程防终止**，不是 boot-chain / ELAM / PPL 保护，也不提供内核级审计日志。
- 按映像名匹配，可能顺带保护同名伪造进程；不接受这个取舍就不要启用。

## 2. 文件

| 文件 | 作用 |
| :--- | :--- |
| `AegisSelfProtect.c` | WDM 驱动本体（ObRegisterCallbacks 回调、DriverEntry/Unload） |
| `AegisSelfProtect.vcxproj` | VS + WDK 的 x64 WDM 工程 |
| `build.ps1` | 工具链检查、WDK 构建、签名说明、安装/卸载入口 |
| `Manage-SelfProtectDriver.ps1` | 签名校验、注册/启动/停止/删除服务、安装失败回滚 |

## 3. 构建

需要 Visual Studio 2022（C++ 桌面开发）+ 匹配的 WDK 10；本机当前不满足。

```powershell
.\build.ps1 -Mode Check
.\build.ps1 -Mode Build
# 产物：driver\selfprotect\out\Release\AegisSelfProtect.sys
```

构建不自动签名。没有通过签名门禁的 `.sys` 不要复制到正式安装目录。

## 4. 签名

### 测试签名（仅隔离 VM）

自签名/测试签名只用于实验环境，需要 `bcdedit /set testsigning on` 并重启。
本机没有开启测试签名，也没有生成证书；`build.ps1 -Mode Sign -TestSign` 只打印步骤。

### 生产签名

Windows 10 1806+ 不把普通 Authenticode 签名视为可用的内核驱动签名。正式发布需要：

1. EV 代码签名证书；
2. 按微软 Windows Hardware Dev Center 要求打包/提交；
3. 取得 Microsoft attestation 签名后再分发 `.sys`（并保留证书、哈希和签名证据）。

**因此“正式可用”需要真实证书与签名流程；本仓库不会用自签名冒充生产签名。**

## 5. 安装与回滚

安装/卸载脚本只针对独立驱动服务 `AegisSelfProtect`，不会改动
`AegisEngine` / `AegisWatchdog` / `AegisConsole`：

```powershell
# 需要管理员；默认 System 启动（在 VM 验证后再用）
.\Manage-SelfProtectDriver.ps1 -Action Status
.\Manage-SelfProtectDriver.ps1 -Action Install -StartType System
.\Manage-SelfProtectDriver.ps1 -Action Uninstall
```

安装脚本会：

- 校验 `.sys` 的 Authenticode 状态，**不是 `Valid` 直接拒绝**；
- 用 `sc.exe create ... type= kernel` 注册服务；
- 启动失败时删除刚创建的服务（回滚）；
- 卸载时停止并删除服务，保留磁盘文件。

生产使用前至少完成：

1. 在 VM 开启测试签名加载，验证 Driver Verifier 无蓝屏；
2. 实测用户态 `taskkill`、`OpenProcess(PROCESS_TERMINATE)`、`NtTerminateProcess`
   被拒绝；验证受保护进程自身、SCM 停止服务仍正常；
3. 验证安装、停止、删除、重装 10 次无残留；
4. 取得 Microsoft attestation 签名后，再在干净机做正式加载验收。

> 此项未接入 main / v2.0.5 安装器，也没有随 v2.0.5 发布；原因是没有可签名的构建产物。
> 不要在未完成上述验证时把“防 taskkill”写进产品能力清单。

## 6. 开源参考与许可证

本实现按微软官方 API 文档和官方 ObCallback 示例独立编写，没有复制第三方驱动代码。

- [Microsoft ObCallback sample](https://github.com/microsoft/Windows-driver-samples/tree/main/general/obcallback)
  — 官方 ObRegisterCallbacks 进程保护示例（MS-PL）。
- [Microsoft ObRegisterCallbacks docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obregistercallbacks)
  — API 约束、返回码、Altitude 说明。
- [FallinBinary/Protector](https://github.com/FallinBinary/Protector)
  — MIT；最小的 `PROCESS_TERMINATE` 裁剪示例。
- [23z702/windows-sysguard](https://github.com/23z702/windows-sysguard)
  — 有强杀测试场景；**未声明许可证**，只能参考测试思路。
- [ComodoSecurity/openedr](https://github.com/ComodoSecurity/openedr)
  — 有 self-protection provider；许可证为 CASL，不能直接并入 Apache-2.0 项目。

Aegis-Immune 本体为 Apache-2.0；不要在未核对许可证与归属声明的情况下搬运上述项目代码。
