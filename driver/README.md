# Aegis-Immune 内核驱动（阶段三 M2 工程骨架）

> 防 `taskkill` 的独立驱动源码与当前分支总览见
> [KERNEL-SELF-PROTECT.md](../KERNEL-SELF-PROTECT.md) 和
> [driver/selfprotect/README.md](selfprotect/README.md)；本文件保留的是更早的 minifilter 设计骨架。
>
> **状态：未编译、未签名、未安装。**
> 本机没有 Visual Studio / WDK / 代码签名证书（`build.ps1 -Mode Check` 会如实报告缺失项）。
> 因此这里交付的是**可审查、可编译的设计骨架**，而不是"声称能跑"的驱动。
> 这一点在 PRR 与演示中必须明说——驱动代码未经编译验证，不能作为"已实现"计入能力。

## 1. 为什么需要内核驱动

用户态体系（Sysmon + PowerShell 检测器）能做的是**事后发现**：攻击行为已经发生，再挂起/隔离/取证。
对手的第一选择是让检测器"看不见"：

| 攻击手法 | 用户态为何失效 |
| :--- | :--- |
| 直接系统调用（Direct Syscall） | 绕过用户态 API 钩子，Sysmon 采不到 |
| 进程镂空 / Herpaderping | 只在内存中替换映像，文件层的完整性校验无效 |
| 关闭 ETW 会话 / 打补丁 | 检测数据源本身被停掉 |
| 提前执行（早于检测器启动） | 启动顺序上的"先手" |

内核驱动的价值在于**在 I/O 路径上做前置判定**（`FLT_PREOP_COMPLETE` + `STATUS_ACCESS_DENIED`），
即"**文件根本打不开**"，而不是"打开后再去挂起进程"。

## 2. 设计（三条主线）

```
        ┌─────────────────── 用户态（现有体系）───────────────────┐
        │ Sysmon 规则 R1–R19 → 策略编译器 → AegisPolicy 下发      │
        │ 控制台 / 事件审计 /  immunization 白名单                │
        └───────────────▲───────────────────────┬─────────────────┘
                        │ 事件上报（FltSendMessage）   │ 策略下发（IOCTL/消息）
        ┌───────────────┴───────────────────────▼─────────────────┐
        │              内核态 AegisFilter.sys                      │
        │  ① minifilter：IRP_MJ_CREATE 前置 → 按策略 Allow/Alert/Block │
        │  ② 进程回调：PsSetCreateProcessNotifyRoutineEx            │
        │  ③ 通信端口：FltCreateCommunicationPort（单客户端）        │
        └──────────────────────────────────────────────────────────┘
```

关键设计取舍：

1. **驱动不做判断，只执行策略**：判定逻辑留在用户态（可测试、可热更新），内核只做 O(1) 前缀匹配。
2. **只拦可执行/脚本类扩展**（`.exe/.dll/.ps1/.scr/.hta`），避免拖慢全局 I/O。
3. **单客户端通信**：只有 Aegis 主控能连，防止被其他进程冒用。
4. **无客户端时静默**：不阻塞、不排队、不崩溃（`FltSendMessage` 失败即丢弃）。

## 3. 文件

| 文件 | 说明 |
| :--- | :--- |
| `src/AegisComm.h` | 用户态/内核共享协议（策略结构、事件结构、IOCTL 码） |
| `src/AegisFilter.c` | 驱动主体：注册、Create 前置回调、进程回调、通信端口 |
| `src/AegisFilter.inf` | 安装信息（Altitude 385100，位于 Sysmon 385201 之下、WdFilter 328010 之上） |
| `build.ps1` | 工具链检查 / 构建 / 签名 / 安装 / 卸载 |

## 4. 构建与签名（在有 WDK 的机器上）

```powershell
# 1) 检查工具链（本机会明确报告缺什么）
.\build.ps1 -Mode Check

# 2) 编译：用 VS「Kernel Mode Driver」模板新建项目，加入 src\*.c/h，
#    或用 build.ps1 提示的方式生成 .vcxproj
.\build.ps1 -Mode Build

# 3) 测试签名（仅实验机，需重启）
.\build.ps1 -Mode Sign -TestSign
bcdedit /set testsigning on     # 重启生效

# 4) 安装
.\build.ps1 -Mode Install
fltmc filters                   # 应看到 AegisFilter / 385100

# 5) 卸载
.\build.ps1 -Mode Uninstall
```

**生产签名门槛**：Windows 10 1806 起不接受纯自签名内核驱动，必须走
EV 证书 + Microsoft Partner Center attestation signing。这是阶段三的**外部依赖**，不是代码问题。

## 5. 验收标准（DoD，未完成）

| # | 项目 | 状态 |
| :--- | :--- | :--- |
| 1 | 驱动可在 VS+WDK 下零警告编译 | ⬜ 未验证（本机无工具链） |
| 2 | 测试签名可加载，`fltmc` 可见 | ⬜ 未验证 |
| 3 | 策略命中时文件打开被拒绝（`STATUS_ACCESS_DENIED`） | ⬜ 未验证 |
| 4 | 1000 次 Create 压测，性能劣化 < 5% | ⬜ 未验证 |
| 5 | 卸载/重装 10 次无蓝屏 | ⬜ 未验证 |
| 6 | 生产签名（EV + attestation） | ⬜ 未申请 |

## 6. 风险（必须写在前头）

| 风险 | 说明 | 缓解 |
| :--- | :--- | :--- |
| **蓝屏（BSOD）** | 内核态任何空指针/竞态都会导致系统级崩溃 | 先用 testsigning 在虚拟机验证；加 Verifier（Driver Verifier）跑 24h |
| **启动失败** | 驱动在 `SERVICE_SYSTEM_START` 阶段加载失败会导致无法开机 | 先用 `SERVICE_DEMAND_START`；准备 WinRE 回滚脚本 |
| **性能回退** | minifilter 在 I/O 热路径上 | 只判可执行扩展；前缀匹配 O(规则数≤32)；上线前做基线对比 |
| **签名成本** | EV 证书约 ¥3000/年 + 审核周期 | 阶段三预算项；未签名前不宣称"可分发" |

## 7. 与现有体系的复用

- 策略格式复用 `Sysmon-Collector.ps1` 的规则语义（R1–R19 → 路径/进程/网络策略）
- 事件格式复用 `C:\Logs\Sysmon-Alerts.jsonl` 的 JSON 结构
- 白名单复用 `immune-tolerance.json`（用户态编译为策略下发，驱动侧不再维护名单）

## 8. 方案二：用户态 taskkill 防护驱动

`selfprotect/` 是独立的 WDM 自保护驱动，不使用上面的文件系统微过滤逻辑：

- 通过 `ObRegisterCallbacks(PsProcessType)` 在进程句柄 CREATE/DUPLICATE 前移除
  `PROCESS_TERMINATE`，阻止用户态 `taskkill` / `TerminateProcess` 终止 Aegis 镜像；
- 用 `sc.exe` 注册为独立驱动服务 `AegisSelfProtect`，安装脚本会校验 Authenticode，
  拒绝未签名/签名无效的 `.sys`，启动失败会删除服务回滚；
- 保护 `AegisEngine.exe`、`AegisWatchdog.exe`、`Aegis-Immune.exe`，按映像名匹配。

> 状态：**未编译、未签名、未加载**。当前无 WDK 与受信任内核证书；并且本机没有
> 购买签名。不要用测试签名在真实主机上冒充正式防护。详见
> [`selfprotect/README.md`](selfprotect/README.md) 及
> [微软 ObCallback 官方示例](https://github.com/microsoft/Windows-driver-samples/tree/main/general/obcallback)。

本驱动尚未接入 v2.0.5 默认安装器；没有 Microsoft attestation 签名的 `.sys` 不随
Release 分发。
