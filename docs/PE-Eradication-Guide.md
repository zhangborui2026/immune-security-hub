# 微PE 离线根除指南（内核级 CIV / Rootkit）

> **适用前提：已确认存在内核级 CIV**（恶意 `.sys` 驱动、Bootkit、被替换的启动组件），
> 且系统已无法在联网/在线状态下可信地自我修复。
>
> 这不是"日常清理"教程；**误删合法驱动可能导致无法开机/数据不可访问**。
> 执行前必须：完整备份、准备可回滚介质、确认 BitLocker 恢复密钥可用。
>
> 原则：**先备份、再删除、后验证、可回滚**。不做"盲删"。

## 1. 先决条件（缺一不可）

| 项 | 要求 |
| :--- | :--- |
| 启动介质 | 微PE（WinPE）U 盘，能识别目标机磁盘（含 NVMe/RAID 驱动） |
| 备份 | 目标系统盘完整镜像/文件备份（至少 `C:\Windows\System32\drivers` 全量 + 注册表 SYSTEM/SOFTWARE hive） |
| BitLocker | 若系统盘加密，先取得 **48 位恢复密钥**；PE 下解锁后再操作 |
| 证据 | 已导出的告警/哈希/驱动清单（见 §2），便于删后核对 |
| 第二台机器 | 用于查哈希、查签名、查资料；**不要在 PE 里联网下载驱动** |
| 回滚介质 | 备份放在**另一块盘**（不要放目标盘） |

## 2. 进入 PE 前（在线阶段）要留的证据

```powershell
# 1) 可疑驱动/服务清单（按签名/路径/创建时间筛）
Get-ChildItem C:\Windows\System32\drivers -Filter *.sys |
  Select-Object Name, Length, CreationTime, LastWriteTime |
  Sort-Object CreationTime -Descending |
  Export-Csv C:\Logs\pre-pe-drivers.csv -NoTypeInformation -Encoding UTF8

# 2) 签名与哈希
Get-ChildItem C:\Windows\System32\drivers -Filter *.sys | ForEach-Object {
  $sig = Get-AuthenticodeSignature -LiteralPath $_.FullName
  [pscustomobject]@{
    Path = $_.FullName; Sha256 = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
    Status = $sig.Status; Signer = $sig.SignerCertificate.Subject
  }
} | Export-Csv C:\Logs\pre-pe-driver-signatures.csv -NoTypeInformation -Encoding UTF8

# 3) 服务登记（驱动以服务形式加载）
Get-CimInstance Win32_Service | Where-Object { $_.PathName -match '\.sys' } |
  Select-Object Name, DisplayName, State, StartMode, PathName |
  Export-Csv C:\Logs\pre-pe-services.csv -NoTypeInformation -Encoding UTF8

# 4) 把上述 CSV + 告警日志复制到外部备份盘
```

> 判定"恶意"至少满足：**签名无效/未知发布者 + 路径异常 + 与告警/持久化项关联**。
> 仅"名字陌生"不足以删除。

## 3. 微PE 下操作步骤

### 3.1 备份（先做，不可跳过）

```bat
:: 假设系统盘为 C:，备份盘为 E:
robocopy C:\Windows\System32\drivers E:\backup\drivers /E /COPYALL
robocopy C:\Windows\System32\config E:\backup\config /E /COPYALL
```

### 3.2 加载离线注册表（SYSTEM hive）

```bat
reg load HKLM\OFFLINE_SYSTEM C:\Windows\System32\config\SYSTEM
reg load HKLM\OFFLINE_SOFTWARE C:\Windows\System32\config\SOFTWARE
```

### 3.3 定位恶意驱动对应的服务键

```bat
:: 枚举所有指向 .sys 的服务
reg query HKLM\OFFLINE_SYSTEM\ControlSet001\Services /s /f ".sys" /d
:: 例：找到可疑服务名 EvilDrv → 查看/删除
reg query HKLM\OFFLINE_SYSTEM\ControlSet001\Services\EvilDrv /s
```

### 3.4 删除驱动文件（先备份到外部盘）

```bat
copy C:\Windows\System32\drivers\EvilDrv.sys E:\backup\EvilDrv.sys.bak
del /f /q C:\Windows\System32\drivers\EvilDrv.sys
```

### 3.5 删除服务登记（删除前先导出）

```bat
reg export HKLM\OFFLINE_SYSTEM\ControlSet001\Services\EvilDrv E:\backup\EvilDrv.reg /y
reg delete HKLM\OFFLINE_SYSTEM\ControlSet001\Services\EvilDrv /f
:: 若存在 ControlSet002 同步副本，也检查/删除
```

### 3.6 卸载 hive 并重启

```bat
reg unload HKLM\OFFLINE_SYSTEM
reg unload HKLM\OFFLINE_SOFTWARE
wpeutil reboot
```

### 3.7 启动后验证

```powershell
# 驱动应不再加载
sc query EvilDrv          # 应报 1060（不存在）
Get-CimInstance Win32_SystemDriver | Where-Object Name -eq 'EvilDrv'

# 启动链与完整性
sfc /scannow
DISM /Online /Cleanup-Image /RestoreHealth
# 检查启动项/服务/计划任务中是否还有残留
```

## 4. 回滚（删错/无法开机时）

1. PE 启动 → 把 `E:\backup\EvilDrv.sys.bak` 复制回 `C:\Windows\System32\drivers\EvilDrv.sys`；
2. `reg import E:\backup\EvilDrv.reg`（先 `reg load` 对应 hive）；
3. `reg unload` → 重启；
4. 仍无法启动：用 PE 的"启动修复"/`bootrec /fixboot /rebuildbcd`，或回滚系统镜像。

> **不要**在 PE 里删除 `C:\Windows\System32\config`、`Boot`、`EFI` 整个目录；那会直接毁掉启动链。

## 5. 边界与免责

- 本指南只适用于**已确认的内核级恶意驱动**；普通木马/流氓软件用在线 L1/L2 清除即可，不需要 PE；
- 删除任何 `.sys` 前必须能回答：**它属于哪个服务、谁加载它、签名者是谁、告警/哈希是什么**；
- 没有备份、没有恢复密钥、没有第二台机器时，**不要执行**；
- 内核级根除的长期方案是自研驱动 + EV 签名（路线图 L4），PE 只是最后手段；
- 本指南不构成"绝对能清除"的承诺；Bootkit/固件级威胁可能需要重装或厂商工具。

## 6. 与 Aegis 的衔接

| 阶段 | Aegis 侧 |
| :--- | :--- |
| 在线发现 | `Invoke-CIVResponse.ps1` 诊断（只读）/ 告警 / 持久化图 |
| 在线清除（用户态） | L1/L2：备份 → 删持久化 → 修复 → 验证 |
| 内核级 | 本 PE 指南（人工） |
| 事后 | 哈希入本地黑名单（`C:\Logs\civ\CIV-hash-blocklist.jsonl`），**不要**加入 Defender 排除项（排除=放行） |
