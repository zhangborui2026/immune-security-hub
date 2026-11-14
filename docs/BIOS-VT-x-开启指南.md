# BIOS 开启 Intel VT-x 指南（本机专用）

> 目标机：**ASUS PRIME H510M-K** · BIOS：AMI **1017**（2021-07-12）· CPU：**Intel Core i3-10105**
> 当前状态：`VirtualizationFirmwareEnabled = False`（Windows 已确认固件虚拟化关闭）
> 结论：**必须在 BIOS 中打开 Intel Virtualization Technology；仅重启 Windows 无效。**

## 1. 先保存工作，正常重启

关闭所有程序，保存文档；不要用"快速启动"跳过 POST（若进不去 BIOS，用第 2 节的 Windows 入口）。

## 2. 进入 BIOS（两种方式，任选）

### 方式 A：开机按键（最快）

1. 开始菜单 → 电源 → **重启**（不要"关机再开"，快速启动可能跳过按键窗口）；
2. 屏幕刚亮（ASUS logo）时，**连续按 `Del`**（也可试 `F2`）；
3. 进入 BIOS 设置界面即成功。

### 方式 B：Windows 高级启动（按键进不去时）

1. 设置 → 系统 → 恢复 → **高级启动** → 立即重新启动；
2. 重启后：疑难解答 → 高级选项 → **UEFI 固件设置** → 重启；
3. 自动进入 BIOS。

## 3. 打开 VT-x（ASUS AMI BIOS 路径）

1. 如果进入的是 EZ Mode，按 **`F7`** 切换到 **Advanced Mode**；
2. 顶部选 **Advanced**（高级）；
3. 进入 **CPU Configuration**（CPU 配置）；
4. 找到 **Intel Virtualization Technology**（可能写作 `Intel VT-x`）→ 改为 **Enabled**；
5. （可选）**Intel VT-d** → Enabled（设备直通用；不启用也能跑 Hyper-V，但建议一起开）；
6. 按 **`F10`** → 选择 **Yes** 保存并退出；
7. 机器自动重启进入 Windows。

> 若找不到该选项 / 灰显不可改：先确认 BIOS 版本（本机 1017 较旧），到 ASUS 官网 PRIME H510M-K 支持页下载最新 BIOS，
> 用 BIOS 内 **EZ Flash** 升级（升级有风险，务必接稳定电源；不确定就先别刷）。升级后再看 Advanced → CPU Configuration。

## 4. 在 Windows 里验证 VT-x 已开启

```powershell
# 方法 1：CIM
Get-CimInstance Win32_Processor | Select-Object Name, VirtualizationFirmwareEnabled
# 期望：VirtualizationFirmwareEnabled = True

# 方法 2：systeminfo
systeminfo | Select-String 'Virtualization'
# 期望：Virtualization Enabled In Firmware: Yes

# 方法 3：任务管理器 → 性能 → CPU → 右下角 "虚拟化: 已启用"
```

若仍为 False：回到 BIOS 确认保存成功（F10）；确认没有把 "Intel Virtualization Technology" 设成 Disabled；
部分主板还有 **VT-d / IOMMU** 单独开关，不影响 VT-x 判定。

## 5. 启用 Hyper-V（VT-x 打开后再做）

```powershell
# 管理员 PowerShell
Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -All -NoRestart
# 然后重启
Restart-Computer
```

重启后验证：

```powershell
Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All | Select-Object State
# 期望：Enabled
Get-CimInstance Win32_ComputerSystem | Select-Object HypervisorPresent
# 期望：True
```

> 本机当前 Hyper-V 未启用；Aegis 的 VM 验证套件会先跑 `Check-VMReadiness.ps1` 再决定是否继续。

## 6. 注意事项（重要）

1. **VT-x 是固件开关**，Windows 里无法改；必须进 BIOS；
2. 开启 Hyper-V 后，**VirtualBox/VMware 旧版可能变慢或冲突**；本项目用 Hyper-V，不影响；
3. 开启 VBS/内核隔离后性能略降，属正常；
4. **不要**为了 VT-x 关闭 Secure Boot（本机 Secure Boot 本来就是关闭状态）；
5. 如果 BIOS 有密码/公司管控，先确认你有权修改；
6. 刷 BIOS 有风险：不断电、不强制关机、不用错型号固件；不确定就停在"开 VT-x"这一步，不要刷。

## 7. 完成后告诉我

VT-x 变为 `True` 后，回来说一声，我会：
1. 启用 Hyper-V 并重启；
2. 用 `tools/VM-Validation/` 建**断网** Windows VM（Gen2 + vTPM + 快照）；
3. 只在 VM 内跑 EICAR / Atomic Red Team 技术验证（不碰真实恶意样本）；
4. 采证、回滚、把结果写进 v1.4.8 发布说明。
