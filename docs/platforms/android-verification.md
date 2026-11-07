# Android 真机验证：10 分钟、你自己的手机就行

> **需要什么**：一台 **Android 手机**（不是 HarmonyOS NEXT）+ 一根数据线 + Windows 电脑。
> **不需要**：root、刷机、安装任何 App、关闭任何安全软件。
> **耗时**：顺利的话 **8–12 分钟**（首次装 adb 约 +3 分钟）。
> 验证完成后，`adapters/android` 就能从"未真机验证"改成"已验证"。

---

## 0. 先确认手机类型（30 秒）

| 手机系统 | 能不能用 | 原因 |
| :--- | :--- | :--- |
| Android（含小米/OPPO/vivo/三星/一加…） | ✅ 可以 | 支持 USB 调试 + ADB |
| **HarmonyOS 4 及更早**（基于 Android） | ✅ 通常可以 | 仍兼容 ADB |
| **HarmonyOS NEXT（纯血鸿蒙）** | ❌ 不行 | 没有 ADB，只有 `hdc`；且我们已决定不做鸿蒙（ADR 已记录） |
| iPhone | ❌ 不行 | 不在支持列表 |

> 判断方法：设置 → 关于手机 → 看系统名称/版本。

---

## 1. 三步操作（约 8 分钟）

### ① 手机开 USB 调试（2 分钟）

1. 设置 → 关于手机 → **连点「版本号」7 次** → 提示"已进入开发者模式"
2. 设置 → 系统/更多设置 → **开发者选项** → 打开 **USB 调试**
3. 数据线连电脑；手机弹窗"允许 USB 调试吗？"→ 勾选"始终允许"→ **允许**

### ② 电脑装 adb（首次约 3 分钟，已装可跳过）

```powershell
winget install --id Google.PlatformTools -e
# 装完重开一个 PowerShell 窗口，确认：
adb version
```

> 若不想装 winget 包：下载官方 platform-tools，把 `platform-tools` 目录加入 PATH 即可。

### ③ 跑验证脚本（2–3 分钟）

```powershell
cd C:\Ops
powershell -ExecutionPolicy Bypass -File tools\Verify-Android.ps1
```

脚本只做**只读命令**：

| 命令 | 用途 |
| :--- | :--- |
| `adb devices -l` | 确认设备已授权 |
| `adb shell getprop …` | Android 版本/型号/SDK |
| `adb shell pm list packages -f -i` | 包列表 + 安装来源（installer） |
| `adb shell dumpsys package <pkg>` | 前 20 个第三方应用的权限详情 |
| `adb shell dumpsys device_policy` | 设备管理员激活项 |
| `adb shell settings get global …` | adb/开发者选项/未知来源开关 |

**不安装、不卸载、不 root、不改设置**；序列号自动脱敏为 `<SERIAL>`。

---

## 2. 产出什么

输出到 `docs\platforms\android-verification-evidence\`：

| 文件 | 内容 |
| :--- | :--- |
| `summary.txt` | 机型/Android 版本/SDK/包数量/第三方应用数量 |
| `device.txt` | 基础属性（序列号已脱敏） |
| `packages.txt` | 包列表 + installer |
| `third-party-dumps.txt` | 前 20 个第三方应用的 dumpsys 详情 |
| `device-policy.txt` / `settings.txt` | 设备管理员 / 开关状态 |
| `parse-result.txt` | **用 `adapters/android` 离线解析同一批数据的真实结果**（事件数/风险判定条数） |
| `manifest.txt` | 全部文件的 SHA256 |

---

## 3. 发回什么

最少发这 3 个（都不含隐私）：

```
summary.txt
parse-result.txt
device.txt
```

我会用真实数据：

1. 修正 `adapters/android` 里与真实 ROM 不符的字段解析；
2. 把脱敏后的真实样本作为 fixture 入库（像 Linux 的 auditd fixture 那样）；
3. 把 `docs/platforms/android.md` 的"未真机验证"改为"已验证（机型/版本/digest）"。

---

## 4. 常见问题

| 现象 | 处理 |
| :--- | :--- |
| `adb devices` 显示 `unauthorized` | 手机上重新点"允许 USB 调试"；或开发者选项里"撤销 USB 调试授权"再插一次 |
| 显示 `offline` | 换数据线/换 USB 口（很多线只能充电） |
| 小米/OPPO 连不上 | 开发者选项里额外打开「USB 安装」「USB 调试（安全设置）」 |
| 公司管理机/模拟器 | 可能禁用 ADB；可以改用 Android 模拟器（AVD）跑同样的只读命令 |
| 不想插线 | Android 11+ 支持**无线调试**：开发者选项 → 无线调试 → 配对码配对（设置 `adb pair`），其余步骤相同 |

---

## 5. 时间预算（实测参考）

| 步骤 | 时间 |
| :--- | ---: |
| 开 USB 调试 + 授权 | 2 分钟 |
| 装 adb（首次） | 3 分钟 |
| 跑脚本（采集 20 个应用） | 2–3 分钟 |
| 发回结果 | 1 分钟 |
| **合计** | **8–12 分钟** |
