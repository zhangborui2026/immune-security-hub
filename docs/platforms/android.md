# Android 适配器（P3 / Tier 3：ADB 旁路扫描，不在手机上驻留任何东西）

> 状态：**解析与风险判定逻辑已用内置自洽样例验证**；**未在真实 Android 设备验证**
> （开发机是 Windows，且未安装 adb；`verify()` 返回 `available=False` 是预期结果，
> 不是失败，见第 7 节）。
> 定级依据见 [`docs/跨平台改造方案.md`](../跨平台改造方案.md) 第 4 节。
>
> **一句话**：Android 侧只做"**PC 端 ADB 旁路扫描 + 风险判定 + 告警**"，
> 不往手机里装任何东西，**不承诺实时监控、不承诺自动处置、不承诺 EDR**。

## 0. 一句话结论

Tier 3 的能力来自 **ADB**：PC 通过 USB（或无线调试）连接手机后，执行
`pm list packages` / `dumpsys package` / `dumpsys device_policy` /
`settings get` 等**只读**命令，把文本交给
`adapters/android/adb.py` 解析成结构化对象，再由
`adapters/android/adapter.py` 映射成 `core.models.Event`，最后由
`risky_packages()` 给出规则化风险判定（安装来源 / 高危权限 / 设备管理员 /
调试开关）。

规则引擎仍可复用 `core.rules.evaluate()`，但 **R1–R16 是 Windows 语义**
（父子进程、注册表自启动等），Android 侧不会产生对应事件；Android 的风险判定
是本适配器内独立的 `risky_packages()`，**没有**塞进 `core.rules`（避免混淆平台语义）。

**Tier 3 的边界（先说不承诺的）**：

| Tier 3 应具备 | 当前 P3 实现 | 说明 |
| :--- | :--- | :--- |
| 旁路扫描 | ✅ ADB 读取安装列表 / 包详情 / 设备管理员 / 全局设置 | **未在真机验证** |
| 规则/判定 | ✅ `risky_packages()`（来源、权限、管理员、调试开关） | 独立平台判定，非 `core.rules` |
| 白名单 | ⚠️ 可复用 `core.policy` 的 JSON 结构，但**未接入 Android 判定** | 后续可做 |
| 日志转发/告警展示 | ⚠️ 事件可落 jsonl 交给 `core.cli` / 控制台 | 未做 Android 专用视图 |
| 本机实时监控 | ❌ **不承诺**（无 root/MDM 拿不到系统级接口） | Tier 3 的根本限制 |
| 自动处置 | ❌ **不承诺**（`act()` 永远干跑） | `dry_run=False` 抛 `NotImplementedError` |
| 自愈 | ❌ 不承诺 | 设备侧无驻留组件 |
| 测试 | ✅ 74 项适配器单测（见第 9 节） | 任何平台可跑，不需要真机/adb |
| **不承诺** | **实时检测、阻断、内核级、抗 root 对抗** | 与方案一致 |

## 1. 数据源与命令清单

唯一数据源是 **PC 端的 adb**（Android Platform Tools）。所有命令都是**只读**的：

| 目的 | 命令 | 解析函数 |
| :--- | :--- | :--- |
| 设备列表/授权状态 | `adb devices` | `parse_adb_devices()` |
| 安装包列表（路径 + 安装来源） | `adb shell pm list packages -f -i` | `parse_package_list()` |
| 单包详情（版本/权限/来源） | `adb shell dumpsys package <pkg>` | `parse_package_dump()` |
| 已激活设备管理员 | `adb shell dumpsys device_policy` | `parse_device_policy()` |
| 全局设置单项 | `adb shell settings get global <key>` | `parse_setting_value()` / `parse_bool_setting()` |

真实采集时执行的命令（见 `adapter.py` 的 `_collect_live()`）：

```text
adb devices
adb -s <serial> shell pm list packages -f -i
adb -s <serial> shell dumpsys package <pkg>        # 只对第三方应用抽样，默认最多 20 个
adb -s <serial> shell dumpsys device_policy
adb -s <serial> shell settings get global adb_enabled
adb -s <serial> shell settings get global development_settings_enabled
adb -s <serial> shell settings get global install_non_market_apps
```

> 只读子命令，**不会**执行 `adb uninstall` / `pm disable` / `pm clear` 这类
> 会改动设备状态的命令；`act()` 也不会（见第 6 节）。

### 1.1 在真实设备上开启 ADB（用户必须显式授权）

```text
1) 手机：设置 → 关于手机 → 连续点「版本号」7 次 → 进入开发者选项
2) 开发者选项 → 打开「USB 调试」（部分 ROM 还需打开「USB 安装」「无线调试」）
3) USB 连接电脑，手机上弹出「允许 USB 调试吗？」→ 勾选「始终允许」→ 允许
4) 电脑：adb devices
   List of devices attached
   R58M12345    device        ← state=device 才算可用；unauthorized 表示未授权
```

> ⚠️ ADB 是**高权限通道**：授权后电脑可以读取设备上大量信息（安装列表、日志、
> 部分应用数据）。这正是"旁路扫描"的风险所在——**只在可信电脑上开启，用完关闭
> USB 调试**。本适配器把 `adb_enabled=1` 本身也列为设备级风险（见第 3 节）。

## 2. 字段映射表（adb 文本 → 结构化对象 → `core.models.Event`）

解析层（`adb.py`）先产出 `PackageInfo` / `DeviceAdmin` / settings 字典，适配器层
（`adapter.py`）再映射成标准事件。**原始事实放 `target`，不伪造进程语义**。

| adb 输出 / 字段 | 结构化对象 | 标准事件字段 |
| :--- | :--- | :--- |
| `package:<path>=<包名>` | `PackageInfo.name` / `.path` | `target.package` / `target.path` |
| `installer=<包名>`（`-i`）或 `installerPackageName=`（dumpsys） | `PackageInfo.installer` | `target.installer`；是否可信 → `target.installer_trusted` |
| 路径前缀 `/system/`、`/product/`、`/vendor/`、`/apex/` 等 | `PackageInfo.is_system` | `target.system`（`true` = 系统预装） |
| `codePath=` | `PackageInfo.path` | `target.path` |
| `versionName=` / `versionCode=` | `.version_name` / `.version_code` | `target.version_name` / `target.version_code` |
| `requested/install/runtime permissions` 段 | `.permissions` / `.granted_permissions` | 只把**高危子集**放进 `target.high_risk_permissions`（完整清单在解析对象里） |
| `dumpsys device_policy` 里的管理员组件 | `DeviceAdmin.component` / `.package` | 单独一条事件：`target.android_kind='device_admin'`、`target.component`、`target.active=true` |
| `settings get global <key>` | `Dict[key, 原始值]` | 单独一条事件：`target.android_kind='setting'`、`target.key/value/bool` |
| `risky_packages()` 判定结果 | `RiskFinding(subject, risk, level, detail)` | `target.risk_codes`（去重后的代码列表）、`target.risk_level`；`adapter.last_findings` 可拿完整结果 |
| （固定） | — | `os='android'`；`host` = 适配器 host，留空时用设备 serial |
| （固定） | — | `raw_source='adb:pm'` / `'adb:device_policy'` / `'adb:settings'`；`raw_id` 见下 |

`raw_id` 约定（便于去重 / 回执引用）：

```text
adb:pm:<包名>
adb:device_policy:<包名/管理员组件>
adb:settings:<设置键>
```

事件类型映射（`event_type`）——**Tier 3 没有进程/网络事件**：

| 记录 | `event_type` | 说明 |
| :--- | :--- | :--- |
| 第三方应用（APK 在 `/data/app` 下） | `file_create` | 视为"安装包文件落盘"（这是 Android 上最接近"文件创建"的语义） |
| 系统预装应用（APK 在系统分区） | `other` | 预装不是扫描期间的"创建"动作 |
| 设备管理员激活项 | `other` | `target.android_kind='device_admin'` |
| ADB / 开发者选项等设置项 | `other` | `target.android_kind='setting'` |

> 为什么**不**产出 `process_create` / `network_connect`：ADB 旁路拿不到实时进程与
> 网络五元组；**编造**这些事件会让 `core.rules` 产生虚假命中，比"没有数据"更糟。
> `Event.process` 固定填 `adb` 采集通道，`command_line` 是产生该事实的采集命令
> （例如 `adb shell pm list packages -f -i`），表示"事实由谁在何时观测到"。

## 3. 风险判定（`risky_packages()`）

判定口径是**规则化、可复现**的，结果按 `(subject, risk, evidence.permission)` 排序。
全部阈值/名单都在 `adapters/android/adb.py` 顶部常量里，便于审计与调整。

| 风险代码 | 级别 | 触发条件 |
| :--- | :--- | :--- |
| `installer_not_store` | medium | **非系统应用**的 installer 不在已知应用商店名单（`TRUSTED_INSTALLERS`）里 |
| `installer_missing` | low | 非系统应用读不到 installer（`null`/空；常见于侧载、ADB 安装） |
| `high_risk_permission` | high / medium | 申请了高危权限（逐条报告，级别见下表） |
| `device_admin_active` | high | 包出现在 `dumpsys device_policy` 的已激活管理员里 |
| `adb_enabled` | medium | `settings get global adb_enabled` = `1` |
| `development_settings_enabled` | low | 开发者选项开启（`development_settings_enabled` = `1`） |
| `unknown_sources_enabled` | medium | `install_non_market_apps` = `1`（允许安装未知来源） |

高危权限清单（`HIGH_RISK_PERMISSIONS`）：

| 权限 | 级别 | 为什么危险 |
| :--- | :--- | :--- |
| `android.permission.BIND_ACCESSIBILITY_SERVICE` | high | 无障碍服务可读取屏幕内容、代用户点击（远控/窃密常见手法） |
| `android.permission.REQUEST_INSTALL_PACKAGES` | high | 可静默/诱导安装其它 APK（二次投毒） |
| `android.permission.BIND_DEVICE_ADMIN` | high | 设备管理员可锁屏、改密码、擦除数据 |
| `android.permission.BIND_NOTIFICATION_LISTENER_SERVICE` | high | 通知监听可读取全部通知（含验证码） |
| `android.permission.SYSTEM_ALERT_WINDOW` | medium | 悬浮窗可覆盖顶层界面（钓鱼/点击劫持） |
| `android.permission.PACKAGE_USAGE_STATS` | medium | 可读取应用使用记录，推断用户行为 |

**已知应用商店**（`TRUSTED_INSTALLERS`，未列入的一律按"非商店"处理）：

```text
com.android.vending（Google Play）        com.huawei.appmarket（华为）
com.xiaomi.market（小米）                 com.oppo.market / com.heytap.market（OPPO）
com.bbk.appstore（vivo）                  com.sec.android.app.samsungapps（三星）
com.oneplus.market（一加）                com.transsion.appstore（传音）
```

> ⚠️ 这份名单**不完整**：企业 MDM、运营商商店、厂商新商店都可能不在里面，
> 因此 `installer_not_store` 的定位是"**需要人工复核**"，不是"判死刑"。
> 反过来，攻击者也能伪造 installer 字段，所以结论必须结合权限与行为看。

**防误报的两个刻意设计**：

1. **系统预装应用不检查 installer**：系统分区 APK 通常 `installer=null`，若统一按
   "来源未知"报会淹没告警；系统应用如需关注，应看权限与后续行为。
2. **`null` 不等于 `0`**：设置值 `null` 表示"未设置/未知"，`parse_bool_setting()`
   返回 `None`，不会报 `adb_enabled` 风险（只报明确 `1`）。

判定结果示例（第 8 节样例目录的回放结果，**构造样例、非真机**）：

```text
com.example.risk     device_admin_active     high    设备管理员已激活：com.example.risk/.DeviceAdmin
com.example.risk     high_risk_permission    high    申请高危权限 android.permission.BIND_ACCESSIBILITY_SERVICE（无障碍服务…）
com.example.risk     high_risk_permission    medium  申请高危权限 android.permission.SYSTEM_ALERT_WINDOW（悬浮窗覆盖…）
com.example.risk     installer_missing       low     非系统应用但未读到安装来源 installer（可能为侧载/ADB 安装）
com.example.mdm      device_admin_active     high    设备管理员已激活：com.example.mdm/.AdminReceiver
com.example.sideload installer_not_store     medium  安装来源 com.example.unknownstore 不在已知应用商店清单中
device               adb_enabled             medium  ADB 调试已开启（settings global adb_enabled=1）…
device               development_settings_enabled low 开发者选项已开启…
```

## 4. 离线文本回放（不需要真机）

`collect(path)` 支持回放**一个文件**或**一个目录**。目录回放按文件名识别 artifact：

```text
samples/android/
├── pm-list.txt                          # adb shell pm list packages -f -i 的输出
├── dumpsys-package-com.example.chat.txt # 每个包一份 dumpsys package 输出（可选，用于补权限/版本）
├── dumpsys-package-com.example.risk.txt
├── device-policy.txt                    # adb shell dumpsys device_policy 的输出
└── settings.txt                         # key=value 形式（见下）
```

识别规则（`artifact_kind_from_name()`，认不出再按内容猜）：

| 文件名 | 类型 |
| :--- | :--- |
| `pm-list.txt` / `packages.txt` | `pm` |
| `dumpsys-package-<pkg>.txt` | `package` |
| `device-policy.txt` / `dumpsys_device_policy.txt` | `device_policy` |
| `settings.txt` / `settings-<key>.txt` | `settings` |

`settings` 文本两种写法：

```text
# 写法一：合并文件（推荐）
adb_enabled=1
development_settings_enabled=1
install_non_market_apps=0
```

```text
# 写法二：单值文件，键取自文件名 settings-<key>.txt（内容只有一行 1）
$ cat settings-adb_enabled.txt
1
```

单文件回放时可用 `kind='pm' | 'package' | 'device_policy' | 'settings'` 显式指定类型
（文件名不规范时尤其有用）；`path='-'` 从标准输入读一段文本并自动识别。

在其实任何平台回放（仓库根目录）：

```python
from adapters.android import AndroidAdapter

adapter = AndroidAdapter(host='android-1')
events = adapter.collect(r'C:\Ops\samples\android')   # 目录回放
print('事件数：', len(events))
for finding in adapter.last_findings:                 # 风险判定结果
    print(finding.level, finding.subject, finding.risk, finding.detail)

# 打印一条包事件
pkg_events = [e for e in events if e.target.get('android_kind') == 'package']
print(pkg_events[0].to_dict())
```

也可以把事件落成标准 jsonl（`core.cli` / 控制台可直接读，无需改 core）：

```python
import json
with open('android-events.jsonl', 'w', encoding='utf-8') as handle:
    for event in events:
        handle.write(json.dumps(event.to_dict(), ensure_ascii=False) + '\n')
# 然后在仓库根目录：
#   python -m core.cli detect --events android-events.jsonl
#   （Android 事件不会命中 R1–R16；告警请用 adapter.last_findings）
```

## 5. 适配器接口

```python
from adapters.android import AndroidAdapter

adapter = AndroidAdapter(
    adb_path=None,              # 留空 = PATH 里的 adb
    host=None,                  # 留空 = 设备 serial（adb devices 的序列号）
    timeout=15,                 # 单条 adb 命令超时
    serial=None,                # 多设备时指定；留空取第一台 state=device
    max_dumpsys_packages=20,    # 真实采集最多补采多少个第三方应用的 dumpsys
)

adapter.verify()
# {'available': bool, 'source': 'adb', 'tier': 3, 'read_only': True, 'note': str,
#  'os': 'win32', 'adb': 'C:/platform-tools/adb.exe' | None,
#  'devices': [{'serial': 'R58M12345', 'state': 'device'}],
#  'device_connected': bool, 'serial': str, 'timeout': 15,
#  'on_device_persistent': False, 'auto_response': False}

events = adapter.collect()                     # 真实采集（需 adb + 已授权设备）
events = adapter.collect(r'C:\Ops\samples\android')  # 目录离线回放
events = adapter.collect(r'C:\Ops\samples\android\pm-list.txt')  # 单文件回放
events = adapter.collect('-')                  # 从 stdin 读一段并自动识别
events = adapter.collect(path, limit=50)       # 截断为前 50 条

adapter.last_findings                          # 最近一次 collect 的风险判定
adapter.notes                                  # 非致命提示（某个 dumpsys 失败等）
adapter.last_error                             # 最近一次失败原因（不抛异常）
```

`collect()` 的数据源优先级：

1. `path is None` → **真实采集**（`adb devices` 选设备 → 只读命令）；
2. `path == '-'` → 标准输入文本（自动识别 / 也可传 `kind`）；
3. `path` 是目录 → 目录回放；
4. `path` 是文件 → 单 artifact 回放。

任一步失败都返回空列表并把原因写进 `adapter.last_error`，**不抛异常**
（便于采集器连续运行）；显式传入不存在的路径不会静默回退到真实采集。

## 6. `act()` 干跑与安全边界（Tier 3 的核心承诺）

| 动作（任意） | 生成命令 | 是否执行 |
| :--- | :--- | :--- |
| `uninstall_package` / `disable_package` / `quarantine_app` / `whitelist` / 未知动作 | **空**（`commands: []`） | **否** |
| 任意动作 + `dry_run=False` | — | **抛 `NotImplementedError`** |

- `act()` **不生成任何命令**：Tier 3 只扫描不接管设备；给出 `pm uninstall` 之类的
  "建议命令"容易被复制粘贴误执行，因此与 macOS Tier 2 一样**一条都不给**。
- `dry_run=False` 表示调用方要求真实执行——**明确抛异常**，绝不静默降级成干跑。
- `act()` 里连 `subprocess` 都不会碰（有单测用 mock 断言）。
- 需要卸载/禁用应用时：**人工操作手机，或由企业 MDM 下发**。本项目不提供设备写操作。

## 7. `verify()` 的预期结果

| 机器 | `available` | 说明 |
| :--- | :--- | :--- |
| PC 已装 adb + 手机已连接且授权 | `True` | `note` 列出设备 serial |
| PC 已装 adb + 手机未连接/未授权 | `False` | `note` 提示连接与授权步骤；`devices` 里能看到 `unauthorized` |
| PC 未装 adb（本项目当前 Windows 开发机） | `False` | **预期结果**：解析逻辑仍可用第 8 节样例离线验证 |
| 手机端 ADB 关闭 | `False` | `adb devices` 看不到设备；先按第 1.1 节开启 |

测试断言的是**结构**（键齐全、类型正确、`source='adb'`、`tier=3`、
`on_device_persistent=False`、`auto_response=False`）而不是 `available=True`，
所以同一套测试在没有 adb 的 Windows CI 上也能通过。

## 8. 样例 digest 与测试

以下样例是**按 adb 输出格式构造的自洽样例**（不是真实设备日志），
按下列顺序用 UTF-8、`\n` 连接后计算 sha256（不含结尾换行）。

`pm-list.txt`（4 行）：

```text
package:/system/priv-app/Settings/Settings.apk=com.android.settings installer=null
package:/data/app/~~abc==/com.example.chat-xyz==/base.apk=com.example.chat installer=com.android.vending
package:/data/app/~~def==/com.example.sideload-uvw==/base.apk=com.example.sideload installer=com.example.unknownstore
package:/data/app/~~ghi==/com.example.risk-123==/base.apk=com.example.risk
```

`dumpsys-package-com.example.chat.txt`（14 行）：

```text
Packages:
  Package [com.example.chat] (d4e5f6):
    userId=10124
    codePath=/data/app/~~abc==/com.example.chat-xyz==/base.apk
    versionName=2.4.1
    versionCode=241 minSdk=24 targetSdk=33
    firstInstallTime=2026-09-01 09:00:00
    lastUpdateTime=2026-10-02 10:00:00
    installerPackageName=com.android.vending
    requested permissions:
      android.permission.INTERNET
      android.permission.CAMERA
    runtime permissions:
      android.permission.CAMERA: granted=true, flags=[ USER_SET ]
```

`dumpsys-package-com.example.risk.txt`（17 行）：

```text
Packages:
  Package [com.example.risk] (a1b2c3):
    userId=10123
    codePath=/data/app/~~ghi==/com.example.risk-123==/base.apk
    versionName=1.0.3
    versionCode=103 minSdk=24 targetSdk=33
    firstInstallTime=2026-10-01 10:00:00
    lastUpdateTime=2026-10-03 12:34:56
    installerPackageName=null
    requested permissions:
      android.permission.INTERNET
      android.permission.BIND_ACCESSIBILITY_SERVICE
      android.permission.SYSTEM_ALERT_WINDOW
    install permissions:
      android.permission.INTERNET: granted=true
    runtime permissions:
      android.permission.SYSTEM_ALERT_WINDOW: granted=true, flags=[ USER_SET ]
```

`device-policy.txt`（6 行）：

```text
Current Device Policy Manager state:
  User 0:
    mAdminList:
      com.example.mdm/.AdminReceiver
      com.example.risk/.DeviceAdmin
    mDeviceOwnerName: com.example.mdm/.AdminReceiver
```

`settings.txt`（3 行）：

```text
adb_enabled=1
development_settings_enabled=1
install_non_market_apps=0
```

- **样例 digest（sha256，UTF-8、`\n` 连接、不含结尾换行）**：
  `c674e741f58adcfb2fc7d5a553c1601913af77d95b56329bd1f043a4f3c0ed59`
- 来源说明：样例为**按 adb 公开输出格式构造**的自洽样例（`pm list` 的
  `package:<path>=<包名>`、`dumpsys package` 的 `Package [<包名>]` 包头与
  `requested/install/runtime permissions` 段、`dumpsys device_policy` 的
  `mAdminList:` 列表、`settings get` 的 `key=value`），**不是从真实 Android
  设备抓取的日志**；真实取样方法见第 1 节与第 10 节。
- 回放结果（`AndroidAdapter(host='android-1').collect(sample_dir)`）：
  **9 条事件** = 4 条包事件 + 2 条设备管理员事件 + 3 条设置事件；
  其中 `com.android.settings` 是系统预装（`event_type=other`），
  `com.example.chat` / `com.example.sideload` / `com.example.risk` 是第三方应用
  （`event_type=file_create`）；`com.example.chat` 的 `target.installer_trusted=true`，
  `com.example.risk` 的 `target.risk_level=high` 且 `risk_codes` 含
  `installer_missing` / `high_risk_permission` / `device_admin_active`。
- 回放的风险判定：**8 条 finding**（`adapter.last_findings`）：
  - `com.example.risk`：`device_admin_active`(high) + 2 条 `high_risk_permission`
    （high/medium）+ `installer_missing`(low)；
  - `com.example.sideload`：`installer_not_store`(medium)；
  - `com.example.mdm`：`device_admin_active`(high)（管理员包不在安装列表也单独报）；
  - `device`：`adb_enabled`(medium) + `development_settings_enabled`(low)。
- 以上字段与条数都在测试里断言，改实现/改样例会同时改测试与本文档 digest。

测试文件：`tests/test_adapter_android.py`，**74 项**，分组：

| 分组 | 覆盖 |
| :--- | :--- |
| `ParsePackageListTest` | 路径+installer、`/data/app` 的 base64 `==` 填充、`null` 归一、系统分区判定、重复行合并、畸形行跳过、空输入 |
| `ParsePackageDumpTest` | 版本/路径/来源字段、requested 与 runtime 权限、权限段边界、无包头用入参包名、无包头也无入参返回 `None`、截断行容错、`merge_package()` |
| `ParseSettingsTest` | 单值取首行、布尔归一（`1/0/true/false/null`…）、`key=value` / `key: value`、注释与空行、裸值 + 默认键、权限样式行忽略 |
| `ParseDevicePolicyTest` | `mAdminList:` 段、单行 `Admin:`、无 admin 上下文、去重、DeviceOwner 行不误计、畸形行跳过 |
| `RiskJudgmentTest` | 可信商店不报、非商店 installer、缺 installer、系统预装豁免、高危权限分级、管理员激活（含无安装列表）、设备级调试开关、关闭不报、排序与 JSON、`highest_level()` |
| `ArtifactKindTest` | 文件名/内容识别 artifact、`adb devices` 解析（device/offline/unauthorized） |
| `OfflineReplayTest` | 目录回放 9 事件/事件类型/字段/风险代码、`last_findings`、单文件（pm/dumpsys/policy/settings/`settings-<key>`）、`kind` 覆盖文件名、缺路径、未知文件、空目录、垃圾文件与畸形行容错、`limit`、stdin、事件 JSON |
| `LiveCollectTest` | 无 adb、mock 真机全流程（9 事件、`shell=False`、超时、`-s serial`）、`pm` 失败、未授权设备、指定 serial 不在线、单个 dumpsys 失败降级 |
| `ActionTest` | `act()` 干跑、不调用 subprocess、`dry_run=False` 抛错、JSON 序列化 |
| `VerifyTest` | name/tier、verify 结构、无 adb 时 `available=False`、mock 已连接设备、unauthorized、`adb devices` 失败 |
| `SampleDigestTest` | 文档 digest 与测试样例一致（防文档漂移） |
| `PackageExportTest` | 包公开导出与 name/tier |

运行方式（仓库根目录）：

```bash
# 只跑 Android 适配器
python -m unittest tests.test_adapter_android -v
# 整套（core + windows + linux + macOS + Android，任何平台）
python -m unittest discover -s tests -p "test_*.py"
```

## 9. 未验证 / 已知限制（诚实清单）

| 项目 | 状态 | 说明 |
| :--- | :--- | :--- |
| **真实 Android 设备验证** | ❌ **未验证** | 解析/判定只用内置自洽样例验证；需真机按第 1、4 节回放 |
| `dumpsys package` 字段格式 | ⚠️ 按公开格式实现 | 不同 Android 版本/厂商 ROM 差异大；只提取常见字段行，**未逐字段与真机核对** |
| `dumpsys device_policy` 格式 | ⚠️ 按公开格式实现 | 不同 ROM 排版差异大（`mAdminList` / `Admin:` 等已做容错），可能漏识别 |
| 厂商 ROM 定制 | ⚠️ 未知 | MIUI/EMUI/ColorOS 等可能裁剪或改写 dumpsys 输出 |
| 实时监控 | ❌ 不承诺 | 无 root/MDM 拿不到系统级进程/网络事件；旁路只在连接时扫描 |
| 自动处置 / 自愈 | ❌ 不承诺 | `act()` 永远干跑；`dry_run=False` 抛异常 |
| 进程/网络事件 | ❌ 不产出 | 不伪造 `process_create` / `network_connect`（见第 2 节说明） |
| 权限的"实际启用状态" | ⚠️ 部分 | `requested` 是声明；运行时是否授予只在 `runtime permissions` 段能读到（如无障碍需在设置里手动开启） |
| 第三方应用采样上限 | ⚠️ 默认 20 | 真实采集默认只对前 20 个第三方应用执行 `dumpsys package`；可调 `max_dumpsys_packages` |
| 应用商店名单 | ⚠️ 不完整 | `TRUSTED_INSTALLERS` 未覆盖所有厂商/企业商店，`installer_not_store` 需人工复核 |
| installer 可伪造 | ⚠️ 结构限制 | installer 字段不是可信证据，需结合权限/行为；Tier 3 不做行为监控 |
| 隐藏/卸载的应用 | ❌ 看不到 | `pm list packages` 只列已安装包；已卸载/隐藏应用不在扫描范围 |
| 多用户 / 工作资料 | ⚠️ 未区分 | 未按 `--user` 区分用户；默认读当前用户 |
| 攻击者关闭 USB 调试 | ⚠️ 结构限制 | ADB 关闭后完全无法采集（旁路的根本限制） |
| 事件白名单 | ❌ 未接入 | `core.policy` 结构可用，但 Android 判定尚未接白名单压制；当前需人工过滤 |
| `core.rules` 集成 | ❌ 未做 | R1–R16 是 Windows 语义；Android 用独立 `risky_packages()` |
| 无线调试 / 多设备 | ⚠️ 基础支持 | `adb devices` 多设备时取第一台或 `serial=` 指定；无线调试未专门验证 |

## 10. 下一步（P3 验收硬标准）

方案对 P3 的验收要求是"**手机连 PC：能读出安装列表/权限异常并告警**"。
当前已完成**可离线验证部分**（解析 + 风险判定 + 事件映射 + 74 项测试），剩余：

1. **真机验证**：在 Android 10+ 设备上按第 1.1 节开启 ADB，运行
   `adapter.collect()`，确认事件数 > 0（安装列表条目数应接近 `pm list packages | wc -l`）；
2. 用真实样本核对解析：把 `adb shell dumpsys package <可疑包>` 的原文喂给
   `parse_package_dump()`，核对权限/installer/version 是否漏解析；
3. **命中一条真实风险**：安装一个侧载/申请无障碍的应用，确认
   `last_findings` 出现 `installer_not_store` / `high_risk_permission` /
   `device_admin_active`；
4. 不同厂商 ROM（至少一台非 AOSP）上验证 `dumpsys device_policy` 与
   `dumpsys package` 解析容错，把差异补进本文档；
5. 真实取样后更新第 8 节样例与 digest（当前样例是构造的，必须替换为真机日志并注明）；
6. 评估把 `risky_packages()` 的 finding 接入控制台/告警落库（与 Windows/ Linux
   告警同屏展示）；此步骤可能涉及 `core/` 之外的代码，需另立任务。
