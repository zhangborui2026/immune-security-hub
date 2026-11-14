# CIV：计算机免疫缺陷病毒 —— 诊断与根除

> 本文回答一个问题：**当恶意代码的目标不是数据、也不是系统，而是"你的免疫系统本身"时，该怎么办。**
>
> 代码：`core/civ.py`（判定，跨平台纯标准库）· `adapters/windows/civ.py`（姿态探测 + 命令翻译）·
> `computer/Invoke-CIVResponse.ps1`（Windows 落地）· `tests/test_civ.py`、`tests/CIV.Tests.ps1`（79 项）

---

## 一、为什么现有 19 条规则不够

`Sysmon-Collector.ps1` 的规则是**事件级**的：一条进程创建、一次注册表写入、一条网络连接，命中特征就告警。
这对"抓到正在发生的事"很有效，但对 CIV 这类对手会漏掉三件事：

| 漏掉的 | 具体表现 | 后果 |
| :--- | :--- | :--- |
| **已经坏掉的现状** | 防护是昨天关的，今天没有新事件 | 规则一声不响，机器裸奔 |
| **缺口之间的叠加** | 单看每条告警都是 medium，凑在一起是"免疫崩溃" | 处置优先级排不出来 |
| **该不该动手** | 告警有了，但"现在杀"还是"再等等"没有判据 | 要么不动，要么误杀 |

HIV 的致病逻辑正好是这三件事的生物学版本：它**不直接杀死宿主**，而是把 CD4+ T 细胞拆掉，
让宿主死于"任何一个小感染"。计算机侧的对应物就是：**先拆防护（T1562）、再抹痕迹（T1070）、
再毁恢复力（T1490），最后才是载荷进场。**

所以 CIV 模块的输入不是事件，而是 **免疫资产姿态 + 近期告警**；输出不是告警，而是
**诊断（分期）+ 处置计划（抚 / 剿）**。

---

## 二、病毒学对照

| HIV | CIV | 本项目的落点 |
| :--- | :--- | :--- |
| gp120 结合 CD4 受体 | 找到并作用于免疫组件 | `Set-MpPreference -Disable*`（R8） |
| 逆转录 → 整合进宿主基因组 | 把自身写进启动链，重启即复活 | 服务 / 计划任务 / Run / IFEO（R4、R16） |
| 裂解 CD4+ T 细胞 | 停掉、删掉安全服务与探针 | `net stop WinDefend`、卸 Sysmon（R8、R17、R18） |
| 破坏淋巴结滤泡结构 | 清日志、删 USN、关审计 | `wevtutil cl`、`auditpol`（R9） |
| 摧毁骨髓造血微环境 | 删卷影、关系统还原 | `vssadmin delete shadows`（R10） |
| 无症状潜伏期 | 防护已关，但没有新事件 | 姿态审计发现的"静默缺口" |
| 机会性感染（PCP、卡波西） | 缺口打开后才进场的载荷 | R1 / R2 / R3 / R5 / R7 |
| 病毒载量 / CD4 计数 | 证据条数 / 免疫指数 | `Diagnosis.viral_load`、`Diagnosis.index` |
| 抗病毒治疗（联合用药） | 抚（修复免疫）**+** 剿（清除病灶） | `plan()` |
| 疫苗 / 记忆细胞 | 剿后写入免疫记忆 | `memory_record()` |

---

## 三、免疫资产：把"免疫系统"变成可测量的 8 项

权重体现"缺了它整个免疫系统会不会塌"：**3 = 塌方级，2 = 明显削弱，1 = 局部影响**。

| 资产 id | 名称 | 层 | 权重 | 关键 | 探测（只读） | 修复（抚） |
| :--- | :--- | :--- | :--: | :--: | :--- | :--- |
| `av-realtime` | 实时防护 | 适应性免疫 | 3 | ✅ | `(Get-MpPreference).DisableRealtimeMonitoring` | 拨回 `$false` + 起服务 |
| `av-signature` | 特征库与云保护 | 适应性免疫 | 2 | | 签名库年龄（≤7 天） | `Update-MpSignature` |
| `sensor` | 行为探针（Sysmon/auditd） | 适应性免疫 | 3 | ✅ | `sc query Sysmon64` | 起服务 + 完整性校验 |
| `firewall` | 边界防火墙 | 屏障 | 2 | ✅ | 三档 profile 开关 | 全部 `Enabled True` |
| `audit` | 审计策略 | 调节 | 2 | | `auditpol /get` | 恢复进程创建/登录审计 |
| `log` | 日志通道与留存 | 免疫记忆 | 2 | ✅ | `wevtutil gl Security` | 重新启用 + 恢复容量 |
| `recovery` | 恢复能力 | 免疫记忆 | 2 | | 还原点/卷影数量 | `Enable-ComputerRestore` |
| `integrity` | 自身完整性 | 免疫记忆 | 3 | ✅ | `git status --porcelain` | 与 Git 基线对齐 |

**免疫指数** = Σ(健康资产权重) / Σ(全部资产权重) × 100；**CD4 等效** = 健康权重绝对值。
关键资产只有 5 项：`av-realtime`、`sensor`、`firewall`、`log`、`integrity`。

> 未探测的资产**不计入缺口**，但会在 `notes` 里点名。理由：离线复算、跨平台（Linux 没有
> `Get-MpPreference`）时把"没测到"判成"坏了"，会得到一片假红，人就会把工具关掉——那是零防护。

---

## 四、毒株谱：6 种"拆免疫系统"的手法

**不新增检测规则**，而是把已有告警解释成"免疫系统被拆了"。

| 毒株 | 手法 | ATT&CK | 证据来源 | 生物学对应 |
| :--- | :--- | :--- | :--- | :--- |
| **C1** 免疫抑制 | 关实时防护、加排除项、降云保护 | T1562.001 | R8 | 下调 CD4 受体，免疫细胞"看得见也不管" |
| **C2** 免疫细胞溶解 | 停/删安全服务、卸 Sysmon、注入安全进程 | T1562.001 / T1489 | R8、R17、R18 | 直接裂解 CD4+ T 细胞 |
| **C3** 记忆抹除 | 清日志、删 USN、关审计子类别 | T1070.001 / T1562.002 | R9 | 破坏淋巴结滤泡结构，抹掉"档案" |
| **C4** 屏障穿孔 | 关防火墙、默认入站改放行 | T1562.004 | R8 | 黏膜破损，病原体绕过免疫识别 |
| **C5** 恢复力摧毁 | 删卷影、关还原、删备份 | T1490 | R10 | 破坏骨髓造血微环境 |
| **C6** 抗原伪装/免疫替换 | IFEO 劫持安全工具、白名单投毒 | T1546.012 / T1112 | R16、R4 | 高变异逃逸；或让免疫系统打自己人 |

### 共享规则必须细分

R8 一条规则同时覆盖"关实时防护 / 停安全服务 / 关防火墙"三种手法。只看规则号会把三者混为一谈，
于是 C1/C2/C4 同时"阳性"——这是最常见的归因错误。做法：**规则命中 + 命令行特征命中**才算该毒株阳性；
命令行缺失（R17/R18 注入事件没有命令行）时退回"规则号即证据"。

```
Set-MpPreference -DisableRealtimeMonitoring $true  → C1
net stop WinDefend                                 → C2
netsh advfirewall set allprofiles state off        → C4
（无命令行）                                        → C1 + C2 + C4（保守，宁可多看一眼）
```

---

## 五、诊断：五档分期

| 分期 | 判据（自上而下取第一个成立的） | 处置基调 |
| :--- | :--- | :--- |
| 阴性 | 无缺口 且 无证据 | 维持观察 |
| 免疫崩溃期 | 指数 < 40 **或** 关键资产失效 ≥ 3 项 | 先救命：修"看得见"的那几项 |
| 免疫缺陷期 | 指数 < 75 | 修 + 扰，暂不动手 |
| 急性期 | 指数 ≥ 75 **且** 窗口内有证据 | 冻结取证，修完再谈 |
| 潜伏期 | 指数 ≥ 75 **且** 无活动证据 | 只扰不剿 |

阈值集中在 `core/civ.py` 顶部（`INDEX_IMMUNODEFICIENCY` / `INDEX_AIDS` / `CRITICAL_BROKEN_AIDS`），
PS 侧 `Get-CIVStage` 与之同值；两边改动必须同步，且都有测试钉住。

---

## 六、处置：先抚后剿

> **关于查杀，本项目比不上专业杀软，所以不跟它打阵地战，只打它拆不掉的那一仗：
> 先把自身的免疫系统修回来，再谈清除。**

### 6.1 抚（以抚为主）—— 三档，全部无损

| 档 | 动作 key | 干什么 | 为什么能自动 |
| :--- | :--- | :--- | :--- |
| 抚·修 | `repair:<asset>` | 把被拆掉的免疫组件装回去 | 全是幂等配置项，不删不杀 |
| 抚·扰 | `contain:<strain>` | 枚举异常项、导出日志、钉死现场 | 只读 + 导出，不改状态 |
| 抚·证 | `freeze:<image>` | 机会性感染先冻结、限网、取证 | 复用 `Guerrilla-Response.ps1 -Phase Retreat` |

关键资产先修 = **敌进我退**：不跟正在活动的对手硬碰，先把自己能看能听的能力恢复，
否则后续所有判断都是瞎的。

### 6.2 剿（以剿为柱）—— 四道门槛，缺一不可

`eradication_verdict()` / `Test-CIVEradication`：

| # | 门槛 | 不成立时 |
| :-: | :--- | :--- |
| 1 | **已抚 ≥ 1 轮**（首轮恒不剿） | 「先抚后剿：尚未执行过抚（rounds=0）」 |
| 2 | 同一镜像 ≥ 2 条证据 | 「证据不足：先抚后观」 |
| 3 | 免疫耐受白名单健康（缺失/损坏 → fail-closed） | 「白名单不可信，拒绝剿」 |
| 4 | 目标非禁区、非系统目录、路径无引号/换行/管道 | 「仅抚，交人工研判」 |

第 1 条是**代码保证**，不是流程约定：`plan(rounds=0)` 的返回里 `eradicate` 恒为空。
账本在 `C:\Logs\CIV-state.json`，`-Stage Pacify -Apply` 执行成功才 +1 轮。

第 4 条里的"路径无引号/换行/管道"是**命令注入防护**：命令串由告警里的 `image` 字段拼接而成，
攻击者完全可以用 `C:\Temp\a".exe` 这类文件名改写命令语义。路径可疑就退回人工。

剿的动作序列（`Get-CIVCommands -Key 'strike:...'`）：

```
取证    Get-FileHash → SHA256
清持久  服务（Win32_Service.PathName）/ 计划任务（Actions.Execute）/ WMI 订阅
隔离    Move-Item → C:\Ops\quarantine\civ\<name>.bin
终止    taskkill /T /F /IM <name>
追击    残留扫描（LocalAppData/AppData/ProgramData）+ Run 键复核 + 写免疫记忆
```

### 6.3 十六字诀 → 四拍

| 拍 | 何时 | 动作 | 代码 |
| :--- | :--- | :--- | :--- |
| 敌进我退 | 关键资产失效 / 仍有活动攻击 | 冻结、限网、先修最关键的 1 项 | `ladder='retreat'` |
| 敌驻我扰 | 潜伏期（有缺口、无活动） | 诱饵、监控点、证据固化 | `ladder='harass'` |
| 敌疲我打 | 抚过且证据重复 | 清除持久化 + 隔离载荷 | `ladder='strike'`（destructive） |
| 敌退我追 | 剿后 | 残留扫描 + 写入免疫记忆 | `ladder='pursue'` |

---

## 七、用法

### 7.1 Windows（推荐）

```powershell
# ① 只诊断 + 出计划（默认干跑，不碰系统）
computer\Invoke-CIVResponse.ps1

# ② 执行抚（修自身免疫），成功后记一轮
computer\Invoke-CIVResponse.ps1 -Stage Pacify -Apply

# ③ 再诊断：此时证据仍重复，才会出现「剿」
computer\Invoke-CIVResponse.ps1 -Stage Eradicate -Apply -Confirm 剿

# 离线复算（用导出的姿态快照 + 告警样本，不探测本机）
computer\Invoke-CIVResponse.ps1 -PosturePath posture.json -SimulateAlerts alerts.jsonl

# 机器可读
computer\Invoke-CIVResponse.ps1 -Json
```

### 7.2 跨平台 / 脚本

```bash
python -m unittest tests.test_civ -v          # 判定逻辑的回归

python - <<'PY'
from core import civ
from core.policy import load_tolerance
assets = civ.posture_from_dict({"assets": {"sensor": {"healthy": False, "evidence": "Stopped"}}})
diag = civ.diagnose(assets, [])                # 无告警 → 潜伏期
print(civ.summary(diag))
print(civ.plan(diag, tolerance=load_tolerance('computer/immune-tolerance.json')).render())
PY
```

### 7.3 接到计划任务（可选，本 PR 不自动注册）

```powershell
$act = New-ScheduledTaskAction -Execute 'powershell.exe' `
  -Argument '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File C:\Ops\computer\Invoke-CIVResponse.ps1 -Stage Pacify -Apply'
Register-ScheduledTask -TaskName 'AegisCIVPacify' -Action $act -Trigger (New-ScheduledTaskTrigger -Daily -At 12:10) -RunLevel Highest
```

---

## 八、安全边界（与 README「边界」一致）

1. **默认干跑**：不加 `-Apply` 只打印命令；剿还要 `-Confirm 剿`。两道闸都过才动手。
2. **首轮不剿**：`rounds=0` 时剿动作恒为空——先抚后剿写死在判定里。
3. **fail-closed**：白名单缺失/损坏时剿路径整体关闭（与 `core/policy.require_healthy` 同语义）。
4. **不伤自身**：`lsass/csrss/winlogon/wininit/services` 永为禁区；系统目录只抚不剿。
5. **命令注入防护**：目标路径含 `" ' ` | & ; > <` 或换行 → 拒绝自动处置。
6. **只翻译不执行**：`adapters/windows/civ.py` 只返回命令字符串；执行集中在
   `Invoke-CIVActions`，且每条都进日志。
7. **不承诺对抗 root/管理员**：对手若已拿到管理员，`CIV-state.json` 也能被改；
   本模块保证的是**可审计、可回滚**，不是"杀不掉"。

---

## 九、与现有组件的关系

| 现有 | CIV 怎么用 |
| :--- | :--- |
| R8 / R9 / R10 / R16–R19 | **不重写检测**，作为毒株证据来源 |
| `Guerrilla-Response.ps1` | 冻结/限网直接复用 `-Phase Retreat`，不重复实现 |
| `Verify-SysmonIntegrity.ps1` / `Verify-ImmuneTolerance.ps1` / `New-Sbom.ps1` | 修复后的"复查"直接调用 |
| `immune-tolerance.json` | 剿的安全闸（不健康就不剿） |
| Git = 免疫记忆 | 剿后记录 `aegis-civ-memory/v1`，可提交、可回滚 |
| `Auto-Respond.ps1` | 分工：它管"单次高危行为即时处置"，CIV 管"系统级免疫状态与批处置" |

---

## 十、验证

```powershell
python -m unittest tests.test_civ -v           # 47 项
tests\Run-Tests.ps1 -Detailed                  # 内含 CIV.Tests.ps1 的 32 项
tools\Run-Local-CI.ps1                         # 6 步总闸
```

覆盖的关键判定：毒株归因的文本细分、五档分期边界、四道剿门槛逐一反证、
`rounds=0` 恒不剿、fail-closed、禁区/系统目录/可疑路径拦截、命令翻译完整性。

**双跑一致性**：`core/civ.py` 与 `Invoke-CIVResponse.ps1` 的判据必须同值改同值
（阈值、门槛、毒株 patterns）。两边测试都钉住了这些常量，改单边会红。

---

## 十一、已知局限（如实标注）

| 局限 | 说明 | 后续 |
| :--- | :--- | :--- |
| **剿未真机验证** | 本 PR 的剿路径只做了干跑与单元测试；`taskkill`/`Move-Item` 只在样例上验证过命令形状 | 需一台可回滚的 Windows 虚机做真机演练 |
| WMI 订阅只枚举不删除 | `Get-CimInstance __EventConsumer` 已纳入取证，删除动作留待人工 | 下一版加 `Remove-CimInstance` 白名单式删除 |
| Linux 侧未适配 | `core/civ.py` 与平台无关，但 `adapters/linux/civ.py` 未写（auditd / `systemctl` 探针） | 按 Tier 1 补，复用 `adapters/linux/selfheal.py` 的 runner |
| 未接控制台 | `web/console.py` 还没有 CIV 面板 | 建议加 `/api/civ`：只读诊断 + 手动触发抚 |
| 免疫记忆未自动提交 Git | 只写 `C:\Logs\civ\CIV-memory.jsonl` | 由发布流程或人工 `git add` 归档 |

---

## 十二、一句话总结

> 打不过查杀，就不比查杀。**对手拆我的免疫系统，我就把免疫系统做成可测量、可修复、可举证的东西；
> 修复优先于清除，清除只做支撑——先抚后剿，以抚为主，以剿为柱。**
## 彻底根除（受控）

> 战略：拒绝"带毒生存"；对 CIV 的最终态度是**根除**。工程上根除必须可备份、可验证、可回滚。

| 能力 | 实现 | 安全闸 |
| :--- | :--- | :--- |
| 持久化切断 | 从 R16/R8/R4 告警提取注册表键/服务/计划任务 → **备份** → 删除 → 验证 | 路径/名称白名单；系统关键项拒绝；无备份不删 |
| 内存靶向 | 挂起进程树 → Dump → SHA256 → 强杀 → 本地哈希黑名单 | 仅非系统进程；dump 为应急手段 |
| 回滚 | `-RollbackEradication`：`reg import` / `schtasks /create /xml` / 服务恢复 | 备份缺失/为空则拒绝 |
| 自动执行 | `-AutoEradicate`（仍需 `-Apply -Confirm 剿`） | 默认干跑；四道门槛（已抚≥1/证据≥2/白名单健康/目标安全） |

**哈希拉黑**：写入 `C:\Logs\civ\CIV-hash-blocklist.jsonl` 与 `computer\civ-hash-blocklist.json`；
**不要**把恶意哈希加入 Windows Defender **排除项**——排除=放行，方向相反；需要系统级阻断请用 WDAC/AppLocker。

内核级（驱动/引导）不在在线根除范围，见 [微PE 离线根除指南](PE-Eradication-Guide.md)。
