# 浠诲姟鍗?S3 路 鏈嶅姟鍖?+ 鑷剤 + 瀹夎/鍗歌浇

## 浣犵殑鍞竴浜у嚭

`AegisEngine.exe` 鑳戒綔涓?Windows 鏈嶅姟瀹夎銆佸紑鏈鸿嚜鍚€佸穿婧?30 绉掑唴鑷仮澶嶃€佸彲骞插噣鍗歌浇锛?涓?*鏃犱汉鐧诲綍锛圫ession 0锛夋椂浠嶄骇鐢熷憡璀?*銆?
---

## 鐜浜嬪疄锛堜笉鐢ㄨ皟鐮旓級

| 椤?| 鍊?|
|---|---|
| 宸ヤ綔鍓湰 | `C:\Ops-wt\S3`锛堝垎鏀?`v2-S3-service`锛?|
| 鍒嗘敮鍩虹嚎 | **蹇呴』浠?`v2-S2-rules` 鍚堝叆鍚庣殑鏈€鏂?`v2` 娲剧敓**锛堜緷璧?S1 閲囬泦灞?+ S2 瑙勫垯灞傦級 |
| Python | `C:\Tools\Miniconda3\python.exe` 鈥?**绂佹瑁歌皟 `python`** |
| git | `C:\Tools\Git\cmd\git.exe` |
| PowerShell | `powershell.exe`锛?.1锛屾病鏈?pwsh 7锛?|
| 鏉冮檺 | **宸叉槸 Administrator**锛岀洿鎺?`sc.exe create` 鍙敤锛屾棤闇€鎻愭潈鐢宠 |
| Sysmon | `Sysmon64` Running锛岄厤缃湪 `tools/sysmon/aegis-sysmon.xml` |
| 鍙傝€冨疄鐜?| `computer/Guardian.ps1`銆乣Install-Aegis.ps1`銆乣computer/Uninstall-Aegis.ps1` |

## 鍏佽淇敼

`service/`锛堟柊寤猴級銆乣installer/`锛堟柊寤猴級銆乣tools/verify-elevated.ps1`

## 绂佹淇敼

妫€娴嬭鍒欍€佷换浣?`.ps1`锛堜繚鐣欎綔鍩哄噯锛夈€乣collector/`銆乣core/rules_win.py`銆乣web/console.py`銆乣docs/v2/baseline/`銆?
## 浠诲姟

1. **鏈嶅姟娉ㄥ唽**锛氶閫?`pywin32` 鐨?`win32serviceutil`锛坄& 'C:\Tools\Miniconda3\python.exe' -m pip install pywin32`锛夈€?   杩囨浮鏂规鍙敤 NSSM锛堟敞鎰忔惡甯?license锛屼笖绗笁鏂?exe 浼氳繘鏉€杞閲庯級鈥斺€?*棣栭€?pywin32**銆?   - `SERVICE_START_NAME` = `LocalSystem`锛宍START_TYPE` = `AUTO_START`
   - SCM 鎭㈠绛栫暐锛氬穿婧冨悗鑷姩閲嶅惎锛堝け璐ラ噸鍚棿闅?鈮?30 s锛?2. **鑷剤杩佺Щ**锛堝鏍?`computer/Guardian.ps1`锛屾敞鎰忓叾涓 175-190 琛屽師涓?`nssm install` + `Start-Service`锛夛細
   - 鏈嶅姟琚仠 鈫?鎷夎捣
   - 閰嶇疆琚敼 鈫?鎸夊熀绾垮洖婊?   - Sysmon 閰嶇疆寮傚父 鈫?閲嶈閰嶇疆
3. **瀹夎楠屾敹杩佺Щ**锛歚Install-Aegis.ps1` 鐨?**8 椤归獙鏀?*鏀逛负 Python 瀹炵幇銆?4. **鍗歌浇娴佺▼**锛歚sc stop` 鈫?`sc delete` 鈫?`sysmon64 -u` 鈫?娓呰鍒掍换鍔★紙濡傛湁娈嬬暀锛夆啋 鍒犳畫鐣欑洰褰曘€?
## 纭€ц璁＄害鏉燂紙鍐欒繘娉ㄩ噴锛屼笉鎺ュ彈鍐嶈璁猴級

1. **寮曟搸涓嶈兘鏄?Electron 鐨勫瓙杩涚▼銆?* UI 鍏抽棴鍚庨槻鎶ゅ繀椤荤户缁紱鐢ㄦ埛鏈櫥褰曟椂闃叉姢蹇呴』宸ヤ綔銆?2. **UI 涓嶇户鎵垮紩鎿庢潈闄愩€?* Electron 浠ユ櫘閫氱敤鎴疯繍琛岋紝閫氳繃 Token 璁块棶鎺ュ彛銆?3. **鏉冮檺鍙湪瀹夎鏃剁敵璇蜂竴娆°€?* 涓嶅厑璁告瘡娆″惎鍔ㄥ脊 UAC锛?*涓嶅厑璁哥敤璁″垝浠诲姟銆屾渶楂樻潈闄愩€嶇粫杩?*銆?
## 楠屾敹锛堝凡鏄鐞嗗憳锛岀洿鎺ヨ窇锛?
```powershell
sc.exe query AegisEngine      # 鏈熸湜 STATE: RUNNING
sc.exe qc AegisEngine         # 鏈熸湜 START_TYPE: AUTO_START, SERVICE_START_NAME: LocalSystem
Stop-Process -Name AegisEngine -Force; Start-Sleep 35; sc.exe query AegisEngine   # 鏈熸湜鑷鎭㈠ RUNNING
```
- **閿佸睆/鏃犱汉鐧诲綍鐘舵€佷笅浠嶄骇鐢熷憡璀?*锛氱敤璁″垝浠诲姟瑙﹀彂涓€涓?R2 浜嬩欢楠岃瘉銆?- **鍏抽棴 Electron 绐楀彛鍚庯紝鍛婅缁х画鍐欏叆**锛堣嫢 S5 灏氭湭灏辩华锛屽彲鐢ㄧ洿鎺ヨ皟 API 浠ｆ浛骞舵敞鏄庯級銆?- 鍗歌浇鍚庝笁椤规鏌ュ共鍑€锛?```powershell
sc.exe query AegisEngine                                   # 搴旀姤 1060锛堟湇鍔′笉瀛樺湪锛?schtasks /query /fo LIST | Select-String -Pattern "Aegis"   # 搴斾负绌?& "$env:ProgramFiles\Sysmon\sysmon64.exe" -c                # 搴旀姤鏈畨瑁?```

## 闄勶細涓€娆℃彁鏉冭窇瀹屽叏閮ㄦ鏌?
鎸変换鍔′功闄勫綍 B 寤?`tools/verify-elevated.ps1`锛堥《閮?`param([switch]$RunTests)`锛夛紝
杈撳嚭 JSON 鍒?`docs/v2/verify-elevated.json`銆傛湰鏈哄凡鏄鐞嗗憳锛?*涓€娆¤窇瀹岋紝涓嶈鍙嶅寮?UAC**銆?
## 鍗′綇鏃?
杈撳嚭 `BLOCKED` + 闃诲鐐?+ 3 涓閫夋柟妗堛€?**涓嶈鐢ㄨ鍒掍换鍔＄粫杩囨潈闄?*锛?*涓嶈涓轰簡璁╂湇鍔¤捣鏉ヨ€屾斁瀹芥娴?*銆?
---

## 🔴 真机安全红线（优先级高于任何验收项）

1. **绝对不要执行 `sysmon64 -u`，不要 `sc stop Sysmon64`，不要禁用 Sysmon，不要改 `C:\Ops\tools\sysmon\aegis-sysmon.xml`。**
   Sysmon 是本机唯一检测数据源。卸载流程里「卸载 Sysmon」这一步**只实现代码 + mock 单测验证**，
   并在回报里列为「已知未完成项：Sysmon 卸载未在真机执行（保护本机检测能力）」。
2. **不要创建 `HKLM/HKCU\...\CurrentVersion\Run` 自启动项，不要触发 R19 场景。**
   本机 `auto-respond.local.json` 是 `enabled=true`、`killRules=["R16","R19"]`，会**真的杀进程**。
   造事件一律用 R2 或合成事件。
3. **不要停用/删除 v1 的计划任务**（`Aegis*`）。只清理你自己创建的任务。
4. Sysmon 服务在验收结束时必须仍是 `Running`。
