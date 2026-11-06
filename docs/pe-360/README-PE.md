# 微PE 离线清除 360 —— 操作手册

> 适用场景：360 安全卫士卸载不动、卸完留残、或它反复自恢复（自我保护驱动拒绝结束进程）。
> 原理：WinPE 里**360 的驱动与服务根本不加载**，它的自我保护完全失效，因此可以彻底删除文件与注册表项。
>
> 本包位置：`C:\Ops\_releases\pe-360\`（在 PE 里就是 `<系统盘>\Ops\_releases\pe-360\`）

---

## 0. 先做决策：是否真的需要进 PE

| 情况 | 建议 |
| :--- | :--- |
| 正常模式下 `uninst.exe` 能跑完卸载 | **不需要 PE**，卸完跑 `tools\clean-360.ps1` 即可 |
| 卸载器被 360 自我保护拦住 / 卡住 / 卸载后 360 又回来 | **进 PE，用本包离线清除** |

> 进 PE 前，先在 Windows 里记下：`C:\Program Files (x86)\360` 是否存在、12 个驱动的名字（本包已内置列表）。

---

## 1. 怎么进入微PE

你这台是**已把微PE装到本机启动菜单**（不是 U 盘），所以：

1. **正常重启**（开始菜单 → 电源 → 重启）
2. 开机出现启动菜单时，用方向键选 **「微PE工具箱」/「WePE」** 那一项，回车
3. 进入 PE 桌面（通常是蓝色/灰色极简桌面，左下角有"开始"菜单）

> 如果启动菜单里没有 PE 项：开机按 **F8**（华硕主板）或 **ESC / F8**（华硕整机）进启动菜单再选；
> 都进不去就在 BIOS 里把启动顺序调整一下。参考官方说明：<https://www.wepe.com.cn/ubook/bootpe.html>

---

## 2. 进 PE 后第一件事：确认"系统盘"是哪个字母

PE 里盘符**可能变化**（你的 Windows 可能不是 C:）。

打开 PE 桌面的 **「此电脑 / 我的电脑」**，看哪个盘根目录下有 **`Windows` 文件夹**——那个就是系统盘。

- 如果是 `C:` → 本包默认值可直接用
- 如果是 `D:` / `E:` → 用记事本打开每个 `.bat`，把第一行 `set "WINDRV=C:"` 改成对应盘符（保存后再运行）

---

## 3. 运行顺序（在 PE 的「命令提示符」里）

打开 PE 开始菜单 → **「命令提示符 / cmd」**，然后：

```bat
:: 假设系统盘是 C:（不是就换成对应字母）
cd /d C:\Ops\_releases\pe-360

00-BACKUP.bat          :: 备份注册表 hive + 列出 360 现存文件（必做！）
10-REMOVE-SERVICES.bat :: 删除 360 服务/驱动注册项
15-CHECK-FILTERS.bat   :: 检查 360 是否挂在磁盘过滤链上（只读，看清楚再继续）
20-REMOVE-RUN.bat      :: 删除开机自启项
25-REMOVE-UNINSTALL.bat:: 删除卸载信息/厂商键（含中文键名，已处理好编码）
30-REMOVE-TASKS.bat    :: 删除 360 计划任务文件
40-REMOVE-FILES.bat    :: 删除 672 MB 目录 + 12 个驱动文件 + 快捷方式
99-VERIFY.bat          :: 复核是否清干净
```

每一步都会 `pause`，看清输出再按键继续。

---

## 4. 15-CHECK-FILTERS 出现 360FsFlt 怎么办（唯一有风险的一步）

360 的文件过滤驱动可能挂在磁盘/卷的 `UpperFilters` 上。**如果 15 步输出里看到 `360FsFlt`：**

1. 打开 PE 桌面的 **注册表编辑器**（regedit）
2. 选中 `HKEY_LOCAL_MACHINE` → 菜单「文件」→「加载配置单元」
3. 选择 `C:\Windows\System32\config\SYSTEM`，输入项名称 `PE_SYSTEM`
4. 定位到 `HKLM\PE_SYSTEM\ControlSet001\Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}\UpperFilters`
5. 双击 `UpperFilters`，**只删掉 `360FsFlt` 这一行**，其它保留（尤其别删 `PartMgr` 等）
6. 返回 `HKEY_LOCAL_MACHINE` → 选中 `PE_SYSTEM` → 「文件」→「卸载配置单元」

> 若 15 步没看到 360FsFlt，可以跳过这一步。

---

## 5. 回滚（万一不想删了 / 删坏了）

`00-BACKUP.bat` 已把三个 hive 备份到：

```
<系统盘>\pe360-backup\SYSTEM.bak
<系统盘>\pe360-backup\SOFTWARE.bak
<系统盘>\pe360-backup\DEFAULT.bak
```

回滚：在 PE 里把这些 `.bak` 复制回 `C:\Windows\System32\config\` 并改名（去掉 `.bak`）。
**只在真的出问题时用**，文件删除是不可逆的（但 360 的文件删了也无所谓）。

---

## 6. 退出 PE 后

1. 重启回 Windows
2. 确认没有 360 进程：
   ```powershell
   Get-Process *360*,*ZhuDong*,*safesvr* -ErrorAction SilentlyContinue
   Get-Service *360* ,ZhuDong* -ErrorAction SilentlyContinue
   ```
3. 应用终极防御（阻止再次安装）：
   ```powershell
   powershell -ExecutionPolicy Bypass -File C:\Ops\computer\Deny-360Install.ps1 -Apply
   ```
4. 复测：下载一个 360 安装包双击 → 应被系统拒绝（并可在桌面看到《为什么不要装 360.txt》）

---

## 7. 脚本清单

| 脚本 | 作用 | 可逆 |
| :--- | :--- | :--- |
| `00-BACKUP.bat` | 备份 hive + 清点文件 | — |
| `10-REMOVE-SERVICES.bat` | 删 360 服务/驱动键 | 可（恢复 hive） |
| `15-CHECK-FILTERS.bat` | 只读检查过滤链 | — |
| `20-REMOVE-RUN.bat` | 删自启项 | 可（.reg 备份） |
| `25-REMOVE-UNINSTALL.bat/.reg` | 删卸载信息/厂商键 | 可（恢复 hive） |
| `30-REMOVE-TASKS.bat` | 删计划任务 | 可 |
| `40-REMOVE-FILES.bat` | 删目录/驱动/快捷方式 | **不可逆** |
| `99-VERIFY.bat` | 复核 | — |
