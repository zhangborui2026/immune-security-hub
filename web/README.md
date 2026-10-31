# Aegis-Immune · 控制与调度中心（Web 控制台）

> 纯 Python 标准库实现，**零第三方依赖**，只监听 `127.0.0.1`，可完全离线运行。
> 用途：日常状态总览 + 任务/服务控制 + 白名单管理 + 现场演示。

## 启动

双击 **`启动控制台.bat`**，或命令行：

```bat
cd /d C:\Ops\web
G:\05_Development\Miniconda3\python.exe console.py --port 8808
```

浏览器会自动打开 <http://127.0.0.1:8808/>。关闭窗口即停止。

可选参数：

```bat
python console.py --port 8808 --no-open   :: 不自动开浏览器
python console.py --port 9000             :: 换端口
```

## 页面能做什么

| 区域 | 能力 |
| :--- | :--- |
| 概览卡片 | 免疫耐受条目数、守护进程在线数、计划任务数、WatchdogSvc 状态、FIM 状态 |
| 守护进程与服务 | Guardian / PopupBlocker / Monitor / WatchdogSvc 在线状态与 PID，可一键重启 |
| 计划任务 | 8 项任务的 State / 上次 / 下次 / LastResult，可运行或停止 |
| 免疫耐受 | 分类、条目统计；输入进程名即可**加白（自动 git commit + 热生效）/ 预览 / 回滚** |
| 演示动作 | 完整性校验（FIM）、深度清理预览、认知欺骗诱饵、现场快照 |
| 日志 | 读取 Guardian / Watchdog / FIM / Guerrilla / DeepCleaner 日志尾部 |
| 执行输出 | 展示每条动作的真实命令行输出 |

## 架构

```
浏览器 (127.0.0.1:8808)
   │  fetch /api/status, /api/action ...
   ▼
console.py  ── 标准库 ThreadingHTTPServer，动作白名单校验
   │  subprocess
   ▼
Get-Status.ps1（采集状态 JSON）
Add-ImmuneTolerance.ps1 / Verify-ImmuneTolerance.ps1 / Deep-Cleaner.ps1 / Guerrilla-Response.ps1
schtasks / taskkill / Get-Service
```

## 安全边界

- 仅绑定 `127.0.0.1`，不对外网开放；
- 所有动作走**服务端白名单**（任务名、服务名、脚本、游击战阶段），不接受任意命令；
- 无外网依赖（不引用任何 CDN），断网可正常演示。

## 文件

```
C:\Ops\web\
├─ console.py          # 控制台服务端（HTTP + API + 页面）
├─ Get-Status.ps1      # 状态采集（JSON）
├─ 启动控制台.bat      # 一键启动
├─ README.md           # 本文件
└─ console.log         # 运行日志（自动生成，不入库）
```

## 现场演示建议（2 分钟）

1. 打开控制台 → 指着 5 张卡片讲"免疫耐受 86 条 / 守护进程在线 / 8 项任务 / 服务自愈 / FIM"；
2. 在「免疫耐受」输入 `windbg` → 点**预览** → 再点**加白**，展示自动提交 Git 与重启守护；
3. 点「完整性校验（FIM）」，展示"以 Git HEAD 为基准"的自愈；
4. 点「认知欺骗诱饵」，展示 48 个诱饵文件的生成；
5. 切到「日志」看 Guardian 实时记录，收尾。

## 说明

- 控制台是**按需启动**的，不常驻、不注册计划任务；
- 所有 PowerShell 调用都走 `-NoProfile -ExecutionPolicy Bypass`，与系统策略解耦。
