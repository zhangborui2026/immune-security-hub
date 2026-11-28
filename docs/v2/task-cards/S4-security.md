# 任务卡 S4 · 四个 P0 接口加固

## 你的唯一产出

四个已实测的 P0 漏洞全部失效，且**各有回归测试**（断言副作用不存在，不是断言「没报错」）。

---

## 环境事实（不用调研，直接用）

| 项 | 值 |
|---|---|
| Python | `C:\Tools\Miniconda3\python.exe`（3.13.11）— **禁止裸调 `python`** |
| git | `C:\Tools\Git\cmd\git.exe` |
| pytest | 已装（9.0.2） |
| 权限 | 已是 Administrator |

## 重要前提（别搞错方向）

**4 个 P0 在 v1 基线 `95606f2` 已经修复。**本卡不是「修一个未修的洞」，而是：
**v2 重写 `web/console.py` / `core/receipts.py` 时不得回退，并把回归测试补齐钉死。**
行号会漂移，**以函数名为准**。

## 四个 P0 与当前位置（已核实）

| 编号 | 位置 | 原始缺陷 | v1 现有实现要点 |
|---|---|---|---|
| P0-1 | `web/console.py` `act_proc_kill`（约第 631 行） | `name` 直接格式化进 `taskkill /F /IM "%s.exe"`，实测 `x"; touch /tmp/pwned; echo "` 可落地文件 | 改为 `pid` 正整数校验 + `taskkill /F /PID`，`_taskkill` 走列表参数 |
| P0-2 | `web/console.py` `_auth_ok`（约第 1138 行）、`_origin_ok`（约第 1151 行） | `TOKEN` 为空时返回 True；无 Origin 校验；跨站 `text/plain` POST 被受理；token 走 URL 并写 `console.log` | `_origin_ok` 校验同源 + `_send(403)`；Content-Type 必须 `application/json` 否则 415；token 走 Header |
| P0-3 | `core/receipts.py` | 改事件后整链重算仍 `CHAIN_OK`；删链尾仍 OK；删 `.chain_pos` 重复入链仍 OK；抢 flock 静默 skip 且退出码 0 | 新增 HMAC-SHA256 签名 `sig`（`SIG_PREFIX = 'hmac-sha256:'`，第 27 行）；`hmac.compare_digest` 校验（第 146 行）；`append` 自动填 `prev_hash`/`hash`/`sig`（第 158 行） |
| P0-4 | `Computer/Sysmon-Collector.ps1` `CmdScan`（约第 549 行） | 只取命令行前 400 字符，填充 400 字符即绕过全部命令行类规则 | 已取消截断（`$cmdScan = $cmd`）；**Python 侧由 S2 实现，你只补测试** |

## 允许修改（只有这三个）

`web/console.py`、`core/receipts.py`、`tests/test_console_security.py`（新建）

## 禁止修改

**接口路径与返回结构**（Electron 依赖它）、检测规则、任何 `.ps1`、`core/rules.py`、`docs/v2/baseline/`。
改了接口协议 → 先报告，不要单方面改。

## 目标状态（逐项）

1. **P0-1**：`act_proc_kill` 改为 **PID + 镜像路径**双重校验；绝不把外部字符串拼进命令行。
   `name` 若保留，只允许 `[A-Za-z0-9_.-]`，长度上限 64。非法 → **400**。
2. **P0-2**：非 `127.0.0.1` 强制 Token；校验 `Origin` / `Sec-Fetch-Site`；只接受 `application/json`；
   Token 走 Header **不走 URL**；日志脱敏（不得把 token 写进 `console.log`）。
3. **P0-3**：每日把链头摘要写入独立锚点文件（带 HMAC）；整链重算后返回 `CHAIN_ANCHOR_MISMATCH`。
4. **P0-4**：全量读取（S2 完成实现，你补 399/400/401/4096 边界测试）。

## 验收（必须贴命令 + 完整输出原文）

```powershell
& 'C:\Tools\Miniconda3\python.exe' -m pytest tests/test_console_security.py -q
```

四类 PoC 全部失效，每条至少 1 个用例。**关键断言要断言副作用不存在**：

```python
resp = client.post("/api/proc/kill", json={"name": 'x"; calc; echo "'})
assert resp.status_code == 400
assert not os.path.exists(INTENDED_SIDE_EFFECT_PATH)   # ← 这条才是关键断言
```

另需保证：**不得回退既有 616 条测试**（`-m unittest discover -s tests -p "test_*.py"` 仍 `OK`）。
注意 `tests/test_console.py`、`tests/test_console_http.py`、`tests/test_core.py` 会碰到你改的文件，跑完确认全绿。

## 卡住时

改接口结构会影响 Electron → 输出 `BLOCKED`，**不要单方面改协议**。
