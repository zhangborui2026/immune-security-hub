# S8 · 四个 P0 的反向验证（回滚 → 测试变红 → 还原）

> 目的：证明 `tests/test_s8_p0.py` 的断言**不是恒真式**。
> 做法：在本 worktree 里把每个 P0 的修复**临时**改回旧实现 → 跑对应用例 →
> 记录变红原文 → `git checkout -- <file>` 还原 → 确认 `git diff` 为空。
> **回滚从未提交**；S8 最终 commit 只含测试与文档。

| P0 | 回滚文件 | 被验证用例 | 结果 |
|---|---|---|---|
| P0-1 命令注入 | `web/console.py` `act_proc_kill` | 2 条（直接调用 + HTTP） | ✅ 2 failed |
| P0-2 零认证/CSRF | `web/console.py` `_origin_ok` / `_json_content_type` | 1 条（跨站 + 非 JSON + URL token + 无 token） | ✅ 1 failed |
| P0-3 哈希链锚点 | `core/receipts.py` `_check_anchor` | 2 条（整链重算 / 删尾） | ✅ 2 failed |
| P0-4 CmdScan 截断 | `collector/normalize.py` `normalize_event_data` | 1 条（401/4096/1MB） | ✅ 1 failed |

---

## P0-1 · 命令注入

### 回滚（临时改回旧实现）

```diff
     raw_pid = payload.get('pid')
+    # S8 反向验证临时回滚（P0-1 旧实现）：把外部 name 直接拼进 shell 命令。
+    subprocess.run('taskkill /F /IM "%s.exe"' % (payload.get('name') or ''),
+                   shell=True, capture_output=True, timeout=60)
+    return 200, 'S8 reverse-rollback P0-1'
```

### 命令

```powershell
python -m pytest tests/test_s8_p0.py::test_p0_1_injection_name_rejected_and_no_file_side_effect tests/test_s8_p0.py::test_p0_1_http_action_injection_has_no_side_effect -q -p no:cacheprovider
```

### 变红输出原文

```text
FF                                                                       [100%]
================================== FAILURES ===================================
__________ test_p0_1_injection_name_rejected_and_no_file_side_effect __________

    def test_p0_1_injection_name_rejected_and_no_file_side_effect(tmp_path: Path) -> None:
        c = load_console()
        marker = tmp_path / 'pwned.txt'
        payload = _injection(marker)
        with mock.patch.object(c, '_taskkill') as taskkill, \
                mock.patch.object(c, '_proc_image_name') as image:
            code, message = c.act_proc_kill({'name': payload})
        taskkill.assert_not_called()
        image.assert_not_called()
        # 关键断言：先证明副作用不存在，再谈返回码
>       assert not marker.exists(), 'P0-1：注入 payload 落地了文件 %s' % marker
E       AssertionError: P0-1：注入 payload 落地了文件 D:\Temp\pytest-of-Administrator\pytest-75\test_p0_1_injection_name_rejec0\pwned.txt
E       assert not True
E        +  where True = exists()
E        +    where exists = WindowsPath('D:/Temp/pytest-of-Administrator/pytest-75/test_p0_1_injection_name_rejec0/pwned.txt').exists

tests\test_s8_p0.py:121: AssertionError
_____________ test_p0_1_http_action_injection_has_no_side_effect ______________

    def test_p0_1_http_action_injection_has_no_side_effect(tmp_path: Path) -> None:
        marker = tmp_path / 'pwned-http.txt'
        with console_server(tmp_path) as (c, port):
            code, body = _post_json(
                port, '/api/action',
                {'action': 'proc_kill', 'name': _injection(marker)},
                {'X-Aegis-Token': TOKEN,
                 'Origin': 'http://127.0.0.1:%d' % port})
        assert code == 200, body          # do_POST 把 dispatch 的 400 包在 200 里
>       assert not marker.exists(), 'P0-1：HTTP 注入 payload 落地了文件 %s' % marker
E       AssertionError: P0-1：HTTP 注入 payload 落地了文件 D:\Temp\pytest-of-Administrator\pytest-75\test_p0_1_http_action_injectio0\pwned-http.txt
E       assert not True
E        +  where True = exists()
E        +    where exists = WindowsPath('D:/Temp/pytest-of-Administrator/pytest-75/test_p0_1_http_action_injectio0/pwned-http.txt').exists

tests\test_s8_p0.py:135: AssertionError
=========================== short test summary info ===========================
FAILED tests/test_s8_p0.py::test_p0_1_injection_name_rejected_and_no_file_side_effect
FAILED tests/test_s8_p0.py::test_p0_1_http_action_injection_has_no_side_effect
2 failed in 1.05s
```

> 证明：回滚后 shell 真的落地了 `pwned.txt` / `pwned-http.txt`（`exists() = True`）。
> 修复版本下这两条用例为绿，且 `_taskkill` 未被调用。

### 还原

```powershell
git checkout -- web/console.py     # git diff 为空
```

---

## P0-2 · 零认证 / CSRF

### 回滚（临时改回旧实现）

```diff
     def _origin_ok(self) -> bool:
         ...
+        return True  # S8 反向验证临时回滚（P0-2 旧实现：不做同源校验）

     def _json_content_type(self):
+        return True  # S8 反向验证临时回滚（P0-2 旧实现：不校验 Content-Type）
         ctype = (self.headers.get('Content-Type') or '').split(';')[0].strip().lower()
```

### 命令

```powershell
python -m pytest tests/test_s8_p0.py::test_p0_2_cross_site_and_non_json_never_reach_dispatch -q -p no:cacheprovider
```

### 变红输出原文

```text
F                                                                        [100%]
================================== FAILURES ===================================
___________ test_p0_2_cross_site_and_non_json_never_reach_dispatch ____________

    def test_p0_2_cross_site_and_non_json_never_reach_dispatch(tmp_path: Path) -> None:
        with console_server(tmp_path) as (c, port), \
                dispatch_probe(c, tmp_path) as (sentinel, calls):
            # a) 伪造 Origin（跨站）+ text/plain：必须先被同源校验拒绝
            code, _ = _post_json(
                port, '/api/action', {'action': 'report'},
                {'X-Aegis-Token': TOKEN, 'Origin': 'http://evil.example'},
                content_type='text/plain')
>           assert not sentinel.exists(), 'P0-2：跨站请求到达了 dispatch'
E           AssertionError: P0-2：跨站请求到达了 dispatch
E           assert not True
E            +  where True = exists()
E            +    where exists = WindowsPath('D:/Temp/pytest-of-Administrator/pytest-76/test_p0_2_cross_site_and_non_j0/dispatched.txt').exists

tests\test_s8_p0.py:165: AssertionError
=========================== short test summary info ===========================
FAILED tests/test_s8_p0.py::test_p0_2_cross_site_and_non_json_never_reach_dispatch
1 failed in 0.78s
```

> 证明：回滚后伪造 Origin 的跨站 `text/plain` 请求越过了鉴权，**真的写到**
> 了 `dispatch` 的哨兵文件；修复版本下返回 403/415/401，哨兵文件不存在。

### 还原

```powershell
git checkout -- web/console.py     # git diff 为空
```

---

## P0-3 · 哈希链无外部锚定

### 回滚（临时让锚点校验恒通过）

```diff
     explicit = bool(str(anchor_path or '').strip())
+    return {'checked': False, 'ok': True, 'path': anchor_path,
+            'reason': 'S8 reverse-rollback P0-3'}  # 临时回滚：不做锚点校验
```

### 命令

```powershell
python -m pytest tests/test_s8_p0.py -k p0_3 -q -p no:cacheprovider
```

### 变红输出原文

```text
FF.                                                                      [100%]
================================== FAILURES ===================================
________ test_p0_3_full_rechain_detected_by_anchor_without_side_effect ________

        tampered = _rechain_with_tamper(receipts, lines)
        # 前提：没有锚点时，整链重算的伪造链“自洽”，旧实现会误报 CHAIN_OK
        assert receipts.verify_chain(tampered)['ok'] is True

        chain_path.write_text('\n'.join(tampered) + '\n', encoding='utf-8')
        before_chain = chain_path.read_bytes()
        before_anchor = anchor_path.read_bytes()
        before_files = sorted(p.name for p in tmp_path.iterdir())

        result = receipts.verify_chain(
            chain_path.read_text(encoding='utf-8').splitlines(),
            anchor_path=str(anchor_path))

>       assert result['ok'] is False
E       assert True is False

tests\test_s8_p0.py:273: AssertionError
__________________ test_p0_3_deleted_tail_detected_by_anchor __________________

        shortened = lines[:-2]
        assert receipts.verify_chain(shortened)['ok'] is True   # 删尾后仍自洽
        before = anchor_path.read_bytes()
        result = receipts.verify_chain(shortened, anchor_path=str(anchor_path))
>       assert result['ok'] is False
E       assert True is False

tests\test_s8_p0.py:297: AssertionError
=========================== short test summary info ===========================
FAILED tests/test_s8_p0.py::test_p0_3_full_rechain_detected_by_anchor_without_side_effect
FAILED tests/test_s8_p0.py::test_p0_3_deleted_tail_detected_by_anchor - asser...
2 failed, 1 passed, 7 deselected in 0.21s
```

> 证明：回滚后“改内容 + 整链重算 + 删尾”都被判 `CHAIN_OK`（`result['ok'] is True`）；
> 修复版本返回 `CHAIN_ANCHOR_MISMATCH`，并保持链文件/锚点文件逐字节不变。
> 第 3 条 `test_p0_3_write_anchor_cannot_bless_tampered_chain` 在此回滚下仍为绿，
> 因为它验证的是**另一个独立防护**（`write_daily_anchor` 拒绝覆盖旧锚点），
> 不受 `_check_anchor` 回滚影响——这是预期行为，不是漏测。

### 还原

```powershell
git checkout -- core/receipts.py   # git diff 为空
```

---

## P0-4 · CmdScan 400 字符截断

### 回滚（临时改回旧实现）

```diff
     command_line = _text(data, 'CommandLine')
     cmd_store = truncate_command_line(command_line)
-    cmd_scan = command_line
+    cmd_scan = command_line[:400]  # S8 reverse-rollback（P0-4 旧实现：400 字符截断）
```

### 命令

```powershell
python -m pytest tests/test_s8_p0.py -k p0_4 -q -p no:cacheprovider
```

### 变红输出原文

```text
F                                                                        [100%]
================================== FAILURES ===================================
__________________ test_p0_4_cmdscan_full_scan_via_collector __________________

    def test_p0_4_cmdscan_full_scan_via_collector() -> None:
        from collector.normalize import normalize_event_data
        from core import rules_win

        for padding in (401, 4096, 1_000_000):
            command = ('C' * padding) + ' -enc SQBFAFgA'
            event = normalize_event_data({'CommandLine': command},
                                         datetime(2026, 11, 28, 12, 0, 0), 1)
>           assert len(event.cmd_scan) == len(command)
E           AssertionError: assert 400 == 415
E            +  where 400 = len('CCCC...CCCC')
E            +  and   415 = len('CCCC...CCCC -enc SQBFAFgA')

tests\test_s8_p0.py:335: AssertionError
=========================== short test summary info ===========================
FAILED tests/test_s8_p0.py::test_p0_4_cmdscan_full_scan_via_collector - Asser...
1 failed, 9 deselected in 0.14s
```

> 证明：回滚后 401 字符的 payload 只剩 400 字符进入判定（`-enc` 在窗口外），
> 与 v1 的“填充 400 字符绕过全部命令行规则”一致；修复版本 `cmd_scan` 完整。

### 还原

```powershell
git checkout -- collector/normalize.py   # git diff 为空
```

---

## 还原确认

四次回滚验证后：

```text
git status --short
 M tools/verify-elevated.ps1        # S8 允许的脚本扩充（不是 P0 回滚）
?? pytest.ini / tests/test_s8_*.py / docs/v2/...  # S8 新增交付物
```

`git diff --numstat -- web/console.py core/receipts.py collector/normalize.py` **无输出**
（三个业务文件均与 HEAD 完全一致）。**没有任何回滚代码进入提交。**
