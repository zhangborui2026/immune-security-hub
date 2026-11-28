# 任务卡 S9 · 最终报告（HTML → PDF）

> **本卡已并入本机实测过的 PDF 流水线经验（见「三、已知大坑」），照做可避免白跑。**

## 你的唯一产出

一条命令能从零生成 `docs/v2/Aegis-Immune-v2-报告.pdf` 的构建链路。
**PDF 是产物，HTML + 脚本才是证据。只交 PDF 不算完成。**

---

## 环境事实

| 项 | 值 |
|---|---|
| 工作副本 | `C:\Ops-wt\S9`（分支 `v2-S9-report`，基线 = **S12 合入之后**的最新 `integration`） |
| Python | `C:\Tools\Miniconda3\python.exe` — **禁止裸调 `python`** |
| Chrome | `C:\Program Files\Google\Chrome\Application\chrome.exe`（已在） |
| Edge | `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`（已在） |
| 权限 | 已是 Administrator |

## 🔴 红线
不要动 `C:\Ops`；不要动业务代码/测试代码；不要停任何服务；不要执行 `sysmon64 -u`。
**绝对不许**截图拼 PDF（文字必须可选中、可搜索）。

---

## 一、数据必须自动生成（S9 的命门）

报告里**每个数字**都要来自文件，**不许手敲**。

| 数据 | 来源 |
|---|---|
| 测试结果 | `docs/v2/pytest-L1.txt`、`pytest-L2.txt`、`unittest-643.txt` |
| 覆盖率 | `docs/v2/coverage.txt` |
| 19 条规则正负样本 | `docs/v2/rule-matrix.md` |
| 回放对比 | `docs/v2/baseline/replay.json` vs `docs/v2/replay-v2.json` |
| P0 反向验证 | `docs/v2/p0-reverse.md` |
| flaky / 乱序 | `docs/v2/flaky-check.txt`、`pytest-random-order.txt` |
| 长稳 | `docs/v2/soak-report.md` |
| 静态门禁 | `docs/v2/lint-report.md`（S12 产出） |
| 安装/体积/会话隔离 | `docs/v2/` 下 S6/S11 的实测记录 |
| 阶段状态与残余风险 | `docs/v2/STATUS.md`、`findings.md` |

**硬要求：任一输入文件缺失 → 脚本必须报错退出（非零退出码），不许用占位符凑一份「看起来完整」的报告。**
一份空报告比没有报告危险得多——它会被当成证据用。

## 二、HTML 技术要求

- **单文件**，CSS 内联，**不引任何 CDN**（离线必须能渲染）
- 打印样式：
```css
@page { size: A4; margin: 18mm 16mm; }
thead { display: table-header-group; }     /* 长表格每页重复表头 */
tr, .card, pre { break-inside: avoid; }     /* 行/代码块不被切断 */
h1 { break-before: page; }                  /* 每章另起页 */
```
- **中文字体显式指定**（否则某些渲染器出方块）：
  `font-family: "Microsoft YaHei", "PingFang SC", "Noto Sans CJK SC", sans-serif;`
  代码块：`Consolas, "Courier New", monospace`
- 长表格（19×2 矩阵、41 条回放）允许缩字号或横向滚动，**不允许溢出被裁切**
- 目录：写章节名不带页码即可，**页码不是验收项**

## 三、已知大坑（本机实测过，照做）

### 坑 1 · Chrome/Edge **写不了中文文件名**，而且会**静默失败**
把中文路径直接传给 `--print-to-pdf` → 不报错、也不产出文件。

**正确做法**：先输出到 **ASCII 临时路径**，再用 `Copy-Item` 改成中文名。
```powershell
$tmpPdf = Join-Path $env:TEMP 'aegis-v2-report.pdf'          # 全 ASCII
& 'C:\Program Files\Google\Chrome\Application\chrome.exe' `
  --headless=new --disable-gpu --no-sandbox `
  --print-to-pdf="$tmpPdf" --no-pdf-header-footer `
  ("file:///" + ((Resolve-Path 'docs\v2\report.html').Path -replace '\\','/'))
# 校验产物存在且 > 0 字节，再改名
Copy-Item $tmpPdf 'docs\v2\Aegis-Immune-v2-报告.pdf' -Force
```

### 坑 2 · 默认页眉页脚会印上文件路径和日期
必须加 `--no-pdf-header-footer`（旧版 Chrome 叫 `--print-to-pdf-no-header`），两个都试。

### 坑 3 · HTML 也必须用 ASCII 路径喂给 Chrome
`file:///` URL 里带中文目录容易转义出错。**把 HTML 复制到 ASCII 临时目录再转换**，或者确认 URL 编码正确。

### 坑 4 · `--no-sandbox` 在这种无人值守环境常常是必需的
不加会因沙箱初始化失败直接退出。

## 四、转换工具（按优先级）
1. **Chrome headless**（本机已装，首选）——命令见坑 1。
2. **Edge headless**（同上参数）。
3. **Electron `printToPDF`**（项目自带，版本可控）。
4. Playwright/Puppeteer —— 要下 Chromium 100 MB+，**不值当**。

## 五、报告章节（照这个顺序，别自己发挥）

1. **摘要**（一页）：做了什么、v1→v2 的关键变化、测试结论一句话
2. **架构**：进程与权限模型（ASCII 图或内联 SVG，不依赖外部图片）
3. **检测能力**：19 条规则 × Sysmon 事件 × ATT&CK 矩阵
4. **等价性证明**：回放 `by_rule` 对比表 + 差异逐条说明 + S7 双跑结果
5. **测试证据**：pytest 输出原文、覆盖率表、正负样本矩阵、四个 P0 反向验证
6. **性能与资源**：启动耗时、内存占用、事件吞吐
7. **安装与卸载**：实测记录、安装包体积构成、会话隔离
8. **已知未完成项与残余风险**：**诚实列，不许留白**（必须含 F4 的 R7/R17/R19 真机不可达、24h 未跑、干净机未验、lint 策略取舍）
9. **附录**：复现步骤——别人照着能跑出同样的数字；每个数字 ↔ 源文件的对应关系

## 六、验收

- [ ] `& 'C:\Tools\Miniconda3\python.exe' tools/build-report.py` **一条命令从零生成 PDF，无手工步骤**
- [ ] **故意删一个输入文件再跑 → 必须报错退出**，不生成半成品（把这次的输出贴出来）
- [ ] 中文无方块、无乱码
- [ ] 长表格不被裁切，表头每页重复
- [ ] 文字可选中、可搜索：**从 PDF 里抽出文本，能搜到 `R17`、`CHAIN_ANCHOR_MISMATCH` 这类字符串**
- [ ] 页数 15–30 页；文件 < 20 MB
- [ ] 报告里每个数字都能在仓库文件中找到出处，附录给对应关系

### 质检建议（可选但推荐）
用 `Windows.Data.Pdf` 或 `pdftoppm` 把前几页渲染成 PNG，肉眼确认表格/代码块/中文没问题；
至少要做**文本抽取断言**（可搜索性），不要只凭"文件生成成功"就认为通过。

## 七、完成定义
PDF 放 `docs/v2/Aegis-Immune-v2-报告.pdf`，同时提交 `report.html`、`tools/build-report.py`、`docs/v2/templates/`（如有）。

## 八、工作纪律
- 完成后 `git commit`，消息 `[v2/S9] <简述>`；**不要 push、不要 merge**。
- 上游输入文件缺失 → **报错退出并告诉 lead 缺哪个**，不要自己造数据。
- 卡住输出 `BLOCKED` + 阻塞点 + 3 个备选方案；**不要退回截图方案**。

## 回报格式
1. 变更清单
2. `build-report.py` 一条命令的完整调用与输出原文
3. 缺输入文件时的报错退出证据
4. 页数、文件大小、SHA256
5. **文本可搜索性抽取断言**输出（能搜到 R17 等）
6. 章节清单与每个数字的来源对照
7. commit hash
8. 已知未完成项
