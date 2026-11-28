# 任务卡 S9 · 最终报告（HTML → PDF）

## 你的唯一产出

一条命令能从零生成 `docs/v2/Aegis-Immune-v2-报告.pdf` 的构建链路。
**PDF 是产物，HTML + 脚本才是证据。只交 PDF 不算完成。**

---

## 环境事实（不用调研）

| 项 | 值 |
|---|---|
| 工作副本 | `C:\Ops-wt\S9`（分支 `v2-S9-report`） |
| 分支基线 | 从 S8 合入后的最新 `v2` 派生 |
| Python | `C:\Tools\Miniconda3\python.exe` — **禁止裸调 `python`** |
| Edge | `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`（**已确认存在**） |
| 备选转换 | 项目自带 Electron `webContents.printToPDF` |

## 允许修改

`tools/build-report.py`（新建）、`docs/v2/report.html`（生成物）、`docs/v2/templates/`（新建）

## 禁止修改

任何业务代码、测试代码、其他人的报告文件（**只读**）、`docs/v2/baseline/`。

## S9.1 数据必须自动生成（**这一条是命门**）

报告里**每个数字**都要来自文件，**不许手敲**。

| 数据 | 来源 |
|---|---|
| 测试结果 | `docs/v2/pytest-L1.txt`、`pytest-L2.txt` |
| 覆盖率 | `docs/v2/coverage.txt`（或 `coverage.json`） |
| 19 条规则正负样本 | `docs/v2/rule-matrix.md` |
| 回放对比 | `docs/v2/baseline/replay.json` vs `docs/v2/replay-v2.json` |
| P0 反向验证 | `docs/v2/p0-reverse.md` |
| flaky 检查 | `tools/flaky-check.py` 输出 |
| 长稳 | `docs/v2/soak-report.md` |
| 体积/安装 | S6 的实测记录 |

**硬要求：任一输入文件缺失，脚本必须报错退出（非零退出码），不许用占位符凑一份「看起来完整」的报告。**
一份空报告比没有报告危险得多——它会被当成证据用。

## S9.2 HTML 技术要求

- **单文件**，CSS 内联，**不引任何 CDN**（离线必须能渲染）
- 打印样式：
```css
@page { size: A4; margin: 18mm 16mm; }
thead { display: table-header-group; }        /* 长表格每页重复表头 */
tr, .card, pre { break-inside: avoid; }        /* 行/代码块不被切断 */
h1 { break-before: page; }                     /* 每章另起页 */
```
- **中文字体显式指定**，否则某些渲染器出方块：
  `font-family: "Microsoft YaHei", "PingFang SC", "Noto Sans CJK SC", sans-serif;`
  代码块用 `Consolas, "Courier New", monospace`
- 长表格（19×2 矩阵、41 条回放）允许缩字号或横向滚动，**不允许溢出被裁切**
- 目录：写章节名不带页码即可，页码不是验收项

## S9.3 转换工具（按优先级）

**1. Edge 无头（首选，零依赖）**
```powershell
$html = (Resolve-Path .\docs\v2\report.html).Path.Replace('\','/')
$pdf  = (Join-Path $PWD 'docs\v2\Aegis-Immune-v2-报告.pdf')
& "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" `
  --headless --disable-gpu --no-pdf-header-footer `
  --print-to-pdf="$pdf" "file:///$html"
```
页眉页脚参数不同版本名字不一样（`--no-pdf-header-footer` / `--print-to-pdf-no-header`），跑不通就两个都试。
默认页眉会印文件路径和日期，**一定要去掉**。

**2. Electron `printToPDF`**（版本可控，零新增依赖）
**3. Playwright / Puppeteer** —— 要下 Chromium 100 MB+，不值当。

**绝对不许**：截图后拼成 PDF。文字不可选、不可搜索，等于交了一张图，没法当证据用。

## S9.4 报告章节（照这个顺序，别自己发挥）

1. **摘要**（一页）：做了什么、v1→v2 的关键变化、测试结论一句话
2. **架构**：进程与权限模型（ASCII 图或内联 SVG，不依赖外部图片）
3. **检测能力**：19 条规则 × Sysmon 事件 × ATT&CK 矩阵
4. **等价性证明**：回放 `by_rule` 对比表 + 差异逐条说明
5. **测试证据**：pytest 输出原文、覆盖率表、正负样本矩阵、P0 反向验证
6. **性能与资源**：启动耗时、内存占用、事件吞吐
7. **安装与卸载**：实测记录、安装包体积构成
8. **已知未完成项与残余风险**：诚实列，不许留白
9. **附录**：复现步骤——别人照着能跑出同样的数字

## S9.5 验收

- [ ] `& 'C:\Tools\Miniconda3\python.exe' tools/build-report.py` **一条命令从零生成 PDF，无手工步骤**
- [ ] 输入缺失时脚本**报错退出**，不生成半成品
- [ ] 中文无方块、无乱码
- [ ] 长表格不被裁切，表头每页重复
- [ ] 文字可选中、可搜索（`Ctrl+F` 搜得到 `R17`）
- [ ] 页数合理（预期 15–30 页）
- [ ] 文件 < 20 MB
- [ ] 报告里每个数字都能在仓库文件中找到出处，**附录给对应关系**

## S9.6 完成定义

PDF 放 `docs/v2/Aegis-Immune-v2-报告.pdf`，同时提交 `report.html` 和 `tools/build-report.py`。

## 卡住时

Edge 无头转换出空白页或乱码 → 换 Electron `printToPDF`；两个都不行再输出 `BLOCKED`，
**不要退回截图方案**。另外：上游输入文件缺失时，**报错退出并告诉 lead 缺哪个**，不要自己造数据。
