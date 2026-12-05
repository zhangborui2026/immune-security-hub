# Aegis-Immune v2.0.1 · Electron 单元测试 + 渗透测试报告

日期：2026-12-06
环境：Windows 11 / Electron 45.5.0 / Node 24 / 已安装 `Aegis-Immune-Setup-2.0.1.exe`

## 1. 结果汇总

| 套件 | 命令 | 结果 |
| :--- | :--- | :--- |
| Electron 单元测试 | `npm run test:unit` | **11 / 11 PASS** |
| 真实 API 渗透测试 | `npm run test:pentest` | **12 / 12 PASS** |
| Electron 安全/UI 自检 | `npm run test:security` | **37 / 37 PASS** |
| 攻击日报 PDF | `POST /api/report/pdf` | 200，PDF 85.9 KB |
| 攻击月报 PDF | 手动导出 | 200，PDF 161.5 KB |

## 2. 单元测试覆盖

`desktop/test/unit/protocol.test.js`

- GET/HEAD/POST 白名单：AI 权限、API Key、AI 分析、AV 扫描、报告导出；
- 未列入的 `/api/av/eradicate`、`/api/status` POST 被拒绝；
- 路径穿越 `/api/../windows`、`/api/%2e%2e/secret`、未知路径被拒绝；
- CSP：`script-src 'self'`、无 `unsafe-inline/eval`、`object-src 'none'`、`frame-ancestors 'none'`；
- 自定义协议只接受 `aegis://app`。

`desktop/test/unit/renderer-static.test.js`

- AI 面板：权限选择、API Key、Provider、分析按钮；
- 四种权限文案：仅可查看、工作区内修改、完全权限、自动审查 EXP；
- AV 面板：扫描（抚）/批准剿，剿有二次确认；
- 报告导出：日期、月份、日报/月报按钮；
- 无 Key 时中文提示，不显示 `api path not allowed`；
- preload 只暴露 3 个方法，未暴露 `ipcRenderer`；
- 渲染进程无 `child_process` / `fs` require。

## 3. 渗透测试覆盖（真实 HTTP）

`desktop/test/pentest-api.js`，对已安装服务实际发请求：

- 无 token 读取 AI 权限 → 401；
- 只读 token 读 AI 权限 → 200；
- 只读 token 修改权限 → 401；
- 只读 token 扫描/导出 → 401；
- 管理员可设置只读权限；
- 管理员扫描普通文件：只检测，不删除；
- 路径含 `"; calc.exe; "` → `invalid_path`，不执行命令；
- 报告参数 `../../etc/passwd` → 500，不生成任意文件；
- 恶意 `Host: evil.example` → 403（DNS rebinding）；
- 每日 PDF 返回 `%PDF`。

证据：`desktop/test/artifacts/pentest-api.json`

## 4. Electron 安全/UI 自检

`npm run test:security`，真实 Electron 窗口：

- `nodeIntegration=false`、`contextIsolation=true`、`sandbox=true`；
- CSP 拦截内联脚本/`on*`/eval/远程脚本；
- XSS：告警/事件中的 `<img onerror>` 只按文本显示，不生成元素、不弹窗；
- 服务在线/版本校验/不可达提示/恢复后覆盖层关闭；
- 页面读取真实主机名、进程数、8 个计划任务、进程列表；
- 新面板：AI 权限、API Key、AV 抚/剿、日报/月报按钮全部存在；
- 经代理读取 `/api/ai/permission` 无 403；
- 托盘：关窗不退出、打开控制台、退出；
- 截图：`desktop/test/artifacts/console-real-data.png`

## 5. 未测试 / 限制（如实列出）

- **真实 AI 联网分析**：需要用户自己的 API Key；本次未使用真实 Key。
- **真实剿杀恶意样本**：遵守安全策略，未执行破坏性测试；已验证扫描/权限/参数边界。
- **E2E remote-debugging**：打包后的 Electron 拒绝 `--remote-debugging-port`；
  相同 DOM 断言已由 `npm run test:security` 在真实 Electron 窗口中完成。
- **干净机安装**：本机为已安装环境，未做第二台干净 Windows 验证。

## 6. 结论

当前安装包的核心功能、权限边界、XSS/协议/注入防护、AI 权限与报告导出的
**可执行路径**均已通过测试。真实 AI 调用与真实恶意样本剿杀仍需在实际 Key /
受控样本下验证。
