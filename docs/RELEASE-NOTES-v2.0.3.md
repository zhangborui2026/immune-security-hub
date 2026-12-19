# Aegis-Immune v2.0.3 发布说明：内置智能体、威胁狩猎与资产加固

发布日期：2026-12-19 · Apache-2.0 · Windows 10/11 x64

发布附件：`Aegis-Immune-v2.0.3-Release.zip`（源码包；安装包约 117 MB，体积较大，不随 Release 上传，可按需构建或单独分发）

## 亮点

### 1. 品牌图标修复
- 修复 Logo 两半之间的缝隙被多边形填充的问题，左右两半保持留白；
- 圆点继续留在顶部并保持放大效果；
- SVG / ICO / PNG / 托盘图标同步重生成。

### 2. 「AI 分析」改为「内置智能体」
- 桌面端面板更名为「内置智能体」，「AI 权限」同步更名为「智能体权限」；
- 权限暂时只开放「仅可查看」「工作区内修改」；
- 「完全权限」「自动审查 EXP」暂时下线：界面不提供，后端拒绝设置，旧配置中的这两个值按默认「仅可查看」处理。

### 3. 威胁狩猎与资产加固（离线、只读，无需服务器）
- **蜜罐同源聚类**：本地 OpenCanary JSONL + 可选参照字典 → 同源簇、`/32` 封禁建议与 Abuse 邮件草稿；
- **资产加固审计**：离线解析 `sshd -T`、`authorized_keys`、`ss -lntp`，检查 SSH 弱配置、公钥卫生与 22/2222/3306 监听进程；
- 两项能力全部打包进 Electron 桌面端与引擎，内置合成示例数据，没有服务器也能体验；
- 只生成建议，不联网、不封禁、不发信、不改系统；与现有内置智能体、CIV 诊断、完整性校验、杀毒、报告导出互不重复。

### 4. 渗透测试与安全修复
- 自包含 API 渗透测试 69 项全部通过；修复前基线 53/58，发现并修复 2 类问题；
- 修复 `/api/threat/cluster` 的 `events_path` / `refs_path` 接受 UNC 与 `\\?\` / `\\.\` 设备路径的问题，现仅允许本机磁盘文件，避免 LocalSystem 服务访问 SMB/设备命名空间；
- 修复所有 POST 接口收到 JSON 数组/字符串/数字/null 时返回 500 并泄露内部异常文本的问题，现统一返回 400；
- 新增 `desktop/test/pentest-v203.js`、Electron 协议代理渗透测试与 `docs/PENTEST-v2.0.3.md`。

## 接口与打包
- 新增 `POST /api/threat/cluster`、`POST /api/posture/audit`，Electron 协议白名单同步放行；
- 引擎 PyInstaller 打包包含 `core.threat_hunting`、`core.asset_posture`、`service.threat_demo`；
- 核心 CLI 新增 `threat-cluster` 与 `posture-audit` 子命令；
- 版本号对齐：桌面端 `2.0.3`、CHANGELOG、SBOM、README、使用指南、发布说明；
- Release 仅附源码包；安装包不随 Release 上传（仓库内可按 `docs/使用指南.md` 构建）。

## 测试
- Python 单元/接口/控制台安全测试 247 项通过；
- 桌面端 Node 单元与协议代理渗透测试 25/25 通过；
- Electron 运行时安全/UI 自检 38/38 通过；
- 自包含 API 渗透 69/69 通过（修复前 53/58，5 项失败基线）；
- 新增 `tests/test_ai_permissions.py`、`tests/test_console_threat_http.py`、`desktop/test/pentest-v203.js`、`desktop/test/unit/protocol-pentest.test.js`。

## 已知限制
- 安装包未随 Release 上传，且未做 Authenticode 签名；
- 真实 AI 联网分析需要用户自己的 API Key，本版未内置；
- 未用真实恶意样本执行“剿”，仅验证扫描/权限/参数边界；
- 干净 Windows 装机未做第二台验证；
- 威胁分析仍按设计读取管理员指定的本地文件路径；`ss -lntp` 无 Process 列的行当前会被跳过（单元测试已锁定现状）。
