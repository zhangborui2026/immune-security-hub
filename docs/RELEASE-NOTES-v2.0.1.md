# Aegis-Immune v2.0.1 发布说明

> 发布日期：2026-11-29
> 上一版本：v2.0.0
> 定位：v2.0.0 安全审计高危修复 + AI 分析/Defender 杀毒（先抚后剿）；不改变检测规则与判定阈值。

## 一、安全修复

### F-01 双令牌（高危）

- `console.json` 只作为**管理令牌**，ACL 为 SYSTEM/Administrators 完全控制，**Users 无任何 ACE**；
- 新增 `console-read.json` **只读令牌**，Users 可读，服务端只允许 GET/HEAD；
- 所有写操作（停服务、杀进程、任务、免疫动作等）只接受管理令牌；
- 普通用户不再能读管理令牌驱动 SYSTEM 服务。

### F-02 浏览器 DOM XSS（高危）

- 进程表移除内联 `onclick`，改用 `data-*` 属性 + `addEventListener`；
- `esc()` 补充单引号转义；
- 浏览器控制台增加 `X-Content-Type-Options`、`Referrer-Policy`、CSP、`X-Frame-Options`。

### F-03 / F-06 / F-07 / F-10

- Host 头只允许回环地址与当前端口，阻断 DNS rebinding；
- `limit` / `lines` / `minutes` 增加整数与范围校验；
- `immune.category` 增加枚举校验。

## 二、AI 分析与杀毒（先抚后剿）

- **DeepSeek 为主**，兼容 OpenAI、Anthropic、Gemini、Qwen、GLM 共 6 家；
- API Key 用 Windows DPAPI 加密，不写日志；
- AI 只分析脱敏事件摘要，输出 JSON 建议，**不自动执行**；
- **Defender 杀毒**：默认“抚”仅检测（`-DisableRemediation`），不删除；
- 管理员批准后才“剿”（Defender 实际修正）；路径使用参数数组、无 shell、无窗口；
- 响应策略：**先抚后剿、以抚为主、以剿为柱**；默认返回待批准。
- 控制台新增 AI 分析/杀毒面板；API：`/api/ai/*`、`/api/av/*`。

## 三、安全运维（v2 上线配套）

- P0-A：日志增量归档到本地 Windows，保留 7 天；
- P1-A：AI-CAP 链头本地外部锚点 + HMAC；
- P1-B：OSS 对象锁上传工具（未配置时安全跳过）；
- 每日 09:00 自动验收（任务/归档/manifest/锚点）。

## 四、已知限制

- 安装包仍未 Authenticode 签名；
- F-04（NSSM/Sysmon 下载哈希/签名校验）、F-05（真正 CycloneDX SBOM）、F-09、F-11 尚未在本版完成；
- P1-B 需要你提供 OSS Bucket 与 RAM 凭据后才会实际上传；
- 7 天归档留存需从 v2.0.1 部署后累计满 7 天验收。

## 五、升级方式

```powershell
# 以管理员身份运行新安装包；安装器会：
# 1. 收紧 console.json ACL（Users 无 ACE）
# 2. 生成/保留 console-read.json（Users 只读）
# 3. 重启 AegisConsole，使双令牌生效
```

安装后验证：

```powershell
icacls C:\ProgramData\Aegis-Immune\console.json
icacls C:\ProgramData\Aegis-Immune\console-read.json
sc.exe query AegisConsole
```
