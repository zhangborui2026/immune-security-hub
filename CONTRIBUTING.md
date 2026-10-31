# 贡献指南（Contributing）

感谢你对 **Aegis-Immune（双沙箱免疫安全中枢）** 的关注。本项目采用 Apache-2.0 协议，欢迎任何形式的贡献：Issue、PR、文档改进、威胁情报、误报反馈。

## 一、报告问题

- **安全漏洞**：请勿公开提交 Issue，按 [SECURITY.md](SECURITY.md) 私下报告。
- **功能缺陷 / 误报**：请使用 [.gitee/ISSUE_TEMPLATE.zh-CN.md](.gitee/ISSUE_TEMPLATE.zh-CN.md) 模板提交。
- 报告误杀时请附上：进程名/路径、`C:\Logs\Guardian.log` 相关行、复现步骤。

## 二、提交代码

1. Fork 本仓库，创建分支：`feat/xxx` 或 `fix/xxx`；
2. 遵循现有 PowerShell 5.1 兼容写法（不引入第三方运行时依赖）；
3. 提交前必须通过：

```powershell
# 语法检查（应输出 0）
$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('.\computer\Guardian.ps1', [ref]$null, [ref]$e); $e.Count
# 免疫耐受完整性校验（应通过）
.\computer\Verify-ImmuneTolerance.ps1
```

4. PR 请使用 [.gitee/PULL_REQUEST_TEMPLATE.zh-CN.md](.gitee/PULL_REQUEST_TEMPLATE.zh-CN.md) 模板。

## 三、提交信息规范

沿用 Conventional Commits：`feat:` / `fix:` / `docs:` / `chore:` / `revert:`。

## 四、白名单（免疫耐受）变更

`computer/immune-tolerance.json` 是**唯一**的白名单来源。请勿手改后直接提交，统一使用：

```powershell
.\computer\Add-ImmuneTolerance.ps1 <进程名>        # 新增（自动提交 + 热生效）
.\computer\Add-ImmuneTolerance.ps1 <进程名> -Undo  # 回滚
```

## 五、行为准则

参与本项目即表示同意遵守 [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)。