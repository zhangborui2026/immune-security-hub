## 变更说明

（这个 PR 做了什么？为什么需要？）

## 变更类型

- [ ] 新功能
- [ ] 缺陷修复
- [ ] 文档
- [ ] 重构 / 杂项

## 验证方式

```powershell
# 语法检查（应输出 0）
$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('.\computer\Guardian.ps1', [ref]$null, [ref]$e); $e.Count
# 免疫耐受校验（应通过）
.\computer\Verify-ImmuneTolerance.ps1
```

## 影响范围

- [ ] 仅文档
- [ ] 脚本逻辑
- [ ] 白名单 / 免疫耐受
- [ ] 计划任务 / 服务

## 关联 Issue

Closes #