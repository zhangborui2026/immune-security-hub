# v1.4.6 发布检查单（明早 24h 收数后执行）

> 原则：**v1.4.5 的 tag 永远不动**。新版本 → 新 tag `v1.4.6`。
> 本文是"照命令敲就能发布"的作业单；每步都有验证方法。

## 0. 前置（24h soak 结束后）

```powershell
cd C:\Ops

# 0.1 确认压测已结束、进程已退出
ssh root@10.66.66.1 "ps -p 123808 -o etime= || echo DONE"
# 期望：DONE（或进程不存在）

# 0.2 收数（自动拉取证据 + 生成结果版文档）
powershell -ExecutionPolicy Bypass -File tools\Collect-Soak24h.ps1
# 期望：docs/platforms/linux-soak-24h-evidence/ 生成；
#       docs/platforms/linux-soak-24h.md 变为结果版（含事件速率/lost/轮转/CPU）

# 0.3 把 24h 数字填进 docs/RELEASE-NOTES-v1.4.6.md 第 6 节表格
#     （事件速率、lost/backlog、日志增长、auditd CPU、结论）
```

## 1. 版本对齐（四件套）

```powershell
# 1.1 CHANGELOG：把顶部 [Unreleased] 改名为 [v1.4.6] - 2026-11-08
#     （内容保留；若有新增条目补进去）

# 1.2 README：把"当前 v1.4.5"改成"当前 v1.4.6"（如有该字样）
Select-String -Path README.md -Pattern '当前 v1\.4\.'

# 1.3 重新生成 SBOM（版本号从 CHANGELOG 读取）
powershell -ExecutionPolicy Bypass -File tools\New-Sbom.ps1 -Mode New

# 1.4 发布说明文件已存在（docs/RELEASE-NOTES-v1.4.6.md），检查版本一致性
powershell -ExecutionPolicy Bypass -File tools\Check-Version.ps1
# 期望：✓ 版本一致：v1.4.6（此时 tag 尚未创建，会提示或跳过 tag 检查）
```

## 2. 提交 + CI

```powershell
git add -A
git commit -m "release: v1.4.6 —— fail-closed 安全修复 + 检测规则修正 + 性能 6× + Windows/Linux E2E 双 PASS + 596 测试 + 24h soak"
git push origin main

powershell -ExecutionPolicy Bypass -File tools\Run-Local-CI.ps1
# 期望：6 / 6 通过
```

## 3. 打 tag（**新 tag，绝不移动 v1.4.5**）

```powershell
# 3.1 先确认 v1.4.5 指向 02be4d6（历史上被移动过多次，这次不动它）
git rev-parse --short v1.4.5^{commit}     # 期望 02be4d6

# 3.2 创建 annotated tag
git tag -a v1.4.6 -m "v1.4.6: fail-closed + 检测规则修正 + 性能 + E2E 双 PASS + 596 tests"
git tag -n1 v1.4.6

# 3.3 推送（只推新 tag）
git push origin v1.4.6

# 3.4 校验：CHANGELOG ↔ tag ↔ SBOM ↔ README ↔ RELEASE-NOTES
powershell -ExecutionPolicy Bypass -File tools\Check-Version.ps1
# 期望：✓ 版本一致：v1.4.6
```

## 4. 构建发布包

```powershell
powershell -ExecutionPolicy Bypass -File tools\Build-Release.ps1
# 期望：Aegis-Immune-v1.4.6-Release.zip + SHA256
#       （脚本会排除比赛材料，只保留用户可见内容 + 使用指南 PDF）

# 4.1 记录 SHA256（用于 Gitee Release 附件说明）
Get-FileHash Aegis-Immune-v1.4.6-Release.zip -Algorithm SHA256
```

## 5. Gitee Release

1. 打开 `https://gitee.com/zhangborui_2026/immune-security-hub/releases/new`
2. **Tag**：选 `v1.4.6`（不要选 v1.4.5）
3. **标题**：`[跨平台] v1.4.6 · 从"能跑"到"能证"：安全修复 + 性能 6× + 端到端双 PASS`
4. **正文**：粘贴 `docs/RELEASE-NOTES-v1.4.6.md` 全文
5. **附件**：`Aegis-Immune-v1.4.6-Release.zip`（+ 可选：使用指南 PDF）
6. 发布后**不要**再移动/删除 tag（移动 tag 会让 Gitee Release 消失）

## 6. 发布后自检

```powershell
# 6.1 版本一致（本地）
powershell -ExecutionPolicy Bypass -File tools\Check-Version.ps1

# 6.2 tag 列表（应看到 v1.4.6 在最上，v1.4.5 仍在 02be4d6）
git tag --sort=-v:refname | Select-Object -First 5
git rev-parse --short v1.4.5^{commit}

# 6.3 远端是否已有 tag
git ls-remote --tags origin | Select-String 'v1.4.6'
```

## 7. 失败回滚

| 场景 | 处理 |
| :--- | :--- |
| CI 未过 | 修复后重新提交；**不要先打 tag** |
| Check-Version 失败 | 按提示对齐四处版本，再 `git tag -d v1.4.6`（**仅在尚未推送 tag 时**） |
| 已推送 tag 但内容错误 | **不要删 tag 重建**（会毁掉 Gitee Release）；改为发 **v1.4.7**，并在 Release 说明里写清更正 |
| 24h 收数失败 | 先补跑 `Collect-Soak24h.ps1 -Status` 看进度；结果缺失就在说明里如实写"未收数"，不编数字 |

## 8. 鸿蒙名额提醒（发布日）

- 若开发中再次遇到"8 个 teammate 名额满"：优先用 `subagent`（不占团队名额），或把设置页「子智能体并行数量上限」调高；
- 鸿蒙成员槽位无法通过 API 删除（DSH 限制），**重启会话才会清空**——不要在发布当天做重启（会丢上下文）。
