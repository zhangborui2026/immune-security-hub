# 发布流程（Release Process）

> **2026-12-19 更新：** 本页的 10 步清单仍以 v1 PowerShell 套件为主。v2 发布还必须满足：
> `python -m pytest -m "not requires_admin"`、Ruff/mypy、Node/API 安全测试，以及
> **`python tools\build-package.py --require-signing`** 通过（见 [RELEASE-SIGNING](RELEASE-SIGNING.md)）。
> 未通过签名门禁的安装包不得进入 Release；签名在当前本机仍是外部阻塞项。当前状态见
> [PRODUCTION-BLOCKERS-FIX-2026-12-19](PRODUCTION-BLOCKERS-FIX-2026-12-19.md)。

> 目标：任何人按本文操作，都能产出**可验证、可追溯、可回滚**的发布物。

## 1. 版本策略

采用 [Semantic Versioning](https://semver.org/lang/zh-CN/)：

| 位 | 含义 | 示例 |
| :--- | :--- | :--- |
| MAJOR | 不兼容的架构/契约变更 | 事件 JSON 字段重命名 |
| MINOR | 向下兼容的能力新增 | 新增规则、新增组件、阶段升级 |
| PATCH | 向下兼容的修复 | 规则误报修复、文档更正 |

规则：
- 每个版本必须在 `CHANGELOG.md` 有对应条目（`## [vX.Y.Z] - YYYY-MM-DD`）。
- 每个版本必须打 **annotated tag**，且 tag 指向该版本的最后一个提交。
- 发布包命名：`Aegis-Immune-vX.Y.Z-Release.zip`。

## 2. 发布检查清单（10 步）

```powershell
# 0) 确认工作区干净
git status                      # 必须 "nothing to commit"

# 1) 更新 CHANGELOG（新增 ## [vX.Y.Z] 段落）
# 2) 全量测试
computer\Sysmon-Collector.ps1 -SelfTest      # 期望 16/16
tests\Run-Tests.ps1                          # 期望 29/29

# 3) 重新生成 SBOM（因为文件已变）
tools\New-Sbom.ps1 -Mode New
tools\New-Sbom.ps1 -Mode Verify              # 期望 103/103

# 4) 版本一致性
tools\Check-Version.ps1                      # CHANGELOG = tag = SBOM

# 5) 提交
git add -A
git commit -m "feat(vX.Y.Z): <摘要>"

# 6) 打标签（annotated）
git tag -a vX.Y.Z -m "vX.Y.Z <摘要>"

# 7) 推送
git push origin main
git push origin vX.Y.Z

# 8) 打发布包（从 git ls-files 生成，避免带进未跟踪文件）
#    见 docs/RELEASE-PROCESS.md 第 3 节脚本

# 9) 在 Gitee 创建 Release：选已有 tag、粘贴 docs/RELEASE-NOTES-vX.Y.Z.md、上传 zip

# 10) 发布后回归：全新目录解包 → 跑一遍测试
```

## 3. 打包脚本（生成发布包）

```powershell
$git   = 'C:\Tools\Git\cmd\git.exe'
$stage = Join-Path $env:TEMP 'aegis_release'
$zip   = "C:\Ops\Aegis-Immune-v$Version-Release.zip"

if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Path $stage -Force | Out-Null

# 只打包受控文件（git ls-files），确保发布物与仓库一致
foreach ($f in (& $git -C 'C:\Ops' -c core.quotepath=false ls-files)) {
    $dst = Join-Path $stage $f
    New-Item -ItemType Directory -Path (Split-Path $dst -Parent) -Force | Out-Null
    Copy-Item (Join-Path 'C:\Ops' $f) $dst -Force
}
# 附带大体积交付物（视频/PDF/PPT 不入库）
Copy-Item 'C:\Ops\Aegis-Immune-作品介绍.pdf'   (Join-Path $stage 'docs\') -Force
Copy-Item 'C:\Ops\Aegis-Immune-演示视频-v8.mp4' (Join-Path $stage 'docs\') -Force
Copy-Item 'C:\Ops\Aegis-Immune-答辩演示.pptx'  (Join-Path $stage 'docs\') -Force

Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -CompressionLevel Optimal
```

## 4. 发布物清单

| 产物 | 是否入库 | 说明 |
| :--- | :--- | :--- |
| 源码（110 文件） | ✅ | `git ls-files` 全量 |
| `sbom.json` | ✅ | 完整性清单，发布时必须与源码同步更新 |
| 作品介绍 PDF | ❌ | 体积大，随发布包分发 |
| 演示视频 | ❌ | 同上 |
| 答辩 PPT | ❌ | 同上 |
| 发布包 zip | ❌ | 发布附件 |

## 5. 回滚

| 场景 | 处理 |
| :--- | :--- |
| 规则误报导致业务不可用 | `AegisSysmonDetect` 任务禁用 → 回退到上一 tag → 重新注册任务 |
| 发布包损坏 | 从 tag 重新打包（脚本见第 3 节） |
| 完整性校验失败 | 用 `git fsck` + `sbom.json` 定位被改文件的提交 |

## 6. 版本历史节奏

| 版本 | 主题 |
| :--- | :--- |
| v1.0.0 | 双沙箱骨架 |
| v1.1.0 | 动态诱饵 / Watchdog / FIM / 注入扫描 |
| v1.2.0 | 游击战响应引擎 / 定时轮换 |
| v1.3.0 | 安全工程规范化（明文规则 + 例外登记） |
| v1.3.6 | R16 注册表自启 + Pester 23 项 |
| v1.3.7 | 游击战战术按红队复盘加固 |
| **v1.4.0** | **阶段三：注入检测（R17–R19）+ 驱动骨架 + SBOM** |

---

## 一键发布（v1.4.6 之后）

```powershell
# 预演（不修改任何文件）
powershell -File tools\Release.ps1 -Version v1.4.7 -DryRun

# 实际执行（本地：提交 + tag + CI + 打包 + Release 正文）
powershell -File tools\Release.ps1 -Version v1.4.7

# 确认后推送 main 与 tag
powershell -File tools\Release.ps1 -Version v1.4.7 -Push
```

安全闸：工作区不干净拒绝、tag 已存在拒绝、版本必须大于最新 tag、必须先有 `docs/RELEASE-NOTES-vX.Y.Z.md`。
