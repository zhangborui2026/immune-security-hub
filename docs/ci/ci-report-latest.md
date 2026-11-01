# 本地 CI 执行报告

> 说明：Gitee Go 为付费服务且无 Windows/PowerShell runner，GitHub Actions 需镜像仓库。
> 因此本仓库提供**与 `.github/workflows/ci.yml` 完全等价**的本地 CI 执行器，
> 每次发布前执行，报告入库，作为工程质量的可审查证据。

| 项目 | 值 |
| :--- | :--- |
| 执行时间 | 2026-11-01T11:35:17+08:00 |
| 操作系统 | Microsoft Windows 11 Pro (10.0.26200) |
| PowerShell | 5.1.26100.9444 |
| Pester | 3.4.0 |
| 主机 | PC-20220104SHNB |
| **结果** | **4 / 5 通过**（失败 1） |
| 总耗时 | 10.6 s |

| # | 步骤 | 结果 | 退出码 | 耗时(s) |
| ---: | :--- | :--- | ---: | ---: |
| 1 | 语法检查（全部 .ps1） | ✅ PASS | 0 | 0.17 |
| 2 | 内置自测（Sysmon-Collector -SelfTest） | ✅ PASS | 0 | 1.43 |
| 3 | Pester 回归测试 | ✅ PASS | 0 | 5.89 |
| 4 | SBOM 完整性校验 | ❌ FAIL | 1 | 1.77 |
| 5 | 版本一致性检查 | ✅ PASS | 0 | 1.31 |

```
复现命令: tools\Run-Local-CI.ps1
等价流水线: .github/workflows/ci.yml / .workflow/ci.yml
```
