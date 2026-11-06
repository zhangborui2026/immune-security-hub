# 本地 CI 执行报告

> 说明：Gitee Go 为付费服务且无 Windows/PowerShell runner，GitHub Actions 需镜像仓库。
> 因此本仓库提供**与 `.github/workflows/ci.yml` 完全等价**的本地 CI 执行器，
> 每次发布前执行，报告入库，作为工程质量的可审查证据。

| 项目 | 值 |
| :--- | :--- |
| 执行时间 | 2026-11-06T22:35:13+08:00 |
| 操作系统 | Microsoft Windows 11 专业版 (10.0.26200) |
| PowerShell | 5.1.26100.9444 |
| Pester | 3.4.0 |
| 主机 | PC-20220104SHNB |
| **结果** | **6 / 6 通过** |
| 总耗时 | 18.4 s |

| # | 步骤 | 结果 | 退出码 | 耗时(s) |
| ---: | :--- | :--- | ---: | ---: |
| 1 | 语法检查（全部 .ps1） | ✅ PASS | 0 | 0.13 |
| 2 | 内置自测（Sysmon-Collector -SelfTest） | ✅ PASS | 0 | 1.77 |
| 3 | Pester 回归测试 | ✅ PASS | 0 | 12.41 |
| 4 | Python 单元测试（console.py） | ✅ PASS | 0 | 0.65 |
| 5 | SBOM 完整性校验 | ✅ PASS | 0 | 2.02 |
| 6 | 版本一致性检查 | ✅ PASS | 0 | 1.46 |

```
复现命令: tools\Run-Local-CI.ps1
等价流水线: .github/workflows/ci.yml / .workflow/ci.yml
```
