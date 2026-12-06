# Aegis-Immune

**Dual-Sandbox Immune Security Hub (ISH)** — a personal, verifiable, self-healing security baseline for Windows.

<p align="center">
  <img src="assets/aegis-logo-readme.svg" width="300" alt="Aegis-Immune">
</p>

Aegis-Immune borrows its design from the human immune system: **layered defense · specificity · self-healing · memory · auditability** — and, critically, it never becomes a "misdirected immune system" (no over-blocking, no silent damage).

> **One line:** it watches what should be watched, leaves your own work alone, and can always roll back.\n\n> **v2.0.1:** Windows service engine + Electron UI, 6 AI providers (DeepSeek first), Defender scan with a pacify-first response policy, and a dual-token console security fix.

---

## Try it in 3 minutes (read-only demo)

```powershell
git clone https://gitee.com/zhangborui_2026/immune-security-hub.git C:\Ops
powershell -ExecutionPolicy Bypass -File C:\Ops\tools\Demo-Aegis.ps1
```

The demo is **read-only** — it installs nothing and changes nothing:

1. **Health check** — daemons / scheduled tasks / Sysmon service / immunity-tolerance entries
2. **Rule self-test** — 16 synthetic events, verifying rules R1–R19 hit what they should
3. **Real collection** — one read-only pass: events collected, alerts hit, noise suppressed, elapsed time
4. **Where to look next** — console, user guide, self-assessment report

## Install

```powershell
powershell -ExecutionPolicy Bypass -File C:\Ops\computer\Deploy-All.ps1   # 9 components + scheduled tasks
C:\Ops\web\启动控制台.bat                                                  # web console at 127.0.0.1:8808
```

## What it actually does

| Capability | Detail |
| :--- | :--- |
| **Event-driven detection** | Sysmon (EDR telemetry) + **19 rules / 23 ATT&CK techniques** (IFEO hijack, encoded PowerShell, remote thread injection, lsass access, process tampering, registry persistence…) |
| **Immunity tolerance** | A single `immune-tolerance.json` + lifecycle tooling (preview / add / undo). Whitelisting is a first-class citizen, not scattered `if` statements |
| **Context noise reduction** | Path allow-list + rate limiting. Measured: 51 alerts / ~89% false positives in a 10-min window → **0 alerts** after tuning, while Startup/Tasks writes still alert |
| **Self-healing** | 4 daemons + a Windows service (`WatchdogSvc`); a killed component comes back in 10–30 s |
| **Guerrilla response** | Suspend the whole process tree, sparse decoys, memory capture, network isolation — all reversible |
| **Verifiable ledger** | 16 self-tests · **254 Pester cases** · local CI **5/5** · SBOM over **130 files** · **AI-CAP** action receipts with a SHA-256 hash chain |
| **Honest boundaries** | PRR rates it TRL 4–5 with three structural limits; a red-team document lists the 5 attack paths that can break it |

## Evidence you can verify (no claims)

| Evidence | Number | Verify with |
| :--- | :--- | :--- |
| Rule + unit tests | 16 self-test + **254** Pester | `computer\Sysmon-Collector.ps1 -SelfTest` · `tests\Run-Tests.ps1` |
| Local CI | **5 / 5** | `tools\Run-Local-CI.ps1` |
| Supply chain | **130** files hashed | `sbom.json` · `tools\New-Sbom.ps1 -Mode Verify` |
| Live detection | IFEO hijack caught, **2 HIGH** alerts | `docs/images/console-r16-alert.png` |
| Noise reduction | 2,000 events → **0 alerts**, 1,505 suppressed | `docs/images/console-noise-zero.png` |
| Action governance | **AI-CAP v1.0** · 7 action classes · hash-chained receipts | `tools\AI-CAP-Receipt.ps1 -Mode Verify` |

## Comparison

| | Commercial EDR | 360-style suites | Plain scripts | **Aegis-Immune** |
| :--- | :--- | :--- | :--- | :--- |
| Cost | per-endpoint license | free but ad-driven | free | **free, Apache-2.0** |
| Whitelist model | vendor console | opaque | scattered `if`s | **one JSON + lifecycle tooling** |
| Deploy | agent rollout | installer + drivers | copy scripts | **one command, 9 files** |
| Dependencies | heavy agent | 11 kernel drivers, 600 MB+ | PowerShell | **PowerShell 5.1 + stdlib Python** |
| Verifiable evidence | vendor reports | none | none | **1025 tests · CI · SBOM · receipts** |
| Honest limits | rarely stated | never | never | **PRR + red team in repo** |

## Architecture

```
┌──────────────────────────┐        ┌──────────────────────────┐
│  computer sandbox (PC)    │        │  server sandbox (ECS)     │
│  Guardian · PopupBlocker  │        │  honeypot · daily report  │
│  Monitor · Watchdog       │        │  source audit             │
└────────────┬─────────────┘        └────────────┬─────────────┘
             └────────── one-way log push ────────┘
```

## Docs

- [User guide (中文)](docs/使用指南.md) — install, nine features, FAQs
- [Design blueprint (中文)](免疫型安全防御体系设计蓝图.md) — the biology-to-engineering mapping
- [Production Readiness Review](Production-Readiness-Review.md) — boundaries and gaps, stated plainly
- [Red team: how I can be broken](docs/Threat-Model-APT-红队推演.md) — 5 attack paths
- [AI action governance (AI-CAP)](docs/AI-CAP-v1.0.md) — 7 action classes, hash-chained receipts
- [Teardown of 20 open-source projects](docs/开源项目拆解-20个项目.md) — what we learned and changed

## License

Apache-2.0.
