<p align="center">
  <img src="assets/aegis-logo-h.svg" width="340" alt="Aegis-Immune logo">
</p>

<h1 align="center">Aegis-Immune</h1>

<p align="center">
  <strong>Dual-sandbox immune security hub · v2.0.3</strong><br>
  Detect · Reduce noise · Self-heal · Recover · Audit
</p>

<p align="center">
  <a href="https://github.com/zhangborui2026/immune-security-hub/releases/tag/v2.0.3">Release v2.0.3</a> ·
  <a href="https://gitee.com/zhangborui_2026/immune-security-hub">Gitee (中文)</a> ·
  <a href="README.zh-CN.md">简体中文</a> ·
  Apache-2.0
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-2.0.3-C17A45" alt="v2.0.3">
  <img src="https://img.shields.io/badge/Windows-10%2F11-0078D6" alt="Windows 10/11">
  <img src="https://img.shields.io/badge/tests-1025%20passed-brightgreen" alt="1025 tests">
  <img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="Apache-2.0">
</p>

---

## What it is

Aegis-Immune is a **self-hostable endpoint security system** for individuals and small teams. It maps the layered defense, specific recognition, self-healing and memory of a biological immune system onto auditable, rollback-friendly engineering components.

It is built around one principle:

> Security is not a single wall. It is an ecosystem that can regulate itself.  
> Prefer a missed alert over a wrong kill.

It is **not** an independent antivirus engine, a cloud AV, or an EDR replacement. Detection uses Sysmon/auditd events, response uses policy gates, and antivirus actions use the system's Windows Defender.

## Highlights

- **Behavior detection**: 19 Sysmon rules, 23 ATT&CK techniques (R1–R19).
- **Noise reduction**: unified allow-list, fail-closed protection for critical processes.
- **Self-healing**: service-level Watchdog and health monitoring.
- **CIV diagnosis**: turns existing alerts into an immune-system diagnosis and a controlled response plan.
- **Pacify first, eradicate later**: non-destructive repair runs first; destructive actions require approval.
- **Built-in agent with two permission modes**:
  - Read-only / Workspace write; legacy Full access and Auto-review EXP are disabled;
  - default is **Read-only**;
  - API keys are stored locally with Windows DPAPI;
  - the agent returns structured advice only — it never executes system actions.
- **Offline threat hunting and asset hardening**:
  - cluster local OpenCanary JSONL events (with an optional reference dictionary) into same-source clusters, `/32` block suggestions and Abuse drafts;
  - audit `sshd -T`, `authorized_keys` and `ss -lntp` locally;
  - suggestions only: no network, no blocking, no abuse email, no system changes.
- **Defender integration**: default **Scan and remove**; a separate **Detect only** mode preserves evidence.
- **Reports**: attack daily/monthly PDF export from the desktop app.
- **AI-CAP receipts**: actions are hashed into an auditable receipt chain.

## Quick start

```powershell
git clone https://github.com/zhangborui2026/immune-security-hub.git C:\Ops
powershell -ExecutionPolicy Bypass -File C:\Ops\Install-Aegis.ps1
```

The installer registers the services, scheduled tasks and desktop console. Run it from an elevated PowerShell window on Windows 10/11.

### GitHub v2.0.3 release

- Release page: https://github.com/zhangborui2026/immune-security-hub/releases/tag/v2.0.3
- Source asset: `Aegis-Immune-v2.0.3-Release.zip`
- The installer is distributed separately (not attached to the source release).

## Built-in agent and permissions

The desktop app has two separate features:

1. **Built-in agent** — reads status, alerts, processes, CIV and permission state; returns advice only.
2. **Antivirus** — scans a path and uses Defender for remediation.

Agent permission modes:

| Mode | What it allows |
| :--- | :--- |
| Read-only | Read status, logs and reports; no changes |
| Workspace write | Read, scan, export, edit workspace config/allow-list; no service/process kill |

The default is **Read-only**. `Full access` and `Auto-review EXP` were retired in v2.0.3; legacy config values fall back to Read-only. No API key is bundled. The app sends a necessary summary, not raw logs, to the selected provider.

## Defender flow

- `Scan and remove` (default): detect first, then let Defender remove/quarantine detected items.
- `Detect only`: run with `-DisableRemediation`; no deletion, evidence preserved.
- Parameters are passed as an argument array, with `shell=False` and no PowerShell window.
- No built-in malware database; Defender remains the remediation engine.

## Threat hunting and asset hardening (offline)

- **Threat hunting**: reads local OpenCanary JSONL and an optional reference dictionary; clusters by client fingerprint, port set and username/password set overlap; outputs same-source clusters, `/32` block suggestions and Abuse drafts.
- **Asset hardening**: parses `sshd -T`, `authorized_keys` and `ss -lntp`; checks SSH weak settings, key hygiene and listeners on 22/2222/3306.
- Both run entirely on the local machine. They only produce suggestions — no firewall changes, no outgoing abuse email and no system modifications.

## Real SecOps case

A real, sanitized operational loop:

- Canary honeypot: **6 days, 104,000+ events**, 99% SSH brute force on port 2222.
- Evidence: **3 source IPs**, **22,879 attempts/day**, timestamps, ports and behavior logs preserved.
- External channel: submitted through the **Akamai / Linode abuse portal**; request accepted.
- Privacy: names, email addresses, passwords and the target address are redacted from public material.

This is the product in practice: **see → preserve evidence → respond → coordinate externally**.

## Architecture

```text
computer sandbox (local PC)          server sandbox (cloud host)
Sysmon → rules → response/self-heal  OpenCanary honeypot
Web console · CIV diagnosis          daily/monthly reports
              \                    /
               WireGuard (logs only)
```

The two sandboxes are isolated. They exchange logs one way; a failure on one side does not collapse the other. The core is platform-neutral; Windows and Linux have verified paths, while macOS/Android/FreeBSD adapters are marked by verification tier.

## Tests and evidence

- Electron unit + protocol tests: **25/25**
- Self-contained API penetration: **69/69**
- Electron security/UI self-test: **38/38**
- Local CI: **6/6**
- Repository test suite: **1025** (Pester 254 + Python 771)
- SBOM and version checks: passing

## Documentation

| Topic | Link |
| :--- | :--- |
| Project introduction (Chinese source, 17-page PDF generated from it) | [docs/项目介绍-通用版.md](docs/项目介绍-通用版.md) |
| User guide (Chinese source, 7-page PDF generated from it) | [docs/使用指南.md](docs/使用指南.md) |
| Chinese README | [README.zh-CN.md](README.zh-CN.md) |
| Architecture and design | [ARCHITECTURE](docs/ARCHITECTURE.md) |
| Testing | [TESTING](docs/TESTING.md) |
| Security boundaries | [Security](SECURITY.md) |
| Agent operations manual | [AGENTS.md](AGENTS.md) |

English documentation is being expanded; the Chinese documents above are the current source of truth.

## Repository layout

```text
computer/      Windows detection, allow-list, self-healing, response
server/        Honeypot, audit, daily/monthly reports
core/          Cross-platform models, policy, rules, receipts, CIV
adapters/      Windows / Linux / macOS / Android / FreeBSD
web/           Local console (Python standard library)
desktop/       Electron desktop console
tests/         Pester + Python regression suites
tools/         Installer/release/build/CI helpers
docs/          Design, testing, platform and release documents
```

## Security boundaries

- Default posture: alert and dry-run; destructive actions require human approval.
- Critical system processes and system directories are protected.
- Whitelist is fail-closed when missing or corrupted.
- Threat hunting only suggests `/32` blocks and Abuse drafts; it does not apply or send them.
- The installer is **not Authenticode-signed** yet.
- No built-in AI key; no real-malware sample was used to validate “eradicate”.
- A second clean Windows installation has not yet been validated.

## License

Apache License 2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE), [SECURITY](SECURITY.md), [CONTRIBUTING](CONTRIBUTING.md).

---

<p align="center">
  <sub>Aegis-Immune v2.0.3 · Built for people who want to see, understand and recover — not just block.</sub>
</p>
