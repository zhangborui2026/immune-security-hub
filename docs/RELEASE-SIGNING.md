# 发布签名与验签门禁

> 状态（2026-12-20）：本机 **没有代码签名证书**；已通过官方
> `Microsoft.Windows.SDK.BuildTools` NuGet 包取得 `signtool.exe`
> （`C:\Program Files (x86)\Windows Kits\10\bin\10.0.28000.0\x64\signtool.exe`），
> 但完整 Windows SDK/WDK 仍未安装。因此 `dist/Aegis-Immune-Setup-2.0.3.exe`、
> 已安装的 `Aegis-Immune.exe` 与 `AegisEngine.exe` 仍是 `NotSigned`。
> 本节给出“证书到位后必须执行”的流水线，不把未签名产物伪装成已签名产物。

## 1. 需要什么

| 用途 | 要求 |
| :--- | :--- |
| 安装器/桌面端/引擎 | 受信任的 Authenticode Code Signing 证书；生产发布建议 EV 证书或云 HSM |
| 时间戳 | 可访问的 RFC3161 时间戳服务，默认 `http://timestamp.digicert.com` |
| 签名工具 | Windows SDK 的 `signtool.exe`（`Windows Kits\10\bin\...\x64\signtool.exe`） |
| 内核驱动（另行） | EV 证书 + Microsoft 驱动签名/Attestation 流程；与普通文件签名不是同一道门禁 |

证书私钥不得进入仓库、脚本、日志或 Issue。通过证书库 thumbprint（EV 硬件令牌）或
受控环境变量 `AEGIS_SIGN_PFX` / `AEGIS_SIGN_PFX_PASSWORD` 提供。

## 2. 正式构建（证书到位后）

```powershell
# 0) 确认 signtool 可见；若不在 PATH，可显式设置 AEGIS_SIGNTOOL_PATH
Get-Command signtool.exe
# $env:AEGIS_SIGNTOOL_PATH = 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.28000.0\x64\signtool.exe'

# 1) EV 硬件令牌：把证书挂到当前用户/LocalMachine 证书库，并记录 thumbprint
$env:AEGIS_SIGN_THUMBPRINT = '<thumbprint>'
#    或 PFX：
# $env:AEGIS_SIGN_PFX = 'C:\secrets\aegis-codesign.pfx'
# $env:AEGIS_SIGN_PFX_PASSWORD = '<from secret store>'

# 2) 引擎先签，再交给 electron-builder 打进安装包
python tools\build-package.py --engine

# 3) 桌面端 + 安装包（electron-builder 从 CSC_LINK / CSC_KEY_PASSWORD 或证书库取身份）
#    例如 PFX：
$env:CSC_LINK = 'C:\secrets\aegis-codesign.pfx'
$env:CSC_KEY_PASSWORD = $env:AEGIS_SIGN_PFX_PASSWORD
python tools\build-package.py --desktop

# 4) 发布门禁：安装器 + Aegis-Immune.exe + AegisEngine.exe 必须全部 Valid 且带时间戳
python tools\build-package.py --require-signing

# 也可单独调用并产出 JSON 证据
powershell -NoProfile -ExecutionPolicy Bypass -File tools\Test-ReleaseSignatures.ps1 `
  -Installer dist\Aegis-Immune-Setup-2.0.4.exe `
  -UnpackedDir dist\desktop\win-unpacked `
  -ExpectedPublisher 'CN=Aegis-Immune' `
  -JsonPath dist\signatures.json
```

`build-package.py --require-signing` 失败即阻断发布；退出码 1。门禁只接受：

- `Get-AuthenticodeSignature` 状态为 `Valid`；
- 存在 RFC3161 时间戳（`TimeStamperCertificate` 非空）；
- 如提供 `-ExpectedPublisher`，签名者主题必须匹配。

## 3. 当前仍未关闭的原因

- 没有可用证书；无法生成受信任签名。
- `signtool.exe` 已可用（BuildTools 10.0.28000.0）；此前的安装包仍由未签名构建产出。
- 未购买证书、未完成 CA 实名/组织验证，也未安装完整 Windows SDK/WDK。
- `electron-builder` 已配置 SHA256 与 RFC3161 时间戳服务器；但如果没有证书，产物仍会
  被 `--require-signing` 判为失败。
- 内层 `AegisEngine.exe` 必须单独签；仅签 NSIS 安装器不算完成。

## 4. 开发构建

日常开发可以不设签名环境变量，`build-package.py` 仍可产出未签名安装包用于本地测试。
但任何对外发布、Release 附件、内部分发都必须先通过 `--require-signing`；未签名产物
只能标注为“开发构建”，不得进入生产/试点清单。

## 5. 与内核驱动签名的关系

minifilter 驱动的发布门槛更高：需要 WDK 编译、测试签名阶段、Microsoft 硬件/Attestation
签名流程，以及独立 VM 的蓝屏/兼容性验证。当前仓库的 `driver/` 只是未编译骨架；
本机没有 WDK/MSVC，本轮不能把它当成“已实现能力”。普通发布签名通过不代表驱动可加载。
