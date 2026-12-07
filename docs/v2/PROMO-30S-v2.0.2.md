# Aegis-Immune v2.0.2 · 30 秒产品宣传短片策划

> 交付类型：纯文本策划/分镜/旁白/提示词  
> 明确边界：**不调用视频生成工具、不出片**。画面由后续 Seedance 2.0 Mini 抽卡，全部中文文字后期叠加。  
> 依据：v2.0.2 Release（2026-12-06）、`docs/RELEASE-NOTES-v2.0.2.md`、`service/ai_analyst.py`、`service/av_defender.py`、`docs/项目介绍-通用版.md`。

---

## 一、输入确认与事实核对

### 1. v2.0.2 真实功能清单

#### AI 分析 + 权限管控
- 桌面端有独立的 **AI 分析（全系统）** 面板，和杀毒功能分开；
- 六家 Provider：DeepSeek（默认）、OpenAI、Anthropic Claude、Google Gemini、阿里云百炼 Qwen、智谱 GLM；
- 四档权限：`仅可查看` / `工作区内修改` / `完全权限` / `自动审查 EXP`；
- **默认只读**；后端按动作类别拦截，破坏性动作在自动审查模式下仍需 `approved=true`；
- API Key 可本机保存，使用 **Windows DPAPI** 加密；不内置任何 Key；
- AI 返回结构化 JSON：`verdict` / `confidence` / `evidence` / `recommended_action`；
- **AI 只给建议，不自动执行**；
- 实际发送的是系统状态/告警/进程/CIV 的**摘要**，不上传原始日志。  
  ⚠️ 宣传口径建议用“不上传原始日志，只发送必要摘要”，不要绝对化说“已完全脱敏”——代码只保证摘要/截断，不保证每个告警字段都完成匿名化。

#### Defender 联动与“先抚后剿”
- 调用 `MpCmdRun.exe`，所有参数用**数组**传递，`shell=False`，无 PowerShell 窗口；
- 检测阶段使用 `-DisableRemediation`：只检测、不删文件、保留证据；
- 管理员确认后，由响应策略执行实际修正/清除/隔离；
- 不自建病毒库，不替代 Defender。

**⚠️ 必须拍板的口径冲突：**
任务卡写“默认「抚」仅检测”，但 v2.0.2 桌面端**当前主按钮是「扫描并查杀」**（用户点击后传 `approved=true`），后端 API 默认仍是不批准。`docs/RELEASE-NOTES-v2.0.2.md` 也还保留“扫描（抚，不删）/批准剿”的旧表述。

因此本分镜**不写“默认不删”**，统一用真实且不过时的表述：

> **先检测留证，管理员二次确认后，再由 Defender 实际清除/隔离。**

如果验收强制要求“默认仅检测”，需要二选一：
- A. 把桌面端默认按钮改回「仅检测」，再按任务卡口径宣传；
- B. 把任务卡/Release 口径改成“先检测留证 → 确认后查杀”。

本策划按 **B（当前真实产品）** 写。

#### 免疫系统隐喻
- 三道防线：边界拦截 → 通用查杀 → 精准行为检测；
- 免疫耐受：统一白名单，防误杀、可热更新、可撤销；
- 免疫自稳：Watchdog 自愈/服务恢复；
- 免疫记忆：白名单、规则、CIV 记忆进 Git，可审计、可回滚；
- 防免疫风暴：默认只告警、动作干跑、破坏性动作人工确认。

### 2. 可上屏 / 不可上屏

**可上屏（有依据）：**
- `v2.0.2`、`Apache-2.0`、Gitee 地址；
- `AI 分析`、四档权限、DPAPI、AI 不自动执行；
- `先检测留证 → 管理员确认 → 清除/隔离`；
- `19 条规则 / 23 项 ATT&CK`（仓库口径）；
- `Electron 单元 11/11`、`真实 API 渗透 12/12`、`Electron 安全/UI 37/37`、`本地 CI 6/6`；
- `1025 项测试`（README 口径，Pester 254 + Python 771）。

**不要上屏 / 不要暗示：**
- 旧口号 `619 项测试`（已过时，不要用）；
- “零误报”“100% 查杀”“军用级”“某客户/某认证”；
- “AI 自动处置 / 全自动防御”；
- 用真实恶意样本验证过“剿”（实际是自建样本演练）；
- 220,222 次蜜罐攻击、6 次处置等运营数字（30 秒片里没有上下文，容易被误读）；
- 真实客户、真实 IP、未公开漏洞细节。

**已知限制（30 秒片不展开，但不能在旁白里反着说）：**
- 不内置 API Key；
- 未用真实恶意样本验证“剿”；
- 安装包未 Authenticode 签名；
- 未做第二台干净 Windows 装机验证；
- Release 只提供源码包，安装包单独分发。

### 3. 可用素材清单

**官方 Logo / 色值**
- README 确认版：`C:\Ops\assets\aegis-logo-readme.svg`（**落版建议用这个**）；
- 应用图标版：`C:\Ops\assets\aegis-logo-h.svg`、`aegis-icon.svg`；
- 标准色：
  - 墨蓝 `#1F2933`
  - 铜色 `#C17A45`
  - 米白 `#F3EDE4`
  - 深底 `#0D1217`

**真实截图（可做后期贴片/参考）**
- `C:\Ops\docs\images\console.png`：控制台总览；
- `console-r16-alert.png`：R16 IFEO 劫持告警；
- `console-noise-zero.png`：降噪 0 告警；
- `immune-network.png`：免疫网络示意图。

**可复用文档/成片**
- `C:\Ops\dist\materials\Aegis-Immune-项目介绍.pdf`（16 页）；
- `...pptx`（19 页，含项目历程）；
- `...项目介绍-演示版.pdf`（19 页 16:9）；
- `C:\Ops\Aegis-Immune-介绍视频.mp4`（3:02，可作节奏参考，不建议直接剪）。

**视频工具包**
- `G:\05_Development\Aegis-Video-Toolkit\ffmpeg.exe`
- `build_v201.py`、`build_v202.py`
- `旁白-v2.0.1.md`
- 项目介绍演示版 PDF

**没有的素材**
- 没有现成 BGM；
- 没有专业旁白录音（现有只是 Edge TTS 临时音）；
- 没有授权 stock footage、客户案例、真实攻击录像。

### 4. 落版信息（建议）

```text
Aegis-Immune
v2.0.2 · 双沙箱免疫安全中枢
Apache-2.0
gitee.com/zhangborui_2026/immune-security-hub
```

- 30 秒片**不放**贡献者/致谢单位：字太小、信息噪音大；
- 贡献者与致谢保留在仓库 README / 项目介绍 PDF；
- 不放二维码，避免压缩后不可扫；Gitee 地址用大字号一行即可。

### 5. 目标受众与口吻

**主受众：评委 / 答辩现场。**  
次受众：开源同行、潜在用户。  
口吻：**沉稳、克制、技术自信**；不喊口号、不堆功能、不做教学。  
旁白速度：约 3.0–3.2 字/秒，句间留 0.3–0.5 秒呼吸。

---

## 二、30 秒分镜脚本（合计精确 30s）

| 镜号 | 时间 | 时长 | 画面 | 运镜 | 旁白 | 屏幕字幕（后期） |
| :---: | :--- | ---: | :--- | :--- | :--- | :--- |
| 1 | 0–3s | 3s | 深色安全指挥中心，服务器轮廓、铜色扫描光缓慢掠过；画面中心留出 Logo 安全区 | 低机位缓慢推进，轻微景深 | 免疫系统运行。 | `AEGIS-IMMUNE` / `免疫安全中枢` |
| 2 | 3–7s | 4s | 抽象免疫网络：三层半透明防线包裹盾形核心，细胞粒子与数据流交织 | 环绕核心缓慢轨道运动，微距拉近 | 三道防线，识己识敌。 | `三道防线 · 免疫耐受 · 免疫自稳 · 免疫记忆` |
| 3 | 7–12s | 5s | 暗色玻璃控制台，四个权限环/开关依次亮起；API Key 锁扣合上；分析光束汇入核心 | 侧向滑轨推近，焦点从面板落到权限环 | AI 分析全系统，权限掌控。 | `AI 分析全系统 · API Key 本机 DPAPI` / `默认只读 · 仅查看 / 工作区 / 完全 / 自动审查 EXP` |
| 4 | 12–17s | 5s | AI 节点流出结构化数据包，分析师的剪影抬手停住一个“执行”节点；建议停在玻璃屏内 | 过肩镜头，浅景深，粒子慢速下落 | 只建议，不执行。 | `只给建议，不自动执行` / `verdict · confidence · evidence · action` |
| 5 | 17–22s | 5s | Defender 扫描波扫过文件网格，可疑节点被隔离到透明舱；一道确认光门亮起后才清除 | 横向跟拍，速度先快后慢，落幅在隔离舱 | 先检测留证，确认后清除。 | `先抚后剿` / `检测留证 → 管理员确认 → Defender 清除/隔离` |
| 6 | 22–27s | 5s | 白名单晶格过滤良性粒子；心电/守护脉冲；Git 提交链像记忆账本逐格点亮；盾体自愈 | 微距到拉远，节奏与心跳同步 | 白名单防误杀，自愈记忆回滚。 | `白名单防误杀 · Watchdog 自愈 · Git 可审计`<br>`防免疫风暴：默认告警 · 动作干跑 · 人工确认` |
| 7 | 27–30s | 3s | 深色落版底：粒子收束，中心留白放 Logo，铜色细线收尾 | 缓慢拉远，画面停稳 | Aegis-Immune v2.0.2，安全可控。 | `Aegis-Immune v2.0.2` / `Apache-2.0` / `gitee.com/zhangborui_2026/immune-security-hub` |

**主线落点：**
- AI 分析 + 权限：镜 3、4；
- Defender 先抚后剿：镜 5；
- 免疫系统隐喻：镜 2、6；
- 品牌/落版：镜 1、7。

---

## 三、旁白配音稿（30 秒，约 90 字符）

```text
免疫系统运行。
三道防线，识己识敌。
AI 分析全系统，权限掌控。
只建议，不执行。
先检测留证，确认后清除。
白名单防误杀，自愈记忆回滚。
Aegis-Immune v2.0.2，安全可控。
```

- 中文有效口播约 57 个汉字 + 英文/版本号；
- 按 3.0–3.2 字/秒，含停顿约 29–30 秒；
- 配音建议：中文男声，中低音，冷静、克制；最后一句略收，不喊口号。
- 参考临时音色：`zh-CN-YunxiNeural`（仅试听，最终建议真人或授权 TTS）。

### 字幕/落版全部后期叠加

```text
0–3s    AEGIS-IMMUNE / 免疫安全中枢
3–7s    三道防线 · 免疫耐受 · 免疫自稳 · 免疫记忆
7–12s   AI 分析全系统 / 仅查看 · 工作区 · 完全权限 · 自动审查 EXP
12–17s  只给建议，不自动执行 / verdict · confidence · evidence · action
17–22s  先抚后剿 / 检测留证 → 管理员确认 → Defender 清除/隔离
22–27s  白名单防误杀 · Watchdog 自愈 · Git 可审计 / 防免疫风暴：默认告警 · 动作干跑 · 人工确认
27–30s  Aegis-Immune v2.0.2 / Apache-2.0 / gitee.com/zhangborui_2026/immune-security-hub
```

> 所有中文均由后期叠加；AI 画面**不出任何文字**，避免乱码和品牌错误。

---

## 四、每镜 Seedance 2.0 Mini 画面提示词

**通用规格（每镜都加）：**
```text
16:9, 1920x1080 or 3840x2160, 25fps, cinematic, dark cyber security command center,
deep charcoal #1F2933 and copper #C17A45 accents, restrained volumetric light,
photorealistic / high-end 3D, shallow depth of field, no text, no letters, no numbers,
no Chinese characters, no logos, no watermarks, no captions, no UI text,
leave clean negative space for post-production typography, 3–5 seconds.
```

### 镜 1 · 0–3s（3s）
```text
A dark cyber security command center at night, server racks fading into charcoal fog,
a thin copper light sweep passes across glass and metal surfaces, silent and tense,
low-angle slow dolly forward, cinematic contrast, cool shadows with warm copper highlights,
empty central negative space for a logo, no people, no text, no logos, 16:9, 3 seconds.
```

### 镜 2 · 3–7s（4s）
```text
Abstract biological immune system merged with a digital network, three translucent
defense layers orbiting a dark shield-shaped core, microscopic cells and data particles
flowing through copper and pale cream light, slow orbital camera around the core,
macro-to-wide pull, elegant and clinical, no text, no symbols, no logos, 16:9, 4 seconds.
```

### 镜 3 · 7–12s（5s）
```text
A dark glass control console floating in a secure operations room, four circular
permission rings illuminate one by one in copper light, a small mechanical key lock
closes beside them, streams of anonymous telemetry converge into the console,
sideways slider push-in, shallow focus, no readable text, no numbers, no logos, 16:9, 5 seconds.
```

### 镜 4 · 12–17s（5s）
```text
Over-the-shoulder view of a silhouetted security analyst in a dark room, holographic
data packets flow from an AI core toward a glass display, the analyst raises one hand
and stops an “execute” node before it reaches the system, calm and deliberate,
slow particle fall, cinematic backlight, no readable text, no letters, no logos, 16:9, 5 seconds.
```

### 镜 5 · 17–22s（5s）
```text
A scanning wave of pale light passes through a grid of digital files, suspicious red
nodes are detected and moved into a transparent containment chamber, a second
confirmation gate glows before the chamber closes, lateral tracking shot that slows
at the chamber, clinical cyber-defense aesthetic, no gore, no text, no logos, 16:9, 5 seconds.
```

### 镜 6 · 22–27s（5s）
```text
A luminous white-list lattice filters harmless process particles while a heartbeat
pulse runs through a dark shield, a chain of Git-like memory blocks lights up one by one,
the shield surface repairs itself, macro to wide pull-back, copper and cream highlights,
no text, no code, no logos, 16:9, 5 seconds.
```

### 镜 7 · 27–30s（3s）
```text
Minimal dark end-card background, fine copper particles settle into a quiet center,
a subtle shield-shaped negative space glows at the center for a logo to be added later,
slow pull-back and hold, elegant, restrained, no text, no logo, no watermark, 16:9, 3 seconds.
```

**负面提示词（通用）：**
```text
text, letters, numbers, Chinese characters, captions, subtitles, UI labels, logo,
watermark, brand mark, distorted typography, stock-photo smile, fake dashboard,
cyberpunk neon overload, purple gradient, lens flare spam, low resolution, blur,
extra fingers, deformed hands, gore, real company logos, identifiable faces.
```

---

## 五、后期与声音建议

- **BGM**：90–100 BPM 的低频暗色脉冲，前 3 秒留白，17 秒进入第二次推进，27 秒收束；不要用未授权商用曲。
- **音效**：铜线扫描、权限环轻响、心跳、隔离舱闭合；音量低于旁白 12–15 dB。
- **字幕**：全部后期叠加；字体用思源黑体/微软雅黑，主标题 ≥ 48px（1080p），副标题 ≥ 28px；左/下安全边距 ≥ 80px。
- **落版**：用 `assets/aegis-logo-readme.svg`，不要用应用图标变体，避免和 README 品牌不一致。

---

## 六、验收对照

| 验收项 | 状态 |
| :--- | :--- |
| 30 秒闭合（3+4+5+5+5+5+3） | ✅ |
| AI 分析 + 四档权限 + DPAPI + 不自动执行 | ✅ 镜 3、4 |
| Defender 先抚后剿 / 参数数组 / 无 shell | ✅ 镜 5（口径按真实 UI 修正） |
| 免疫隐喻五要素 | ✅ 镜 2、6 |
| 画面提示词不含中文/文字 | ✅ 通用负面词 + 每镜约束 |
| 不夸大、不虚构客户/认证/性能 | ✅ |
| 纯文本、未生成视频 | ✅ |
