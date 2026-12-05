# -*- coding: utf-8 -*-
"""生成《Aegis-Immune 介绍视频 v1》的 14 个场景 HTML（1920x1080）。

用法：  python gen-scenes.py
产物：  s1.html ... s14.html（与本脚本同目录）

约定：每个场景 = 内容区（0..952px）+ 底部字幕条（952..1080px，暖色 #F3EDE4 + #C17A45 描边）。
字幕条文字与旁白稿一致（见 介绍视频-v1-旁白.md），最多两行。
"""

import os

OUT = os.path.dirname(os.path.abspath(__file__))

CSS = """
*{margin:0;padding:0;box-sizing:border-box}
html{background:#F3EDE4}
body{width:1920px;height:1080px;background:#F3EDE4;position:relative;overflow:hidden;
     font-family:"Microsoft YaHei","Segoe UI",sans-serif;color:#1F2933}
.stage{position:absolute;left:0;top:0;width:1920px;height:952px;padding:64px 116px 26px;
       display:flex;flex-direction:column;overflow:hidden}
.stage.center{align-items:center;justify-content:center;text-align:center}
.cap{position:absolute;left:0;bottom:0;width:1920px;height:128px;background:#F3EDE4;
     border-top:3px solid #C17A45;display:flex;align-items:center;justify-content:center;padding:0 92px}
.cap p{font-size:31px;line-height:1.48;font-weight:600;color:#1F2933;text-align:center;letter-spacing:.6px}
.kicker{font-size:21px;letter-spacing:8px;color:#C17A45;font-weight:800;margin-bottom:14px}
h2{font-size:50px;font-weight:800;line-height:1.22;letter-spacing:.5px}
h2 em{font-style:normal;color:#C17A45}
.lead{font-size:24px;color:#6B7785;margin-top:14px;line-height:1.5}
.h1{font-size:82px;font-weight:800;letter-spacing:3px;line-height:1.15}
.sub1{font-size:32px;color:#C17A45;margin-top:26px;letter-spacing:5px;font-weight:700}
.meta{font-size:21px;color:#6B7785;margin-top:20px;letter-spacing:1px}
.logo{width:560px;margin-bottom:44px}
.pills{display:flex;gap:16px;margin-top:34px}
.pills span{background:#FFFDF9;border:2px solid #D8CBB8;border-radius:999px;
            padding:11px 28px;font-size:22px;font-weight:700;color:#8A4B22}
.cards{display:flex;gap:26px;margin-top:32px}
.card{flex:1;background:#FFFDF9;border:2px solid #D8CBB8;border-radius:16px;padding:26px 28px}
.card .t{font-size:25px;font-weight:800;margin-bottom:12px;color:#C17A45}
.card .d{font-size:20px;line-height:1.72;color:#3A4652}
.card .d b{color:#1F2933}
.card.warn{border-color:#C17A45;background:#FBEFE6}
.card.good{border-color:#2F7068;background:#E9F3F0}
.card.good .t{color:#2F7068}
.band{margin-top:auto;background:#1F2933;border-radius:14px;padding:22px 34px;
      color:#F3EDE4;font-size:23px;line-height:1.6}
.band b{color:#E0A374}
.band .r{margin-left:auto;color:#9AA7B4;font-size:19px}
.band .row{display:flex;align-items:center;gap:18px}
.stats{display:flex;gap:20px}
.stat{flex:1;background:#FFFDF9;border:2px solid #D8CBB8;border-radius:16px;padding:24px 18px;text-align:center}
.stat .n{font-size:54px;font-weight:800;color:#C17A45;line-height:1}
.stat .n small{font-size:24px;font-weight:800}
.stat .l{font-size:19px;color:#4A5661;margin-top:12px;line-height:1.5}
.stat.dark{background:#1F2933;border-color:#1F2933}
.stat.dark .n{color:#E0A374}
.stat.dark .l{color:#D8CFC2}
.shot{background:#fff;border:2px solid #D8CBB8;border-radius:14px;overflow:hidden;
      box-shadow:0 16px 40px rgba(31,41,51,.13)}
.shot img{display:block;width:100%}
.foot{font-size:19px;color:#6B7785;margin-top:18px}
.foot b{color:#8A4B22}
.arch{display:flex;flex-direction:column;gap:10px;margin-top:26px}
.bar{background:#FFFDF9;border:2px solid #D8CBB8;border-radius:12px;padding:16px 26px;font-size:22px;color:#3A4652}
.bar b{color:#1F2933}
.bar.core{border-color:#2F7068;background:#E9F3F0}
.bar.ctl{background:#1F2933;border-color:#1F2933;color:#F3EDE4}
.bar.ctl b{color:#E0A374}
.arrow{font-size:18px;color:#8A7A66;padding-left:26px;letter-spacing:1px}
.adapters{display:flex;gap:14px;margin-top:4px}
.ad{flex:1;background:#FFFDF9;border:2px solid #D8CBB8;border-radius:12px;padding:14px 12px;text-align:center}
.ad b{display:block;font-size:21px;color:#1F2933}
.ad span{display:block;font-size:17px;color:#6B7785;margin-top:4px}
.ad em{display:block;font-style:normal;font-size:15px;font-weight:800;color:#8A4B22;margin-top:6px;letter-spacing:1px}
.ad.no{border-color:#C9A88E;background:#FAF3EA}
.ad.no em{color:#A8632F}
.term{background:#1F2933;border-radius:14px;padding:26px 34px;font-family:Consolas,"Cascadia Mono",monospace;
      font-size:22px;line-height:1.95;color:#F3EDE4;box-shadow:0 18px 46px rgba(31,41,51,.2)}
.term .p{color:#E0A374}.term .g{color:#8FC48A}.term .d{color:#9AA7B4}
.step{display:flex;gap:22px;margin-top:22px}
.step .n{width:64px;height:64px;flex:none;border-radius:50%;background:#C17A45;color:#FFFDF9;
         font-size:30px;font-weight:800;display:flex;align-items:center;justify-content:center}
.step .box{flex:1;border-bottom:1px solid #E2D6C6;padding-bottom:16px}
.step .box .t{font-size:26px;font-weight:800}
.step .box .d{font-size:20px;color:#4A5661;margin-top:6px;line-height:1.6}
.tbl{background:#FFFDF9;border:2px solid #D8CBB8;border-radius:16px;overflow:hidden;margin-top:22px}
table{width:100%;border-collapse:collapse}
th{background:#EDE3D6;font-size:18px;color:#5A4636;text-align:left;padding:13px 20px;letter-spacing:1px;font-weight:800}
td{font-size:21px;padding:13px 20px;border-top:1px solid #E6DCCD;color:#2A3540}
td.ok{color:#2F7068;font-weight:800;font-size:20px}
td.no{color:#A8632F;font-weight:800;font-size:20px}
td.tier{font-family:Consolas,monospace;color:#8A4B22;font-weight:700}
.chips{display:flex;flex-wrap:wrap;gap:12px;margin-top:24px}
.chip{background:#FFFDF9;border:2px solid #D8CBB8;border-radius:10px;padding:11px 18px;font-size:19px;color:#3A4652}
.chip b{color:#C17A45;margin-right:6px}
.bleed{position:absolute;left:0;top:0;width:1920px;height:952px;display:flex;align-items:center;justify-content:center;background:#F3EDE4}
.bleed img{height:952px;width:auto;display:block}
"""

TMPL = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>Aegis-Immune 介绍视频 · @@NAME@@</title>
<style>@@CSS@@</style>
</head>
<body>
@@BODY@@
<div class="cap"><p>@@CAP@@</p></div>
</body>
</html>
"""

S6_IMG = 'img-r16-table.png'
S7_IMG = '../images/console-noise-guide.png'
S8_IMG = '../images/console-guide.png'

SCENES = [
    # ---------------------------------------------------------------- 1 片头
    dict(
        name="s1 片头",
        cap="Aegis-Immune 是一个开源的终端安全项目：<br>它想做的事很简单，把免疫系统装进电脑。",
        body="""<div class="stage center">
  <img class="logo" src="../../assets/aegis-logo-h.svg" alt="Aegis-Immune">
  <div class="h1">把免疫系统装进电脑</div>
  <div class="sub1">双 沙 箱 免 疫 安 全 中 枢</div>
  <div class="meta">Apache-2.0 开源 · v1.4.6（2026-11-08）· Windows 为主平台，Linux 已真机验证</div>
  <div class="pills"><span>可检测</span><span>可自愈</span><span>可回滚</span><span>可审计</span></div>
</div>"""),

    # ---------------------------------------------------------------- 2 问题
    dict(
        name="s2 问题",
        cap="安全软件大多走三条路：太吵，误报淹掉真事件；<br>黑盒，不给证据；删了，回不来。",
        body="""<div class="stage">
  <div class="kicker">问 题</div>
  <h2>装得越多，<em>越不想看它的提示</em></h2>
  <div class="lead">三类常见做法，各自卡在一个地方</div>
  <div class="cards">
    <div class="card warn"><div class="t">① 太吵</div><div class="d">规则一响就是一片，真事件淹在噪音里。<br>几天之后，人学会的是<b>点「忽略」</b>，不是判断。</div></div>
    <div class="card warn"><div class="t">② 看不见</div><div class="d">黑盒判定：只说「有风险」，<br>不告诉你命中了哪条规则、依据是什么、<b>证据在哪</b>。</div></div>
    <div class="card warn"><div class="t">③ 删了回不来</div><div class="d">一次误杀，文件就没了；<br>白名单藏在界面里，改动没有版本，<b>回滚无从谈起</b>。</div></div>
  </div>
  <div class="band"><div class="row"><span>共同点：判断权在黑盒里，证据在日志外，改动没有历史。</span><span class="r">这正是免疫的思路要补的三处</span></div></div>
</div>"""),

    # ---------------------------------------------------------------- 3 设计哲学
    dict(
        name="s3 设计哲学",
        cap="不追求绝对防御，只追求四件事：可检测、可自愈、可回滚、可审计。",
        body="""<div class="stage">
  <div class="kicker">设 计 哲 学</div>
  <h2>不追求「绝对防御」，追求<em>出事了能收场</em></h2>
  <div class="lead">四个目标，每个都对应可验证的工程实现</div>
  <div class="cards">
    <div class="card"><div class="t">可检测</div><div class="d">19 条行为规则 / 23 项 ATT&amp;CK。<br>每条告警都带规则号与 ATT&amp;CK 编号，<b>能被复核</b>。</div></div>
    <div class="card good"><div class="t">可自愈</div><div class="d">Watchdog 守护进程 + WatchdogSvc 服务。<br>进程死了就拉起，<b>死没死有记录</b>。</div></div>
    <div class="card"><div class="t">可回滚</div><div class="d">白名单与规则走 Git：可 diff、可提交、可回退。<br><b>删除默认预览，确认才动</b>。</div></div>
    <div class="card"><div class="t">可审计</div><div class="d">动作生成 AI-CAP 哈希链回执。<br>谁在什么时候做了什么，<b>有链可查</b>。</div></div>
  </div>
  <div class="band"><div class="row"><b>底线原则</b><span>宁可漏报，不可误杀 —— 默认只告警，杀进程 / 隔离 / 断网都是干跑，需人工确认。</span></div></div>
</div>"""),

    # ---------------------------------------------------------------- 4 免疫映射（真实设计图）
    dict(
        name="s4 免疫映射（真实设计图）",
        cap="设计来自生物免疫的调节网络：<br>神经负责发现，免疫负责清除，内分泌负责耐受与记忆。",
        body="""<div class="bleed"><img src="../images/immune-network.png" alt="神经-内分泌-免疫 调节网络与工程映射"></div>"""),

    # ---------------------------------------------------------------- 5 架构
    dict(
        name="s5 架构",
        cap="三层结构：控制面、跨平台 core、平台适配器；<br>规则与回执在 core 里共用一套。",
        body="""<div class="stage">
  <div class="kicker">架 构</div>
  <h2>一套 core，<em>五个平台适配器</em></h2>
  <div class="lead">标准事件与告警契约在中间，平台差异关在适配器里</div>
  <div class="arch">
    <div class="bar ctl"><b>控制面</b>　Web 控制台 127.0.0.1:8808 · CLI（core/cli.py）</div>
    <div class="arrow">↓　标准事件 aegis-event/v1 · 告警 aegis-alert/v1</div>
    <div class="bar core"><b>core/</b>　纯 Python 标准库、跨平台　models · policy · rules · receipts（AI-CAP 哈希链）· store</div>
    <div class="arrow">↓　适配器契约：collect() 采集 / act() 干跑 / verify() 校验</div>
    <div class="adapters">
      <div class="ad"><b>Windows</b><span>Sysmon</span><em>TIER 1</em></div>
      <div class="ad"><b>Linux</b><span>auditd</span><em>TIER 1</em></div>
      <div class="ad no"><b>macOS</b><span>OpenBSM</span><em>TIER 2</em></div>
      <div class="ad no"><b>FreeBSD</b><span>audit(4)</span><em>TIER 2</em></div>
      <div class="ad no"><b>Android</b><span>ADB 旁路</span><em>TIER 3</em></div>
    </div>
  </div>
  <div class="band"><div class="row"><span>适配器动作全部<b>干跑</b>：只返回命令清单，真实执行要人工确认。</span><span class="r">Tier 1 = 主平台；Tier 2/3 = 适配层</span></div></div>
</div>"""),

    # ---------------------------------------------------------------- 6 检测（真实截图）
    dict(
        name="s6 检测 R16（真实截图）",
        cap="19 条行为规则，覆盖 23 项 ATT&amp;CK 技术。<br>IFEO 劫持：Sysmon 记录 → R16 命中 → HIGH 告警。",
        body="""<div class="stage">
  <div class="kicker">检 测 · 真 实 控 制 台 截 图</div>
  <h2>IFEO 劫持：从注册表写入到<em>一条 HIGH 告警</em></h2>
  <div class="lead">2026-11-01 12:06 本机实测 　·　 Sysmon EventID 13 → R16 → 告警落库</div>
  <div class="shot" style="margin-top:24px;width:1688px"><img src="@@S6@@" alt="控制台告警列表：R16 注册表启动项写入 IFEO Debugger"></div>
  <div class="foot"><b>19 条规则 / 23 项 ATT&amp;CK</b>　时间、等级、规则号、ATT&amp;CK 编号、详情字段全部落在事件里，可导出、可复核。</div>
</div>"""),

    # ---------------------------------------------------------------- 7 降噪（真实截图）
    dict(
        name="s7 降噪（真实截图）",
        cap="一次 20 分钟的真实采集：2000 条事件，<br>白名单压制 1505 条，命中告警 0 条。",
        body="""<div class="stage">
  <div class="kicker">降 噪 · 真 实 实 测</div>
  <h2>同一台机器、同一条命令：<em>告警 7 → 0</em></h2>
  <div class="lead">免疫耐受白名单吃掉自身噪声，但不关检测面</div>
  <div class="shot" style="margin-top:22px;width:1560px;align-self:center"><img src="@@S7@@" alt="降噪实测：采集 2000 条事件，命中 0 条告警，白名单压制 1505 条"></div>
  <div class="foot">白名单按 <b>进程 / 路径 / 前缀 / 命令行</b> 四类匹配（45 进程 · 19 路径 · 22 命令行模式），临时目录、下载目录放行，启动项照报。</div>
</div>"""),

    # ---------------------------------------------------------------- 8 控制台（真实截图）
    dict(
        name="s8 控制台（真实截图）",
        cap="所有状态在一个本地页面：守护 4/4、计划任务 8/8、<br>免疫耐受 86 项，每次自愈逐条留痕。",
        body="""<div class="stage">
  <div class="kicker">控 制 台 · 真 实 截 图</div>
  <h2>本机一张页面，<em>状态与证据都在上面</em></h2>
  <div class="lead">127.0.0.1:8808 　·　 只读状态 + 受控动作（需 token）</div>
  <div style="display:flex;gap:26px;margin-top:22px">
    <div class="shot" style="width:1050px"><img src="@@S8@@" alt="Aegis-Immune 控制台总览：状态卡、趋势、最近事件"></div>
    <div style="flex:1;display:flex;flex-direction:column;gap:14px">
      <div class="card" style="padding:18px 20px"><div class="t" style="font-size:22px">守护与任务</div><div class="d">守护进程 <b>4 / 4</b>　计划任务 <b>8 / 8</b><br>WatchdogSvc <b>Running</b></div></div>
      <div class="card" style="padding:18px 20px"><div class="t" style="font-size:22px">免疫耐受</div><div class="d"><b>86</b> 项：进程 45 · 路径 15 · 前缀 4 · 命令行 22</div></div>
      <div class="card" style="padding:18px 20px"><div class="t" style="font-size:22px">趋势与事件</div><div class="d">近 40 次采样趋势；自愈记录带时间戳逐条可查</div></div>
    </div>
  </div>
</div>"""),

    # ---------------------------------------------------------------- 9 自身加固
    dict(
        name="s9 自身加固",
        cap="10 项基线审计，实测 9 项通过；<br>剩下 1 项照实写进文档，不调成通过。",
        body="""<div class="stage">
  <div class="kicker">自 身 加 固</div>
  <h2>先给自己做体检：<em>10 项基线审计</em></h2>
  <div class="lead">Test-SelfHardening.ps1 只读审计；Harden-Self.ps1 默认干跑，-Apply 才改</div>
  <div class="chips">
    <div class="chip"><b>01</b>UAC 提权提示</div>
    <div class="chip"><b>02</b>C:\\Ops 目录 ACL</div>
    <div class="chip"><b>03</b>SMB 签名</div>
    <div class="chip"><b>04</b>SMB1 关闭</div>
    <div class="chip"><b>05</b>NTLM 限制</div>
    <div class="chip"><b>06</b>Defender 排除项</div>
    <div class="chip"><b>07</b>服务二进制 ACL</div>
    <div class="chip"><b>08</b>Spooler 状态</div>
    <div class="chip"><b>09</b>账户锁定策略</div>
    <div class="chip"><b>10</b>BitLocker 状态</div>
  </div>
  <div class="stats" style="margin-top:34px">
    <div class="stat dark"><div class="n">10</div><div class="l">基线审计项<br>只读、可重跑</div></div>
    <div class="stat dark"><div class="n">9</div><div class="l">实测通过</div></div>
    <div class="stat dark"><div class="n">1</div><div class="l">未通过<br>写进已知差距</div></div>
    <div class="stat dark"><div class="n">0</div><div class="l">自动修改<br>默认全部干跑</div></div>
  </div>
  <div class="band"><div class="row"><span>审计只读、不改系统；要修才用 <b>Harden-Self.ps1</b>，默认干跑，逐项确认后才落盘。</span><span class="r">来源：docs/自身加固基线.md</span></div></div>
</div>"""),

    # ---------------------------------------------------------------- 10 自动查杀三步
    dict(
        name="s10 处置三步",
        cap="先控制 → 弹窗询问 → 同意后查杀，<br>每一步动作都进 AI-CAP 回执链。",
        body="""<div class="stage">
  <div class="kicker">处 置 流 程</div>
  <h2>处置不是「先删」：<em>控制 → 询问 → 查杀</em></h2>
  <div class="lead">游击战应急 / 自动查杀共用的三步；拒绝或忽略，等于什么都不执行</div>
  <div class="step"><div class="n">1</div><div class="box"><div class="t">先控制，别先删</div><div class="d">挂起可疑进程、断开网络，先阻断扩散；可逆动作先做，不可逆动作留到最后。</div></div></div>
  <div class="step"><div class="n">2</div><div class="box"><div class="t">弹窗问人</div><div class="d">把命中的规则、ATT&amp;CK 编号、将要执行的动作列出来，等一个明确的「同意」。</div></div></div>
  <div class="step"><div class="n">3</div><div class="box"><div class="t">同意之后才查杀</div><div class="d">清理文件、留取证；动作结果写进 AI-CAP 哈希链回执，事后可核对。</div></div></div>
  <div class="band"><div class="row"><span><b>默认只告警</b>：没人确认，就只记录不动手。</span><span class="r">反例：不弹窗、直接删文件 —— 这正是误杀的来源</span></div></div>
</div>"""),

    # ---------------------------------------------------------------- 11 实测证据
    dict(
        name="s11 实测证据",
        cap="619 项测试、16 项内置自检、本地 CI 6/6；<br>Linux 24 小时压测 286 万条事件，零丢失。",
        body="""<div class="stage">
  <div class="kicker">可 核 验 的 证 据</div>
  <h2>先给数字，<em>再谈能力</em></h2>
  <div class="lead">全部来自本机与真机记录，报告在 docs/ 下可逐条核对</div>
  <div class="stats" style="margin-top:26px">
    <div class="stat"><div class="n">619</div><div class="l">自动化测试全绿<br>Pester 170 + Python 449</div></div>
    <div class="stat"><div class="n">16</div><div class="l">内置自检<br>合成事件，不依赖 Sysmon</div></div>
    <div class="stat"><div class="n">6<small>/6</small></div><div class="l">本地 CI 全通过<br>语法 / 自测 / Pester / Python / SBOM / 版本</div></div>
    <div class="stat"><div class="n">0</div><div class="l">Windows 双跑差异<br>3000 条真实 Sysmon 事件</div></div>
  </div>
  <div class="band" style="margin-top:30px">
    <div style="display:flex;align-items:baseline;gap:26px">
      <div style="font-size:19px;color:#C9B9A6;letter-spacing:2px">LINUX 24 H 压 测</div>
      <div style="font-size:40px;font-weight:800;color:#F3EDE4">2,862,111 <span style="font-size:22px;color:#C9B9A6">事件</span></div>
      <div style="font-size:40px;font-weight:800;color:#F3EDE4">33.13 <span style="font-size:22px;color:#C9B9A6">事件/s</span></div>
      <div style="font-size:40px;font-weight:800;color:#E0A374">lost = 0</div>
      <div style="font-size:22px;color:#D8CFC2">auditd CPU 均值 <b style="color:#E0A374">0.51%</b>　无中断</div>
    </div>
  </div>
</div>"""),

    # ---------------------------------------------------------------- 12 平台矩阵
    dict(
        name="s12 平台矩阵",
        cap="Windows 主平台、Linux 已真机验证；<br>macOS / Android / FreeBSD 适配器就绪，未真机验证。",
        body="""<div class="stage">
  <div class="kicker">平 台 矩 阵</div>
  <h2>能跑的说能跑，<em>没验证的说没验证</em></h2>
  <div class="lead">Tier 1 为主平台并完成验证；Tier 2 / 3 是适配层，状态照实标注</div>
  <div class="tbl"><table>
    <tr><th style="width:24%">平台</th><th style="width:12%">等级</th><th style="width:26%">采集</th><th>验证状态</th></tr>
    <tr><td><b>Windows 11</b></td><td class="tier">Tier 1</td><td>Sysmon</td><td class="ok">✅ 真机验证：双跑差异 0 + E2E</td></tr>
    <tr><td><b>Linux（Ubuntu 22.04）</b></td><td class="tier">Tier 1</td><td>auditd + systemd 自愈</td><td class="ok">✅ 真机验证：采集 / 规则 / 自愈 / 压测 / E2E</td></tr>
    <tr><td><b>macOS</b></td><td class="tier">Tier 2</td><td>OpenBSM</td><td class="no">🟡 适配器就绪，未真机验证</td></tr>
    <tr><td><b>Android</b></td><td class="tier">Tier 3</td><td>ADB 旁路</td><td class="no">🟡 适配器就绪，未真机验证</td></tr>
    <tr><td><b>FreeBSD</b></td><td class="tier">Tier 2</td><td>audit(4)</td><td class="no">🟡 适配器就绪，未真机验证</td></tr>
  </table></div>
  <div class="band"><div class="row"><span>未验证的平台不会写成「支持」。</span><span class="r">跨平台改造方案与分级定义：docs/跨平台改造方案.md</span></div></div>
</div>"""),

    # ---------------------------------------------------------------- 13 快速开始
    dict(
        name="s13 快速开始",
        cap="克隆 → 一键安装（自带 8 项验收）→ 起本地控制台。<br>三步，一条命令一个环节。",
        body="""<div class="stage">
  <div class="kicker">快 速 开 始</div>
  <h2>三步跑起来，<em>装没装好有验收</em></h2>
  <div class="lead">Windows 10 / 11 + PowerShell 5.1，主功能不需要 Python / Node</div>
  <div class="term" style="margin-top:26px">
    <span class="p">① 克隆</span><br>
    PS&gt; git clone https://gitee.com/zhangborui_2026/immune-security-hub.git C:\\Ops<br><br>
    <span class="p">② 一键安装</span>　<span class="d">环境检查 → 部署 → 8 项验收，约 2 分钟</span><br>
    PS&gt; powershell -ExecutionPolicy Bypass -File C:\\Ops\\Install-Aegis.ps1<br><br>
    <span class="p">③ 控制台</span>　<span class="d">浏览器打开 http://127.0.0.1:8808</span><br>
    PS&gt; python C:\\Ops\\web\\console.py --no-open
  </div>
  <div class="foot">只读演示（不改系统、展示检测 / 降噪 / 自愈 / 白名单）：<b>tools\\Demo-Aegis.ps1</b>　·　卸载默认预览，-Confirm 才执行</div>
  <div class="band"><div class="row"><span>主功能只要 <b>PowerShell 5.1</b>；跨平台内核才需要 Python 3.10+。</span><span class="r">装完跑一次 8 项验收，失败会明确告诉你哪一项没过</span></div></div>
</div>"""),

    # ---------------------------------------------------------------- 14 结尾
    dict(
        name="s14 结尾",
        cap="仓库在 Gitee，Apache-2.0 许可。<br>建议先在自己的机器上跑一遍，再决定要不要用。",
        body="""<div class="stage center">
  <img class="logo" src="../../assets/aegis-logo-h.svg" alt="Aegis-Immune" style="width:480px;margin-bottom:36px">
  <div style="font-size:54px;font-weight:800;letter-spacing:1px">先在自己的机器上<span style="color:#C17A45">跑一遍</span></div>
  <div style="margin-top:34px;background:#1F2933;border-radius:14px;padding:22px 44px;
              font-family:Consolas,monospace;font-size:30px;color:#F3EDE4;letter-spacing:1px">
    gitee.com/zhangborui_2026/immune-security-hub
  </div>
  <div style="margin-top:28px;display:flex;gap:14px">
    <span style="background:#FFFDF9;border:2px solid #D8CBB8;border-radius:999px;padding:10px 26px;font-size:21px;font-weight:700;color:#8A4B22">Apache-2.0</span>
    <span style="background:#FFFDF9;border:2px solid #D8CBB8;border-radius:999px;padding:10px 26px;font-size:21px;font-weight:700;color:#8A4B22">v1.4.6</span>
    <span style="background:#FFFDF9;border:2px solid #D8CBB8;border-radius:999px;padding:10px 26px;font-size:21px;font-weight:700;color:#8A4B22">Windows / Linux</span>
  </div>
  <div class="meta" style="margin-top:30px">场景源、旁白稿、构建脚本全部入库；视频成品不入库 —— 删了能再生。</div>
</div>"""),
]


def main():
    for i, sc in enumerate(SCENES, 1):
        html = (TMPL
                .replace("@@CSS@@", CSS)
                .replace("@@BODY@@", sc["body"]
                         .replace("@@S6@@", S6_IMG)
                         .replace("@@S7@@", S7_IMG)
                         .replace("@@S8@@", S8_IMG))
                .replace("@@CAP@@", sc["cap"])
                .replace("@@NAME@@", sc["name"]))
        path = os.path.join(OUT, "s%d.html" % i)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(html)
        print("wrote", os.path.basename(path), len(html), "bytes")


if __name__ == "__main__":
    main()
