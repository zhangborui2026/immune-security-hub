# 演示视频构建说明（可重建）

> **注意：本文件是旧版（v16，7 分 06 秒）的构建记录，仅作存档。**
> 通用版总介绍视频（3 分 43 秒）请见 [介绍视频-v1-构建.md](介绍视频-v1-构建.md)，旁白见 [介绍视频-v1-旁白.md](介绍视频-v1-旁白.md)，一键重建：`build-video.ps1`。

> 本目录只保存**可重建视频所需的源文件**（场景 HTML + 旁白稿 + 拼接顺序）。
> 体积较大的中间产物（渲染 PNG、TTS MP3、片段 MP4、成片）不入库，可用下述命令重生成。

## 1. 目录与产物

`
docs/video-src/           ← 本目录（入库）
  s1..s16.html            ← 场景 HTML 源（含全部屏幕文案与版式）
  narration.md            ← 旁白文本（可重录）
  build-notes.md          ← 本文件

docs/video/               ← 本地工作目录（不入库）
  s*.png                  ← Chrome 渲染的场景图
  s*.mp3                  ← edge-tts 旁白
  seg*.mp4                ← 图+音合成的片段
  _concat_v*.txt          ← 拼接清单
`

## 2. 场景顺序（v16 / 7 分 06 秒）

| 片段 | 时长 | 内容 |
| :--- | ---: | :--- |
| seg1 | 4.8 s |
| seg2 | 7.2 s |
| seg3 | 9.8 s |
| seg4 | 10.2 s |
| seg5 | 11.6 s |
| seg6 | 8.4 s |
| seg7 | 8.8 s |
| seg_meta | 23.9 s |
| seg8 | 7.3 s |
| seg10 | 27.1 s |
| seg11 | 38.8 s |
| seg12 | 31.1 s |
| seg13 | 48.4 s |
| seg16 | 38.6 s |
| seg14 | 41.7 s |
| seg9b | 29.8 s |
| seg15c | 51 s |

## 3. 渲染场景图

`powershell
\ = 'C:\Program Files\Google\Chrome\Application\chrome.exe'
foreach (\seg15c in 1..16) {
    Start-Process \ -ArgumentList @(
      '--headless=new','--disable-gpu','--hide-scrollbars',
      "--screenshot=C:\Ops\docs\video\s\seg15c.png",
      '--window-size=1920,1080',
      "file:///C:/Ops/docs/video/s\seg15c.html"
    ) -Wait -NoNewWindow
}
`

## 4. 合成旁白（edge-tts）

- 音色：zh-CN-XiaoxiaoNeural（女声·晓晓）
- 语速：-3%（s13 为 -3%，其余同）
- 后处理：highpass=f=90,acompressor=threshold=-18dB:ratio=2.5:attack=10:release=160
- 输出：-c:a libmp3lame -b:a 96k

`python
import edge_tts, asyncio
async def synth(text, out):
    c = edge_tts.Communicate(text, 'zh-CN-XiaoxiaoNeural', rate='-3%')
    with open(out, 'wb') as f:
        async for ch in c.stream():
            if ch['type'] == 'audio': f.write(ch['data'])
`

## 5. 合成片段与拼接

`powershell
# 图 + 音 → 片段
ffmpeg -y -loop 1 -i s\.png -i s\.mp3 
  -c:v libx264 -tune stillimage -preset veryfast -r 25 
  -c:a aac -b:a 160k -shortest -pix_fmt yuv420p -vf scale=1920:1080 seg\.mp4

# 按清单无损拼接
ffmpeg -y -f concat -safe 0 -i _concat_v16.txt -c copy Aegis-Immune-演示视频-v16.mp4
`

## 6. 字幕/口播要点（讲稿）

见 
arration.md；各场景 HTML 内亦有版式标题可直接对读。

## 7. 变更记录

| 版本 | 变化 |
| :--- | :--- |
| v10 | 新增「实弹测试」场景（IFEO 捕获） |
| v11~v13 | 片尾实名鸣谢卡（三人）；三次追问叙事 |
| v14 | 新增「自我校准」场景；旁白含三轮追问全过程 |
| v16 | s13 旁白更新（测试 62 → 143，含 asset_path 漏洞修复）；片尾卡同步 |
## 8. 场景源对照表（重建时按此对应）

| 片段 | 画面来源 | 旁白来源 |
| :--- | :--- | :--- |
| seg1–seg7 | `s1.html` … `s7.html` | 早期旁白（未留存原文，按 HTML 文案重录） |
| seg_meta | `docs/images/immune-network.png`（神经-内分泌-免疫图） | 早期旁白 |
| seg8 | `s8.html` | 早期旁白 |
| seg10 | `s10.html` | 早期旁白（上下文降噪） |
| seg11 | **图片场景**：`docs/images/redteam-paths.png`（无 HTML） | 早期旁白（红队推演） |
| seg12 | `s12.html` | 早期旁白（可验证性） |
| seg13c | `s13.html` | `narration.md` §s13 |
| seg16 | `s16.html` | `narration.md` §s16 |
| seg14 | `s14.html` | `narration.md` §s14 |
| seg9b | `s9.html` | `narration.md` §s9b |
| seg15c | `s15.html` | `narration.md` §s15c |

> 说明：`s11` 无独立 HTML——该场景直接使用红队推演图 PNG 作画面。