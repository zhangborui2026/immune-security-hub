#Requires -Version 5.1
<#
  Aegis-Immune 介绍视频 v1（通用版）—— 一键重建脚本
  =====================================================
  用途：场景 HTML -> PNG -> 旁白 MP3 -> 分段 MP4 -> 拼接成片 + 抽验收帧。

  用法：
    powershell -ExecutionPolicy Bypass -File C:\Ops\docs\video-src\build-video.ps1
    powershell -ExecutionPolicy Bypass -File .\build-video.ps1 -SkipRender   # 复用已有 PNG
    powershell -ExecutionPolicy Bypass -File .\build-video.ps1 -SkipTTS      # 复用已有 MP3

  产物：C:\Ops\docs\video\Aegis-Immune-介绍视频-v1.mp4（成品不入库）
        中间产物在 $Work（默认 C:\Temp\aegis-video，纯 ASCII 路径）
#>
param(
  [string]$SrcDir = 'C:\Ops\docs\video-src',
  [string]$OutDir = 'C:\Ops\docs\video',
  [string]$Work   = 'C:\Temp\aegis-video',
  [switch]$SkipRender,
  [switch]$SkipTTS
)

$ErrorActionPreference = 'Stop'
$chrome = 'C:\Program Files\Google\Chrome\Application\chrome.exe'
$python = 'G:\05_Development\Miniconda3\python.exe'
$ffmpeg = 'G:\05_Development\deliverables\tools\ffmpeg\ffmpeg.exe'
$Name   = 'Aegis-Immune-介绍视频-v1.mp4'

foreach ($p in @($chrome, $python, $ffmpeg)) {
  if (-not (Test-Path $p)) { throw "缺少依赖：$p" }
}
New-Item -ItemType Directory -Force $Work, $OutDir, (Join-Path $OutDir 'frames') | Out-Null

function Get-MediaDuration([string]$file) {
  # 说明：ffmpeg 把媒体信息写到 stderr；PS 5.1 在 ErrorActionPreference=Stop 下会把它当异常，
  # 这里临时降级为 Continue 再解析（无 ffprobe 时的替代做法）。
  $old = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try { $log = (& $ffmpeg -hide_banner -i $file 2>&1 | Out-String) }
  finally { $ErrorActionPreference = $old }
  if ($log -match 'Duration:\s+(\d+):(\d+):(\d+(?:\.\d+)?)') {
    return ([double]$Matches[1] * 3600 + [double]$Matches[2] * 60 + [double]$Matches[3])
  }
  return $null
}

$cfg = Get-Content (Join-Path $SrcDir 'narration-v1.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$scenes = $cfg.scenes
$pad = [double]$cfg.pad_seconds
Write-Host ("场景数：{0}  音色：{1}  语速：{2}" -f $scenes.Count, $cfg.voice, $cfg.rate)

# ---------------------------------------------------------------- 1 场景 HTML
Write-Host '== [1/6] 生成场景 HTML =='
& $python (Join-Path $SrcDir 'gen-scenes.py')

# ---------------------------------------------------------------- 2 渲染 PNG
Write-Host '== [2/6] Chrome 渲染 PNG（1920x1080）=='
if (-not $SkipRender) {
  $ud = Join-Path $env:TEMP ('aegis-chr-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
  foreach ($sc in $scenes) {
    $id  = $sc.id
    $png = Join-Path $Work "$id.png"
    Remove-Item $png -ErrorAction SilentlyContinue
    $url = 'file:///' + ((Join-Path $SrcDir "$id.html") -replace '\\', '/')
    Start-Process $chrome -ArgumentList @(
      '--headless=new', '--disable-gpu', '--no-sandbox', '--no-first-run', '--hide-scrollbars',
      "--user-data-dir=$ud", '--window-size=1920,1080', "--screenshot=$png", $url
    ) -Wait -NoNewWindow
    if (-not (Test-Path $png) -or (Get-Item $png).Length -lt 20000) { throw "渲染失败：$id" }
    Copy-Item $png (Join-Path $OutDir "$id.png") -Force
    Write-Host ("  {0}.png  {1:N0} bytes" -f $id, (Get-Item $png).Length)
  }
  Remove-Item $ud -Recurse -Force -ErrorAction SilentlyContinue
} else { Write-Host '  (跳过)' }

# ---------------------------------------------------------------- 3 旁白 TTS
Write-Host '== [3/6] edge-tts 合成旁白 =='
if (-not $SkipTTS) {
  $py = Join-Path $Work '_tts.py'
  $code = @'
import asyncio, json, os, sys
import edge_tts
cfg_path, out_dir = sys.argv[1], sys.argv[2]
cfg = json.load(open(cfg_path, encoding="utf-8"))
async def one(sc):
    out = os.path.join(out_dir, sc["id"] + ".mp3")
    c = edge_tts.Communicate(sc["text"], cfg["voice"], rate=cfg["rate"])
    with open(out, "wb") as f:
        async for ch in c.stream():
            if ch["type"] == "audio":
                f.write(ch["data"])
    print("  tts", sc["id"], os.path.getsize(out), "bytes")
async def main():
    for sc in cfg["scenes"]:
        await one(sc)
asyncio.run(main())
'@
  Set-Content -Path $py -Value $code -Encoding ASCII
  & $python $py (Join-Path $SrcDir 'narration-v1.json') $Work
  if ($LASTEXITCODE -ne 0) { throw 'TTS 合成失败' }
} else { Write-Host '  (跳过)' }

foreach ($sc in $scenes) {
  $mp3 = Join-Path $Work ($sc.id + '.mp3')
  if (-not (Test-Path $mp3) -or (Get-Item $mp3).Length -lt 5000) { throw "旁白缺失：$($sc.id).mp3" }
}

# ---------------------------------------------------------------- 4 分段
Write-Host '== [4/6] 图 + 旁白 -> 分段 MP4（参数全段一致，便于无损拼接）=='
$af = "$($cfg.audio_filter),apad=pad_dur=$pad"
$total = 0.0
$list  = Join-Path $Work '_concat.txt'
if (Test-Path $list) { Remove-Item $list }
foreach ($sc in $scenes) {
  $id  = $sc.id
  $png = Join-Path $Work "$id.png"
  $mp3 = Join-Path $Work "$id.mp3"
  $seg = Join-Path $Work "seg-$id.mp4"
  Remove-Item $seg -ErrorAction SilentlyContinue
  & $ffmpeg -y -hide_banner -loglevel error `
    -loop 1 -framerate 30 -i $png -i $mp3 `
    -af $af -c:v libx264 -preset medium -crf 20 -tune stillimage -pix_fmt yuv420p -r 30 `
    -c:a aac -b:a 128k -ar 44100 -ac 2 -shortest -movflags +faststart $seg
  if ($LASTEXITCODE -ne 0 -or -not (Test-Path $seg)) { throw "分段失败：$id" }
  $d = Get-MediaDuration $seg
  if (-not $d) { throw "分段不可解析：$id" }
  $total += $d
  Write-Host ("  seg-{0}.mp4  {1,6:N2} s" -f $id, $d)
  Add-Content -Path $list -Value ("file '" + ($seg -replace '\\', '/') + "'") -Encoding ASCII
}

# ---------------------------------------------------------------- 5 拼接
Write-Host '== [5/6] 拼接成片 + 音量归一 =='
$out = Join-Path $OutDir $Name
Remove-Item $out -ErrorAction SilentlyContinue
& $ffmpeg -y -hide_banner -loglevel error -f concat -safe 0 -i $list -c copy -movflags +faststart $out
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $out)) { throw '拼接失败' }

# 响度归一：只重编音频，视频流直接复制（成片口播约 -16 LUFS / 峰值 -3 dB）
$norm = Join-Path $Work 'final-norm.mp4'
Remove-Item $norm -ErrorAction SilentlyContinue
& $ffmpeg -y -hide_banner -loglevel error -i $out -c:v copy `
  -af 'loudnorm=I=-16:TP=-1.5:LRA=11' -c:a aac -b:a 160k -ar 44100 -ac 2 -movflags +faststart $norm
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $norm)) { throw '音量归一分失败' }
Move-Item $norm $out -Force

$final = Get-MediaDuration $out
if (-not $final) { throw '成片不可解析' }
$size = (Get-Item $out).Length
Write-Host ("  成片：{0}" -f $out)
Write-Host ("  时长：{0:N2} s（{1:mm\:ss}）  大小：{2:N1} MB" -f $final, [timespan]::FromSeconds($final), ($size / 1MB))

# ---------------------------------------------------------------- 6 验收帧
Write-Host '== [6/6] 抽验收帧 -> docs\video\frames =='
$frameDir = Join-Path $OutDir 'frames'
Get-ChildItem $frameDir -Filter '*.jpg' -ErrorAction SilentlyContinue | Remove-Item -Force
$marks = @(0.03, 0.41, 0.50, 0.58, 0.78, 0.97)
for ($i = 0; $i -lt $marks.Count; $i++) {
  $t = [math]::Round($final * $marks[$i], 2)
  $jpg = Join-Path $frameDir ('frame{0}-{1}s.jpg' -f ($i + 1), $t)
  & $ffmpeg -y -hide_banner -loglevel error -ss $t -i $out -frames:v 1 -q:v 3 $jpg
  if (-not (Test-Path $jpg)) { throw "抽帧失败：$t s" }
  Write-Host ("  {0}" -f (Split-Path $jpg -Leaf))
}
Write-Host '完成。'
