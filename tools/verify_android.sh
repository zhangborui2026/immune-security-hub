#!/usr/bin/env bash
# Android 真机/模拟器验证（macOS / Linux 版，只读 ADB 采集）
#
# 用途：朋友在 Mac 上代跑（Windows 用 tools/Verify-Android.ps1）。
# 只做只读命令：devices / getprop / pm list packages / dumpsys / settings get。
# 不安装、不卸载、不 root、不改设置。
#
# 用法：
#   bash tools/verify_android.sh [--out DIR] [--max-packages 20]
# 产物：
#   DIR/{devices,getprop,packages,device-policy,settings,dumpsys-sample,summary}.txt + manifest.txt
set -u
LANG=C LC_ALL=C

OUT="${OUT_DIR:-/tmp/aegis-android}"
MAX_PKGS=20
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --max-packages) MAX_PKGS="$2"; shift 2 ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done
mkdir -p "$OUT"

command -v adb >/dev/null 2>&1 || { echo "未找到 adb。macOS: brew install --cask android-commandlinetools；或下载 platform-tools 加入 PATH" >&2; exit 2; }

echo "=== 1) 设备 ==="
adb devices -l | tee "$OUT/devices.txt"
DEV_LINE=$(adb devices | awk 'NR>1 && $2=="device" {print $1; exit}')
if [ -z "${DEV_LINE:-}" ]; then
  echo "没有已授权设备（若显示 unauthorized，请在设备上点『允许 USB 调试』）" >&2
  exit 3
fi

echo "=== 2) 采集（只读）==="
adb shell getprop > "$OUT/getprop.txt" 2>&1
adb shell pm list packages -f -i > "$OUT/packages.txt" 2>&1
adb shell dumpsys device_policy > "$OUT/device-policy.txt" 2>&1
{
  for k in adb_enabled development_settings_enabled install_non_market_apps; do
    printf 'global.%s = ' "$k"
    adb shell settings get global "$k" 2>&1 | tr -d '\r'
  done
} > "$OUT/settings.txt"

# 抽样一个系统包的 dumpsys（用于验证解析器，不暴露个人应用清单）
adb shell dumpsys package com.android.settings > "$OUT/dumpsys-sample.txt" 2>&1 || true

echo "=== 3) 汇总 ==="
MODEL=$(grep -m1 'ro.product.model' "$OUT/getprop.txt" | cut -d= -f2- | tr -d '\r' | sed 's/^ *//')
REL=$(grep -m1 'ro.build.version.release' "$OUT/getprop.txt" | cut -d= -f2- | tr -d '\r' | sed 's/^ *//')
SDK=$(grep -m1 'ro.build.version.sdk' "$OUT/getprop.txt" | cut -d= -f2- | tr -d '\r' | sed 's/^ *//')
PKG_COUNT=$(grep -c '^package:' "$OUT/packages.txt" 2>/dev/null || echo 0)
THIRD=$(grep -c '^package:/data/app/' "$OUT/packages.txt" 2>/dev/null || echo 0)
SERIAL=$(echo "$DEV_LINE")
{
  echo "# Android 验证 summary"
  echo "time          = $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "device        = ${MODEL:-未知}"
  echo "android       = ${REL:-未知}"
  echo "sdk           = ${SDK:-未知}"
  echo "serial        = <SERIAL>"
  echo "packages      = $PKG_COUNT"
  echo "third_party   = $THIRD"
  echo "note          = 只读采集；未安装/卸载/root/改设置；序列号已脱敏"
} > "$OUT/summary.txt"
# 脱敏：把序列号替换掉
sed -i.bak "s/${SERIAL}/<SERIAL>/g" "$OUT/devices.txt" 2>/dev/null || true
rm -f "$OUT/devices.txt.bak"

# 用仓库里的适配器离线解析（若本机有 python3）
if command -v python3 >/dev/null 2>&1; then
  python3 - "$OUT" <<'PY' 2>&1 | tee "$OUT/parse-result.txt"
import os, sys
out = sys.argv[1]
sys.path.insert(0, os.getcwd())
try:
    from adapters.android.adb import risky_packages
    from adapters.android.adapter import AndroidAdapter
except Exception as e:
    print('适配器导入失败:', e); raise SystemExit(0)
pkgs = open(os.path.join(out, 'packages.txt'), encoding='utf-8', errors='replace').read()
ad = AndroidAdapter()
events = ad.collect(os.path.join(out, 'packages.txt'))
print('离线回放事件数:', len(events))
kinds = {}
for ev in events:
    kinds[ev.event_type] = kinds.get(ev.event_type, 0) + 1
print('事件类型:', kinds)
findings = risky_packages(pkgs)
print('风险判定条数:', len(findings))
for f in findings[:8]:
    print('  ', f if isinstance(f, str) else str(f)[:160])
PY
else
  echo "（本机无 python3，跳过离线解析；把 packages.txt 发回即可）" > "$OUT/parse-result.txt"
fi

echo "=== 4) manifest ==="
{
  echo "# Android 验证 evidence manifest"
  echo
  for f in "$OUT"/*.txt; do
    [ -f "$f" ] || continue
    if command -v shasum >/dev/null 2>&1; then H=$(shasum -a 256 "$f" | awk '{print $1}'); else H=$(sha256sum "$f" | awk '{print $1}'); fi
    printf '%-24s %8d  sha256:%s\n' "$(basename "$f")" "$(wc -c < "$f" | tr -d ' ')" "$H"
  done
} > "$OUT/manifest.txt"

echo
echo "完成：$OUT"
echo "把整个目录发回即可（或至少 summary.txt + parse-result.txt + packages.txt）"
