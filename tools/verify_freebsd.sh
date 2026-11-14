#!/usr/bin/env sh
# Aegis-Immune FreeBSD 验证（可选，只读 BSM 采集）
#
# 用途：在 FreeBSD 12/13/14 上采集 audit(4) 的真实 BSM 文本，用于验证 adapters/freebsd。
# 只做只读操作：读取 /dev/auditpipe（或 /var/audit/current），不修改审计配置以外的任何东西；
# 如果 auditd 未运行，会尝试 `service auditd onestart`（只读采集需要它工作）。
#
# 用法：sudo sh verify_freebsd.sh [--out /tmp/aegis-freebsd] [--seconds 6]
# 产物：sample.txt / summary.txt / manifest.txt（打包后发回）
set -u
LANG=C LC_ALL=C

OUT=/tmp/aegis-freebsd
SECONDS_CAP=6
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --seconds) SECONDS_CAP="$2"; shift 2 ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done
mkdir -p "$OUT"

echo "=== 环境 ==="
{
  echo "# FreeBSD 验证 summary"
  echo "time      = $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "uname     = $(uname -a)"
  echo "praudit   = $(command -v praudit || echo MISSING)"
  echo "auditd    = $(service auditd status 2>&1 | head -1 || echo unknown)"
} | tee "$OUT/summary.txt"

if ! command -v praudit >/dev/null 2>&1; then
  echo "RESULT: FAIL — 缺少 praudit（系统未启用 audit 组件）" | tee -a "$OUT/summary.txt"
  exit 2
fi

# 确保审计在跑（只读采集需要）
if ! service auditd status >/dev/null 2>&1; then
  echo "auditd 未运行，尝试启动：service auditd onestart"
  service auditd onestart 2>&1 | tee -a "$OUT/summary.txt" || true
  sleep 1
fi

echo "=== 采集 BSM（$SECONDS_CAP 秒）==="
praudit -l /dev/auditpipe > "$OUT/sample.txt" 2>>"$OUT/summary.txt" &
PID=$!
sleep 1
# 触发几条无害命令
echo aegis-freebsd-verify > /tmp/aegis-verify-marker.txt 2>/dev/null || true
ls -la /tmp >/dev/null 2>&1 || true
rm -f /tmp/aegis-verify-marker.txt 2>/dev/null || true
sleep "$SECONDS_CAP"
kill "$PID" 2>/dev/null || true
wait "$PID" 2>/dev/null || true

LINES=$(wc -l < "$OUT/sample.txt" 2>/dev/null | tr -d ' ')
{
  echo "sample_lines = $LINES"
  echo "execve_count = $(grep -c 'execve(2)' "$OUT/sample.txt" 2>/dev/null || echo 0)"
  echo "open_count   = $(grep -cE 'open(at)?\(' "$OUT/sample.txt" 2>/dev/null || echo 0)"
  echo "connect_count= $(grep -c 'connect(2)' "$OUT/sample.txt" 2>/dev/null || echo 0)"
  if [ "${LINES:-0}" -gt 0 ]; then
    echo "RESULT: PASS — 已采到真实 BSM 样本"
  else
    echo "RESULT: FAIL — 采集为空（audit 可能被禁用）"
  fi
  echo
  echo "sha256 = $(sha256 -q "$OUT/sample.txt" 2>/dev/null || echo 'n/a')"
} >> "$OUT/summary.txt"

# 若有 python3，用仓库里的适配器离线解析（可选）
if command -v python3 >/dev/null 2>&1 && [ -d adapters/freebsd ]; then
  python3 - "$OUT" <<'PY' 2>&1 | tee -a "$OUT/summary.txt"
import os, sys
out = sys.argv[1]
sys.path.insert(0, os.getcwd())
try:
    from adapters.freebsd.adapter import FreeBSdAdapter
except Exception as e:
    print('适配器导入失败:', e); raise SystemExit(0)
ad = FreeBSdAdapter()
evs = ad.collect(os.path.join(out, 'sample.txt'))
print('离线解析事件数:', len(evs))
kinds = {}
for e in evs:
    kinds[e.event_type] = kinds.get(e.event_type, 0) + 1
print('事件类型:', kinds)
PY
fi

{
  echo "# FreeBSD 验证 evidence manifest"
  echo
  for f in "$OUT"/*.txt; do
    [ -f "$f" ] || continue
    printf '%-20s %8d  sha256:%s\n' "$(basename "$f")" "$(wc -c < "$f" | tr -d ' ')" "$(sha256 -q "$f" 2>/dev/null || echo n/a)"
  done
} > "$OUT/manifest.txt"

echo
echo "完成：$OUT"
echo "把整个目录打包发回：tar czf aegis-freebsd-verify.tgz -C $(dirname "$OUT") $(basename "$OUT")"
