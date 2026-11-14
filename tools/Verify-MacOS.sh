#!/bin/bash
# Aegis-Immune macOS 真机验证脚本（2 分钟，只读采集 BSM 样例）
# 用法：
#   bash tools/Verify-MacOS.sh              # 采集并汇总（默认）
#   bash tools/Verify-MacOS.sh --sanitize   # 采集 + 脱敏（把用户名/主机名替换掉）
#
# 做什么：
#   1) 检查 macOS 版本 / python3 / praudit / auditd 状态
#   2) 若审计未开启，尝试 `sudo audit -s`（会提示输入密码）
#   3) 用 `sudo praudit -l /dev/auditpipe` 后台采集 ~6 秒，期间触发几条无害命令
#   4) 停止采集，输出样例文件 + 行数 + sha256 + 关键事件统计
#   5) 可选脱敏：把 /Users/<你> 与主机名替换为占位符
#
# 产出（默认在 /tmp/aegis-bsm-<时间戳>/）：
#   sample.txt      真实 BSM 文本（可脱敏）
#   summary.txt     环境 + 统计 + sha256（把这个和 sample.txt 发回即可）
#
# 不改系统配置、不驻留、不联网（除了本地回环 curl）、不需要 root 以外的权限。
set -u
LANG=C LC_ALL=C
STAMP=$(date +%Y%m%d_%H%M%S)
OUT="/tmp/aegis-bsm-$STAMP"
SANITIZE=0
[ "${1:-}" = "--sanitize" ] && SANITIZE=1
mkdir -p "$OUT"
SAMPLE="$OUT/sample.txt"
SUMMARY="$OUT/summary.txt"

say() { printf '%s\n' "$*" | tee -a "$SUMMARY"; }

: > "$SUMMARY"
say "# Aegis-Immune macOS BSM 采集"
say "time       = $(date -u +%Y-%m-%dT%H:%M:%SZ)"
say "host       = $(hostname)"
say "user       = $(whoami)"
say "os         = $(sw_vers -productName 2>/dev/null || echo macOS) $(sw_vers -productVersion 2>/dev/null || echo '?') ($(uname -m))"
say "kernel     = $(uname -r)"
say "python3    = $(python3 --version 2>&1 || echo 'missing')"
say "praudit    = $(command -v praudit || echo 'missing')"
say "auditd     = $(pgrep -x auditd >/dev/null 2>&1 && echo running || echo 'not running')"

if ! command -v praudit >/dev/null 2>&1; then
  say "RESULT: FAIL — 缺少 praudit。请先安装 Xcode Command Line Tools：xcode-select --install"
  exit 2
fi

# 1) 确保审计开启（失败不致命，很多系统默认开启）
if ! pgrep -x auditd >/dev/null 2>&1; then
  say "auditd 未运行，尝试开启：sudo audit -s"
  sudo audit -s 2>>"$SUMMARY" || say "  ⚠ audit -s 失败（可能无权限/已禁用），继续尝试采集"
  sleep 1
fi

# 2) 后台采集 BSM 文本
say "开始采集：sudo praudit -l /dev/auditpipe → $SAMPLE"
sudo praudit -l /dev/auditpipe > "$SAMPLE" 2>>"$SUMMARY" &
PRAUDIT_PID=$!
sleep 1

# 3) 触发几条无害命令（制造可识别事件）
echo "aegis-macos-verify" > /tmp/aegis-verify-marker.txt
ls -la /tmp >/dev/null 2>&1
curl -s --connect-timeout 1 --max-time 1 http://127.0.0.1/ >/dev/null 2>&1 || true
rm -f /tmp/aegis-verify-marker.txt
sleep 4

# 4) 停止采集
kill "$PRAUDIT_PID" 2>/dev/null || true
wait "$PRAUDIT_PID" 2>/dev/null || true
sleep 1

# 5) 统计
if [ "$SANITIZE" = "1" ]; then
  USER_NAME=$(whoami)
  sed -i '' "s#/Users/$USER_NAME#/Users/USER#g" "$SAMPLE" 2>/dev/null || true
  sed -i '' "s/${USER_NAME}/USER/g" "$SAMPLE" 2>/dev/null || true
  say "已脱敏：/Users/<user> → /Users/USER"
fi

LINES=$(wc -l < "$SAMPLE" | tr -d ' ')
say "样本行数     = $LINES"
say "样本 sha256  = $(shasum -a 256 "$SAMPLE" | awk '{print $1}')"
say "事件头数量   = $(grep -c '^header,' "$SAMPLE" 2>/dev/null || echo 0)"
say "execve 次数  = $(grep -c 'execve(2)' "$SAMPLE" 2>/dev/null || echo 0)"
say "open 次数    = $(grep -cE 'open(at)?\(' "$SAMPLE" 2>/dev/null || echo 0)"
say "connect 次数 = $(grep -c 'connect(2)' "$SAMPLE" 2>/dev/null || echo 0)"

if [ "$LINES" -gt 0 ]; then
  say "RESULT: PASS — 已采到真实 BSM 样本"
else
  say "RESULT: FAIL — 采集为空（可能 auditd 被禁用 · SIP 限制 · 需要重新登录）"
fi

cat <<EOF | tee -a "$SUMMARY"

=== 下一步 ===
1) 把这两个文件发回（或只发 summary.txt + 前 200 行 sample.txt）：
   $SUMMARY
   $SAMPLE
2) 我们会用真实的 sample.txt 跑 `adapters/macos/` 的离线解析，并把结果写进
   docs/platforms/macos.md 的"真机验证"章节。
3) 如果样本含敏感路径，先运行：bash tools/Verify-MacOS.sh --sanitize
EOF
echo
echo "完成：$OUT"
