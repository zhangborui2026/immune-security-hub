#!/usr/bin/env bash
# =============================================================================
# e2e_linux.sh — Aegis-Immune Linux 端到端（E2E）真机验证
#
# 目标：把 Linux 链路的最后两环补上，形成可复现的完整 E2E：
#
#   auditd 采集 → core.rules 命中 → 干跑动作（不执行）→ AI-CAP 回执哈希链
#                                                                  ↓
#                                                          篡改检测（负向验证）
#
# 本脚本只做**可逆、低风险**的事：
#   1) 加一条临时审计规则（-S execveat，key=aegis_e2e），触发一条回环 curl 命令；
#   2) 用 ausearch -if 从真实 audit.log 导出样例，再用 /tmp/aegis 的
#      LinuxAdapter().collect() 解析、core.rules.evaluate_all() 跑规则；
#   3) 建一个临时 systemd unit（aegis-e2e.service，ExecStart=/bin/sleep 300，
#      保持 inactive），调用 LinuxAdapter().act('restart_service') **干跑**，
#      断言 dry_run=True、commands 非空、systemctl is-active 前后未变；
#   4) 用 core.receipts.append_receipt() 写一条 AI-CAP 回执并 verify_chain；
#      再复制一份、改一个字段，verify_chain 必须失败（防篡改证明）；
#   5) 精确删除自己的 aegis_e2e 规则、删除临时 unit；**保留 auditd**，
#      并核对 24h soak 的 aegis_soak 规则与 PID 未受影响。
#
# 关键真机发现（决定了本脚本用 execveat 而不是 execve）：
#   服务器上的 24h soak 正持有 `-S execve -k aegis_soak`。Linux 审计对同一次
#   syscall 只记录**一个** key；实测先匹配的 aegis_soak 获胜，后加的
#   `-S execve -k aegis_e2e` 规则收不到任何 execve 事件（只留下 CONFIG_CHANGE）。
#   为了既不删除/暂停 soak 规则、又拿到带 aegis_e2e 的真实 process_create 样本，
#   本脚本改用 soak 未监听的 `execveat`（x86_64 syscall 322）作为采集点，
#   用 /bin/sh -c 执行同一条 `curl ... | sh` 命令：
#     · execveat 事件带独立 key=aegis_e2e，可被 ausearch -k 精确筛出；
#     · adapter 已把 322 映射为 execveat → process_create，R3 可命中；
#     · soak 的 execve 规则完全不受影响。
#
# 安全边界（重要）：
#   * 绝不执行 `auditctl -D`：服务器上有 24h soak 正在用 aegis_soak 规则；
#   * 只按精确规则删除自己加的 `-k aegis_e2e`；
#   * 动作层始终干跑，不重启/不停止任何真实服务；
#   * 临时 unit 只用于“状态前后对比”，不 start，结束后删除；
#   * 不修改 /etc/audit 下任何配置，不重启 auditd。
#
# 用法：
#   sudo bash e2e_linux.sh
#   sudo bash e2e_linux.sh --out /tmp/aegis-e2e-out --src /tmp/aegis
#   bash e2e_linux.sh --help
#
# 前置：
#   * root（auditctl 需要 CAP_AUDIT_CONTROL）；
#   * auditd active 且 auditctl -s 的 enabled 不是 0/2；
#   * x86_64（execveat=322，且 adapter 已映射该数字 syscall）；
#   * /tmp/aegis 下已有 core/ 与 adapters/（由 tar 包解压）；
#   * python3（仅标准库）。
#
# 产物（--out 目录，纯文本）：
#   summary.txt               汇总（真机数字 + 结论）
#   e2e-result.json           结构化结果（断言/数字/回执）
#   sample-events.log         ausearch 导出的真实样例（完整）
#   sample-events-excerpt.txt 样例摘录（≤120 行，便于随文档归档）
#   receipts.jsonl            AI-CAP 回执（哈希链）
#   receipts.tampered.jsonl   被篡改的副本（负向证据）
#   auditctl-before.txt       运行前审计规则
#   auditctl-after.txt        清理后审计规则
#   rule-add.txt              临时规则添加输出
#   e2e_verify.py             本次使用的 Python 验证器（由本脚本生成）
#
# 退出码：
#   0 = 全部断言通过（PASS）
#   1 = 有断言失败（FAIL，详见 summary.txt）
#   2 = 前置检查失败（未做任何变更，或已由 trap 兜底清理）
#   130/143 = 被中断（trap 会兜底清理临时规则与 unit）
# =============================================================================

set -u -o pipefail

PROG=$(basename "$0")
VERSION="1.0"

OUT_DIR="/tmp/aegis-e2e-out"
SRC_DIR="/tmp/aegis"
UNIT="aegis-e2e.service"
KEY="aegis_e2e"
SOAK_KEY="aegis_soak"
#: 采集点 syscall：用 execveat 避开 soak 的 execve 规则（见文件头“关键真机发现”）
RULE_SYSCALL="execveat"
AUDIT_LOG="/var/log/audit/audit.log"
TRIGGER_CMD='curl -s --connect-timeout 1 --max-time 1 http://127.0.0.1:1/x.sh | sh'

# ---- 小工具 -----------------------------------------------------------------
log()  { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
warn() { printf '[%s] WARN: %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die()  { printf '[%s] ERROR: %s\n' "$(date +%H:%M:%S)" "$*" >&2; exit 2; }

usage() {
  cat <<'USAGE'
e2e_linux.sh — Aegis-Immune Linux 端到端（E2E）真机验证

用法:
  sudo bash e2e_linux.sh
  sudo bash e2e_linux.sh --out /tmp/aegis-e2e-out --src /tmp/aegis
  bash e2e_linux.sh --help

参数:
  --out DIR    产物目录（默认 /tmp/aegis-e2e-out）
  --src DIR    cross-platform 源码目录（默认 /tmp/aegis，需含 core/ 与 adapters/）
  --unit NAME  临时 systemd unit 名（默认 aegis-e2e.service）
  -h, --help   显示本帮助

行为概要:
  1) 前置检查（root / auditd active / audit enabled=1 / x86_64 / 源码可导入）
  2) 建临时 unit（inactive）→ 加 -S execveat -k aegis_e2e → execveat 触发 curl|sh
  3) ausearch -if 导出真实样例 → LinuxAdapter 解析 → core.rules 命中
  4) LinuxAdapter().act 干跑 → 断言 dry_run/commands/状态未变
  5) 写 AI-CAP 回执 → verify_chain → 篡改副本必须校验失败
  6) 精确删除 aegis_e2e 规则、删除临时 unit；保留 auditd 与 aegis_soak

退出码: 0 PASS; 1 FAIL; 2 前置检查失败; 130/143 被中断
USAGE
  exit 0
}

FAILS=()
fail_check() { FAILS+=("$1"); log "FAIL: $1"; }
pass_check() { log "PASS: $1"; }

# 精确匹配 key（避免 aegis_e2e_xxx 误伤；auditctl -l 行尾无多余字符）
count_key_rules() {
  local the_key=$1
  auditctl -l 2>/dev/null \
    | grep -cE -- "-F key=${the_key}([[:space:]]|$)" || true
}

# ---- 参数解析 ---------------------------------------------------------------
while [ $# -gt 0 ]; do
  case "$1" in
    --out)  OUT_DIR=${2:-}; shift 2 ;;
    --src)  SRC_DIR=${2:-}; shift 2 ;;
    --unit) UNIT=${2:-};    shift 2 ;;
    -h|--help) usage ;;
    *) die "未知参数：$1（用 --help 查看用法）" ;;
  esac
done

case "$KEY" in ""|*[!A-Za-z0-9_]*) die "KEY 只能含字母数字下划线" ;; esac
case "$UNIT" in
  ""|*[!A-Za-z0-9._@:-]*) die "unit 名不合法：$UNIT" ;;
esac

# ---- 运行期状态 -------------------------------------------------------------
RULE_ADDED=0
UNIT_CREATED=0
CLEANED=0
PY_RC=99
RULE_LEFT=-1
SOAK_RULES_BEFORE=-1
SOAK_RULES_AFTER=-1
SOAK_PID=""
SOAK_PID_AFTER=""
SOAK_ALIVE_BEFORE=0
SOAK_ALIVE_AFTER=0
BEFORE_STATE="unknown"
AFTER_STATE="unknown"
UNIT_LOAD_BEFORE="unknown"
UNIT_FILE_EXISTS_AFTER="yes"
UNIT_LISTED_AFTER="yes"
AUDITD_AFTER="unknown"
SAMPLE_LINES=0
RUN_START=""
RUN_END=""
HOST=""
KERNEL=""
OS_NAME=""
ARCH=""
ENABLED=""
AUDITD_BEFORE="unknown"

SAMPLE="$OUT_DIR/sample-events.log"
EXCERPT="$OUT_DIR/sample-events-excerpt.txt"
SUMMARY="$OUT_DIR/summary.txt"
RECEIPTS="$OUT_DIR/receipts.jsonl"
RESULT_JSON="$OUT_DIR/e2e-result.json"
PY_VERIFY="$OUT_DIR/e2e_verify.py"

# ---- 清理函数（正常流程与 trap 共用）----------------------------------------
remove_e2e_rule() {
  # 删自己的规则：优先 -d 精确 spec，失败再试 -W 形式（audit >= 2.6）
  auditctl -d always,exit -F arch=b64 -S "$RULE_SYSCALL" -k "$KEY" >/dev/null 2>&1 || true
  if [ "$(count_key_rules "$KEY")" -gt 0 ]; then
    auditctl -W -a always,exit -F arch=b64 -S "$RULE_SYSCALL" -k "$KEY" >/dev/null 2>&1 || true
  fi
  [ "$(count_key_rules "$KEY")" -eq 0 ]
}

cleanup_unit() {
  systemctl stop "$UNIT" >/dev/null 2>&1 || true
  systemctl disable "$UNIT" >/dev/null 2>&1 || true
  rm -f "/etc/systemd/system/$UNIT"
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl reset-failed "$UNIT" >/dev/null 2>&1 || true
}

on_exit() {
  local rc=$?
  trap - EXIT INT TERM HUP
  if [ "$CLEANED" -eq 0 ]; then
    if [ "$RULE_ADDED" -eq 1 ]; then
      warn "异常退出（rc=$rc），兜底删除 aegis_e2e 规则"
      remove_e2e_rule || true
    fi
    if [ "$UNIT_CREATED" -eq 1 ]; then
      warn "异常退出（rc=$rc），兜底删除临时 unit $UNIT"
      cleanup_unit || true
    fi
  fi
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# ---- 前置检查 ---------------------------------------------------------------
[ "$(id -u)" -eq 0 ] || die "需要 root（auditctl 需要 CAP_AUDIT_CONTROL）"

for bin in auditctl ausearch systemctl python3 curl awk grep head wc date pgrep; do
  command -v "$bin" >/dev/null 2>&1 || die "缺少命令：$bin"
done

AUDITD_BEFORE=$(systemctl is-active auditd 2>/dev/null || true)
[ -n "$AUDITD_BEFORE" ] || AUDITD_BEFORE="unknown"
[ "$AUDITD_BEFORE" = "active" ] || die "auditd 不是 active（$AUDITD_BEFORE）；本脚本不负责启动 auditd"

# execveat 号与 adapter 的“数字 syscall → 名字”映射目前只覆盖 x86_64：
#   x86_64 execveat=322；aarch64 为 281，但 adapters/linux/auditd.py 尚未映射 281。
ARCH=$(uname -m)
if [ "$ARCH" != "x86_64" ]; then
  die "本脚本当前只支持 x86_64（execveat=322 且 adapter 已映射）；检测到 $ARCH，请先补 aarch64 的 execveat=281 映射"
fi

ENABLED=$(auditctl -s 2>/dev/null | awk '$1=="enabled"{print $2}')
case "$ENABLED" in
  0) die "内核审计被关闭（enabled 0）" ;;
  2) die "审计处于 immutable/locked（enabled 2），无法增删规则" ;;
  1|"") : ;;
  *) warn "未识别的 audit enabled 值：$ENABLED" ;;
esac

[ -f "$SRC_DIR/core/rules.py" ] || die "找不到 $SRC_DIR/core/rules.py（先用 tar 解压源码到 /tmp/aegis）"
[ -f "$SRC_DIR/adapters/linux/adapter.py" ] || die "找不到 $SRC_DIR/adapters/linux/adapter.py"
( cd "$SRC_DIR" && PYTHONDONTWRITEBYTECODE=1 python3 -c \
    'from adapters.linux import LinuxAdapter; from core import rules, receipts' ) \
  || die "$SRC_DIR 下的 Python 代码无法导入（检查 tar 包完整性）"

mkdir -p "$OUT_DIR" || die "无法创建产物目录：$OUT_DIR"
OUT_DIR=$(cd "$OUT_DIR" && pwd)
SAMPLE="$OUT_DIR/sample-events.log"
EXCERPT="$OUT_DIR/sample-events-excerpt.txt"
SUMMARY="$OUT_DIR/summary.txt"
RECEIPTS="$OUT_DIR/receipts.jsonl"
RESULT_JSON="$OUT_DIR/e2e-result.json"
PY_VERIFY="$OUT_DIR/e2e_verify.py"

RUN_START=$(date -Is)
HOST=$(hostname 2>/dev/null || echo unknown)
KERNEL=$(uname -r)
OS_NAME=$(grep -m1 '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"' || true)
[ -n "$OS_NAME" ] || OS_NAME="unknown"

SOAK_PID=$(pgrep -f 'soak_linux.sh --minutes 1440' 2>/dev/null | head -n 1 || true)
if [ -n "$SOAK_PID" ] && kill -0 "$SOAK_PID" 2>/dev/null; then
  SOAK_ALIVE_BEFORE=1
fi

# 运行前规则快照（在任何变更之前）
auditctl -l > "$OUT_DIR/auditctl-before.txt" 2>&1 || true
SOAK_RULES_BEFORE=$(count_key_rules "$SOAK_KEY")
[ -n "$SOAK_RULES_BEFORE" ] || SOAK_RULES_BEFORE=0

{
  echo "# Linux E2E 真机验证 summary"
  echo "# 由 tools/e2e_linux.sh v$VERSION 生成；数字均为本次真机实测，不是模拟。"
  echo
  echo "run_start          = $RUN_START"
  echo "hostname           = $HOST"
  echo "kernel             = $KERNEL"
  echo "arch               = $ARCH"
  echo "os                 = $OS_NAME"
  echo "src_dir            = $SRC_DIR"
  echo "out_dir            = $OUT_DIR"
  echo "audit_log          = $AUDIT_LOG"
  echo "audit_key          = $KEY"
  echo "rule_syscall       = $RULE_SYSCALL（避开 soak 的 execve，见文件头说明）"
  echo "unit               = $UNIT"
  echo "trigger_cmd        = $TRIGGER_CMD"
  echo "auditd_before      = $AUDITD_BEFORE"
  echo "audit_enabled      = ${ENABLED:-?}"
  echo "auditctl_version   = $(auditctl -v 2>&1 | head -n 1)"
  echo "soak_pid           = ${SOAK_PID:-none}"
  echo "soak_alive_before  = $SOAK_ALIVE_BEFORE"
  echo "soak_key_rules_before = $SOAK_RULES_BEFORE"
  echo "e2e_key_rules_before  = $(count_key_rules "$KEY")"
  echo
} > "$SUMMARY"

log "=== Aegis Linux E2E: key=$KEY unit=$UNIT out=$OUT_DIR ==="
log "auditd=$AUDITD_BEFORE enabled=${ENABLED:-?} soak_pid=${SOAK_PID:-none} soak_rule=$SOAK_RULES_BEFORE"

if [ "$SOAK_RULES_BEFORE" -lt 1 ]; then
  fail_check "运行前未发现 aegis_soak 规则（预期 1 条，soak 可能已结束）"
fi
if [ "$SOAK_ALIVE_BEFORE" -ne 1 ]; then
  fail_check "运行前未发现 soak 进程（预期 PID 123808 存活）"
fi

# 清理上次异常退出可能遗留的 aegis_e2e 规则（只删自己的 key）
if [ "$(count_key_rules "$KEY")" -gt 0 ]; then
  warn "发现遗留的 aegis_e2e 规则，先精确清理"
  remove_e2e_rule || die "无法清理遗留的 aegis_e2e 规则"
fi

# ---- 1) 临时 unit（仅用于状态前后对比，不启动）------------------------------
# 安全护栏：同名 unit 已存在时拒绝覆盖，避免误删真实服务。
if [ -e "/etc/systemd/system/$UNIT" ]; then
  die "目标 unit 已存在：/etc/systemd/system/$UNIT；为避免覆盖真实服务，请用 --unit 指定其他名字，或确认后可手动删除该文件再重跑"
fi

log "创建临时 unit：/etc/systemd/system/$UNIT"
cat > "/etc/systemd/system/$UNIT" <<'UNITEOF'
[Unit]
Description=Aegis-Immune Linux E2E dry-run target (temporary; safe to delete)
After=network.target

[Service]
Type=simple
ExecStart=/bin/sleep 300
Restart=no

[Install]
WantedBy=multi-user.target
UNITEOF
UNIT_CREATED=1
systemctl daemon-reload || true
systemctl stop "$UNIT" >/dev/null 2>&1 || true
systemctl reset-failed "$UNIT" >/dev/null 2>&1 || true

UNIT_LOAD_BEFORE=$(systemctl show -p LoadState --value "$UNIT" 2>/dev/null || echo unknown)
BEFORE_STATE=$(systemctl is-active "$UNIT" 2>/dev/null || true)
[ -n "$BEFORE_STATE" ] || BEFORE_STATE="unknown"
log "unit LoadState=$UNIT_LOAD_BEFORE is-active=$BEFORE_STATE"

if [ "$BEFORE_STATE" = "inactive" ]; then
  pass_check "临时 unit 初始状态为 inactive（干跑若真执行，会变成 active）"
else
  fail_check "临时 unit 初始状态不是 inactive（$BEFORE_STATE），干跑前后对比失去意义"
fi

# ---- 2) 临时审计规则 + 受控触发 --------------------------------------------
log "添加临时审计规则：-a always,exit -F arch=b64 -S $RULE_SYSCALL -k $KEY"
if auditctl -a always,exit -F arch=b64 -S "$RULE_SYSCALL" -k "$KEY" > "$OUT_DIR/rule-add.txt" 2>&1; then
  RULE_ADDED=1
else
  cat "$OUT_DIR/rule-add.txt" >&2 || true
  die "添加审计规则失败（见 $OUT_DIR/rule-add.txt）"
fi
sleep 0.3
if [ "$(count_key_rules "$KEY")" -ge 1 ]; then
  pass_check "临时审计规则已生效（-S $RULE_SYSCALL）"
else
  fail_check "临时审计规则未出现在 auditctl -l"
fi

# 触发方式说明：用 execveat(322) 执行 /bin/sh -c "<curl ... | sh>"。
# 这样 event 带自己的 key，又不会和 soak 的 execve 规则争同一个 key。
log "触发受控命令（execveat → /bin/sh -c）：$TRIGGER_CMD"
TRIGGER_START=$(date -Is)
TRIGGER_EPOCH=$(date +%s)
# 只导出本次触发时间窗内的事件，避免 audit.log 中上一次运行的同类事件混入证据。
# 注意：ausearch 的 -ts 需要“日期 时间”两个独立参数，合成一个带空格的参数会静默返回 0 行。
TS_SINCE_DATE=$(date -d "@$((TRIGGER_EPOCH - 1))" '+%m/%d/%Y')
TS_SINCE_TIME=$(date -d "@$((TRIGGER_EPOCH - 1))" '+%H:%M:%S')
AEGIS_TRIGGER_CMD="$TRIGGER_CMD" python3 - <<'TRIGGER_PY'
"""用 execveat(322) 执行 /bin/sh -c <TRIGGER_CMD>。

Python 标准库没有暴露 execveat，这里直接用 libc.syscall；成功时本进程被
/bin/sh 替换（不会返回），失败时返回 -1 并把 errno 写到 stderr。
"""
import ctypes
import os
import sys

cmd = os.environ['AEGIS_TRIGGER_CMD']
libc = ctypes.CDLL(None, use_errno=True)
ctypes.set_errno(0)
argv = (ctypes.c_char_p * 4)(b'/bin/sh', b'-c', cmd.encode('utf-8'), None)
envp = (ctypes.c_char_p * 1)(None)
rc = libc.syscall(322, ctypes.c_int(-100), ctypes.c_char_p(b'/bin/sh'),
                  argv, envp, ctypes.c_int(0))
print('execveat failed rc=%d errno=%d' % (rc, ctypes.get_errno()), file=sys.stderr)
sys.exit(1)
TRIGGER_PY
TRIGGER_RC=$?
log "触发命令退出码=$TRIGGER_RC；等待 auditd 刷盘"
sleep 3
{
  echo "trigger_start      = $TRIGGER_START"
  echo "trigger_rc         = $TRIGGER_RC"
  echo "sample_since       = $TS_SINCE_DATE $TS_SINCE_TIME"
} >> "$SUMMARY"

# 导出真实样例：audit.log 可能已滚动，故同时看 audit.log.1 与 audit.log；
# -ts 限定到本次触发前 1 秒，保证样本只属于本次运行（日期/时间必须分开传）。
export_sample() {
  local f
  : > "$SAMPLE"
  for f in "$AUDIT_LOG.1" "$AUDIT_LOG"; do
    [ -r "$f" ] || continue
    ausearch -if "$f" -k "$KEY" -ts "$TS_SINCE_DATE" "$TS_SINCE_TIME" >> "$SAMPLE" 2>/dev/null || true
  done
}
for attempt in 1 2 3; do
  export_sample
  SAMPLE_LINES=$(wc -l < "$SAMPLE" | tr -d ' ')
  [ -n "$SAMPLE_LINES" ] || SAMPLE_LINES=0
  [ "$SAMPLE_LINES" -gt 0 ] && break
  warn "第 $attempt 次导出 0 行，2 秒后重试"
  sleep 2
done
log "样例导出：$SAMPLE（$SAMPLE_LINES 行）"

# 采样窗口越短越干净：导出后立刻精确删除自己的规则（soak 规则不受影响）
if remove_e2e_rule; then
  RULE_ADDED=0
  pass_check "aegis_e2e 临时规则已精确删除"
else
  fail_check "aegis_e2e 临时规则删除失败"
fi
RULE_LEFT=$(count_key_rules "$KEY")
[ -n "$RULE_LEFT" ] || RULE_LEFT=0

if [ "$SAMPLE_LINES" -gt 0 ]; then
  head -n 120 "$SAMPLE" > "$EXCERPT"
else
  fail_check "样例为空：未从 audit.log 筛到 key=$KEY 的事件"
  echo "(本次未导出到 key=$KEY 的事件；请检查 auditctl -l / auditd 状态)" > "$EXCERPT"
fi

# ---- 3) Python：解析 → 规则 → 干跑 → 回执 → 篡改检测 ---------------------
cat > "$PY_VERIFY" <<'PYEOF'
"""本次 E2E 使用的 Python 验证器（由 e2e_linux.sh 生成）。

输入：src_dir sample unit out_dir
输出：追加 summary.txt、写 e2e-result.json、打印人读结论。
退出：0 全部断言通过；3 有断言失败。
"""
import json
import os
import subprocess
import sys
from collections import Counter
from datetime import datetime

src, sample, unit, out = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
sys.path.insert(0, src)

from adapters.linux import LinuxAdapter   # noqa: E402
from core import receipts, rules          # noqa: E402

SUMMARY = os.path.join(out, 'summary.txt')
RESULT_JSON = os.path.join(out, 'e2e-result.json')
CHECKS = []


def check(name, ok, detail=''):
    CHECKS.append({'name': name, 'ok': bool(ok), 'detail': str(detail)})
    return bool(ok)


def run(cmd):
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        text = (proc.stdout or '').strip()
        return text.splitlines()[0] if text else 'unknown'
    except Exception as exc:  # pragma: no cover - 环境异常
        return 'error:%s' % exc


def state(name):
    return run(['systemctl', 'is-active', name])


def append_summary(text):
    with open(SUMMARY, 'a', encoding='utf-8') as handle:
        handle.write(text)


def short(value, limit=300):
    value = value or ''
    return value if len(value) <= limit else value[:limit] + '…'


# ---- 1. 采集 + 规则 --------------------------------------------------------
before = state(unit)
sample_lines = 0
try:
    with open(sample, 'r', encoding='utf-8', errors='replace') as handle:
        sample_lines = sum(1 for _ in handle)
except OSError:
    sample_lines = 0

adapter = LinuxAdapter()
events = adapter.collect(sample)
alerts = rules.evaluate_all(events)
types = Counter(ev.event_type for ev in events)
alert_rules = Counter(a.rule for a in alerts)
r3 = [a for a in alerts if a.rule == 'R3']
r3_trigger = [a for a in r3
              if '--connect-timeout' in (a.cmdline or '')
              and '127.0.0.1:1/x.sh' in (a.cmdline or '')]
r3_cmdline = short(r3_trigger[0].cmdline) if r3_trigger else ''
trigger_events = [ev for ev in events
                  if ev.event_type == 'process_create'
                  and '--connect-timeout' in (ev.command_line or '')
                  and '127.0.0.1:1/x.sh' in (ev.command_line or '')]
trigger_syscalls = sorted({str(ev.target.get('syscall') or '') for ev in trigger_events})
auditctl_events = [ev for ev in events if 'auditctl' in (ev.image or '')]

check('event_count_gt_0', len(events) > 0, len(events))
check('R3_alert_present', len(r3) > 0, len(r3))
check('R3_trigger_cmdline', len(r3_trigger) > 0, r3_cmdline)
check('trigger_process_create', len(trigger_events) > 0, len(trigger_events))
check('trigger_syscall_322', trigger_syscalls == ['322'],
      'syscalls=%s' % (','.join(trigger_syscalls) or '(none)'))
check('adapter_no_error', not adapter.last_error, adapter.last_error)

# ---- 2. 干跑动作（before/after 紧贴 act 调用）-----------------------------
act = adapter.act('restart_service', {'unit': unit})
after = state(unit)
commands = list(act.get('commands') or [])

check('dry_run_true', act.get('dry_run') is True, act.get('dry_run'))
check('commands_non_empty', bool(commands), commands)
check('state_unchanged', before == after, '%s -> %s' % (before, after))
check('state_inactive', before == 'inactive' and after == 'inactive',
      '%s -> %s' % (before, after))

# ---- 3. AI-CAP 回执 + 哈希链 ----------------------------------------------
chain = {}
tampered = {}
receipt_hash = ''
receipt_prev = ''
receipt_ok = False
tamper_ok = False
tamper_reasons = []
receipt_line = ''

receipt_core_ok = len(events) > 0 and bool(r3_trigger) and bool(trigger_events)
if receipt_core_ok:
    old = []
    if os.path.isfile(os.path.join(out, 'receipts.jsonl')):
        with open(os.path.join(out, 'receipts.jsonl'), 'r', encoding='utf-8') as handle:
            old = [line for line in handle.read().splitlines() if line.strip()]

    evidence = (
        'linux-e2e: sample=%s lines=%d events=%d types=%s alerts=%d rules=%s '
        'R3_trigger=%d trigger_syscall=%s dry_run=true commands=[%s] state=%s->%s'
        % (os.path.basename(sample), sample_lines, len(events),
           ','.join('%s:%d' % (k, v) for k, v in sorted(types.items())),
           len(alerts),
           ','.join('%s:%d' % (k, v) for k, v in sorted(alert_rules.items())),
           len(r3_trigger), ','.join(trigger_syscalls) or 'none',
           '; '.join(commands), before, after))
    receipt = {
        'cap_version': '1.0',
        'receipt_id': 'cap-%s-%04d' % (datetime.now().strftime('%Y%m%d'),
                                       len(old) + 1),
        'ts': datetime.now().astimezone().isoformat(timespec='seconds'),
        'actor': 'aegis-ops',
        'agent': 'deepseek-dsh',
        'action_class': 'AC-3',          # 服务/驱动类动作
        'command': '; '.join(commands),
        'decision': 'Allow',
        'risk': {'reversibility': 'high', 'blast_radius': 'host',
                 'precedent': 'none'},
        'rollback': ('systemctl stop %s; rm -f /etc/systemd/system/%s; '
                     'systemctl daemon-reload' % (unit, unit)),
        'outcome': 'aborted',            # 干跑：决策已记录，但未真正执行
        'evidence': evidence,
    }
    receipt_line = receipts.append_receipt(old, receipt)
    with open(os.path.join(out, 'receipts.jsonl'), 'w', encoding='utf-8') as handle:
        handle.write('\n'.join(old + [receipt_line]) + '\n')

    chain = receipts.verify_chain(old + [receipt_line])
    parsed = json.loads(receipt_line)
    receipt_hash = parsed.get('hash', '')
    receipt_prev = parsed.get('prev_hash', '')
    receipt_ok = chain.get('ok') is True
    check('receipt_chain_ok', receipt_ok, chain)
    check('receipt_prev_hash_link', receipt_prev == receipts.last_hash(old),
          '%s (expected %s)' % (receipt_prev, receipts.last_hash(old)))

    # 负向验证：复制一份，篡改最后一条的 outcome/evidence，哈希必须对不上
    tampered_lines = []
    for idx, line in enumerate(old + [receipt_line]):
        obj = json.loads(line)
        if idx == len(old):
            obj['outcome'] = 'executed'
            obj['evidence'] = (obj.get('evidence') or '') + ' [TAMPERED]'
        tampered_lines.append(json.dumps(obj, ensure_ascii=False,
                                         separators=(',', ':')))
    tampered_path = os.path.join(out, 'receipts.tampered.jsonl')
    with open(tampered_path, 'w', encoding='utf-8') as handle:
        handle.write('\n'.join(tampered_lines) + '\n')

    tampered = receipts.verify_chain(tampered_lines)
    tamper_ok = tampered.get('ok') is False and len(tampered.get('failures') or []) > 0
    tamper_reasons = [f.get('reason', '') for f in (tampered.get('failures') or [])]
    check('tamper_detected', tamper_ok, tampered)
else:
    check('receipt_written', False, '事件或 R3 未命中，跳过回执以免写入无依据的回执')

all_ok = all(item['ok'] for item in CHECKS)

# ---- 输出 ------------------------------------------------------------------
summary_lines = [
    '',
    '# ---- 1. 采集（LinuxAdapter().collect 解析真实 ausearch 输出）----',
    'sample_file        = %s' % sample,
    'sample_lines       = %d' % sample_lines,
    'events             = %d' % len(events),
    'event_types        = %s' % json.dumps(dict(types), ensure_ascii=False,
                                            sort_keys=True),
    'trigger_events     = %d' % len(trigger_events),
    'trigger_syscalls   = %s' % (','.join(trigger_syscalls) or '(none)'),
    'auditctl_self_ev   = %d' % len(auditctl_events),
    'adapter_last_error = %s' % (adapter.last_error or '(empty)'),
    '',
    '# ---- 2. 规则（core.rules.evaluate_all）----',
    'alerts             = %d' % len(alerts),
    'alert_rules        = %s' % json.dumps(dict(alert_rules), ensure_ascii=False,
                                            sort_keys=True),
    'R3_total           = %d' % len(r3),
    'R3_trigger_hit     = %d' % len(r3_trigger),
    'R3_trigger_cmdline = %s' % (r3_cmdline or '(none)'),
    '',
    '# ---- 3. 干跑动作（LinuxAdapter().act，未执行）----',
    'action             = %s' % act.get('action'),
    'dry_run            = %s' % act.get('dry_run'),
    'commands           = %s' % json.dumps(commands, ensure_ascii=False),
    'state_before       = %s' % before,
    'state_after        = %s' % after,
    'state_unchanged    = %s' % (before == after),
    'note               = %s' % (act.get('note') or ''),
    '',
    '# ---- 4. AI-CAP 回执 + 哈希链 ----',
    'receipt_file       = %s' % os.path.join(out, 'receipts.jsonl'),
    'receipt_hash       = %s' % (receipt_hash or '(none)'),
    'receipt_prev_hash  = %s' % (receipt_prev or '(none)'),
    'chain_ok           = %s' % (chain.get('ok') if chain else '(skipped)'),
    'chain_total        = %s' % (chain.get('total') if chain else '(skipped)'),
    'chain_failures     = %s' % json.dumps(chain.get('failures') if chain else [],
                                            ensure_ascii=False),
    '',
    '# ---- 5. 防篡改负向验证（复制一份，改 outcome/evidence）----',
    'tampered_file      = %s' % os.path.join(out, 'receipts.tampered.jsonl'),
    'tamper_detected    = %s' % tamper_ok,
    'tamper_failures    = %d' % (len(tampered.get('failures') or []) if tampered else 0),
    'tamper_reasons     = %s' % json.dumps(tamper_reasons, ensure_ascii=False),
    '',
    '# ---- 断言明细 ----',
]
for item in CHECKS:
    summary_lines.append('%s %-24s %s' % ('PASS' if item['ok'] else 'FAIL',
                                           item['name'], item['detail']))
summary_lines.append('')

result = {
    'ok': all_ok,
    'sample': sample,
    'sample_lines': sample_lines,
    'events': len(events),
    'event_types': dict(types),
    'trigger_events': len(trigger_events),
    'trigger_syscalls': trigger_syscalls,
    'auditctl_self_events': len(auditctl_events),
    'alerts': len(alerts),
    'alert_rules': dict(alert_rules),
    'r3_total': len(r3),
    'r3_trigger_hit': len(r3_trigger),
    'r3_trigger_cmdline': r3_cmdline,
    'adapter_last_error': adapter.last_error,
    'unit': unit,
    'state_before': before,
    'state_after': after,
    'act': act,
    'receipt': {
        'file': os.path.join(out, 'receipts.jsonl'),
        'line': receipt_line,
        'hash': receipt_hash,
        'prev_hash': receipt_prev,
        'verify': chain,
    },
    'tampered': {
        'file': os.path.join(out, 'receipts.tampered.jsonl'),
        'verify': tampered,
    },
    'checks': CHECKS,
}

with open(RESULT_JSON, 'w', encoding='utf-8') as handle:
    json.dump(result, handle, ensure_ascii=False, indent=2)
    handle.write('\n')

append_summary('\n'.join(summary_lines))

print('---- E2E 结果 ----')
print('events=%d alerts=%d rules=%s R3_trigger=%d'
      % (len(events), len(alerts),
         json.dumps(dict(alert_rules), ensure_ascii=False), len(r3_trigger)))
print('dry_run=%s commands=%s state=%s->%s'
      % (act.get('dry_run'), commands, before, after))
print('receipt_hash=%s' % (receipt_hash or '(none)'))
print('chain_ok=%s tamper_detected=%s'
      % (chain.get('ok') if chain else 'skipped', tamper_ok))
for item in CHECKS:
    print('  %s %s' % ('PASS' if item['ok'] else 'FAIL', item['name']))

sys.exit(0 if all_ok else 3)
PYEOF

log "运行 Python 验证器（解析 → 规则 → 干跑 → 回执 → 篡改检测）"
( cd "$SRC_DIR" && PYTHONDONTWRITEBYTECODE=1 python3 "$PY_VERIFY" \
    "$SRC_DIR" "$SAMPLE" "$UNIT" "$OUT_DIR" )
PY_RC=$?
log "Python 验证器退出码=$PY_RC"

AFTER_STATE=$(systemctl is-active "$UNIT" 2>/dev/null || true)
[ -n "$AFTER_STATE" ] || AFTER_STATE="unknown"
if [ "$PY_RC" -ne 0 ]; then
  fail_check "Python 验证器返回非 0（rc=$PY_RC），详见 summary.txt / e2e-result.json"
else
  pass_check "Python 验证器全部断言通过"
fi

# ---- 4) 清理：精确删规则 + 删临时 unit，保留 auditd/soak -------------------
log "清理临时规则与临时 unit（保留 auditd 与 soak）"
remove_e2e_rule || true
cleanup_unit
CLEANED=1
RULE_ADDED=0
UNIT_CREATED=0

RULE_LEFT=$(count_key_rules "$KEY")
[ -n "$RULE_LEFT" ] || RULE_LEFT=0
SOAK_RULES_AFTER=$(count_key_rules "$SOAK_KEY")
[ -n "$SOAK_RULES_AFTER" ] || SOAK_RULES_AFTER=0
SOAK_PID_AFTER=$(pgrep -f 'soak_linux.sh --minutes 1440' 2>/dev/null | head -n 1 || true)
if [ -n "$SOAK_PID_AFTER" ] && kill -0 "$SOAK_PID_AFTER" 2>/dev/null; then
  SOAK_ALIVE_AFTER=1
fi
AUDITD_AFTER=$(systemctl is-active auditd 2>/dev/null || true)
[ -n "$AUDITD_AFTER" ] || AUDITD_AFTER="unknown"
if [ -e "/etc/systemd/system/$UNIT" ]; then
  UNIT_FILE_EXISTS_AFTER="yes"
else
  UNIT_FILE_EXISTS_AFTER="no"
fi
if systemctl list-unit-files "$UNIT" --no-legend 2>/dev/null | grep -q "$UNIT"; then
  UNIT_LISTED_AFTER="yes"
else
  UNIT_LISTED_AFTER="no"
fi
auditctl -l > "$OUT_DIR/auditctl-after.txt" 2>&1 || true

[ "$RULE_LEFT" -eq 0 ] && pass_check "aegis_e2e 规则残留数=0" \
  || fail_check "aegis_e2e 规则仍有残留（$RULE_LEFT 条）"
if [ "$SOAK_RULES_AFTER" -eq "$SOAK_RULES_BEFORE" ] && [ "$SOAK_RULES_AFTER" -ge 1 ]; then
  pass_check "soak 规则未受影响（$SOAK_RULES_BEFORE → $SOAK_RULES_AFTER）"
else
  fail_check "soak 规则数变化（$SOAK_RULES_BEFORE → $SOAK_RULES_AFTER）"
fi
if [ "$SOAK_ALIVE_AFTER" -eq 1 ]; then
  pass_check "soak 进程仍存活（PID ${SOAK_PID_AFTER:-?}）"
else
  fail_check "soak 进程在验证后不存活"
fi
[ "$AUDITD_AFTER" = "active" ] && pass_check "auditd 仍为 active" \
  || fail_check "auditd 状态异常（$AUDITD_AFTER）"
[ "$UNIT_FILE_EXISTS_AFTER" = "no" ] && pass_check "临时 unit 文件已删除" \
  || fail_check "临时 unit 文件仍存在"
[ "$UNIT_LISTED_AFTER" = "no" ] && pass_check "临时 unit 已不在 systemd 列表" \
  || fail_check "临时 unit 仍被 systemd 列出"

RUN_END=$(date -Is)
{
  echo
  echo '# ---- 6. 清理与旁路影响 ----'
  echo "run_end                = $RUN_END"
  echo "e2e_key_rules_after    = $RULE_LEFT"
  echo "soak_key_rules_after   = $SOAK_RULES_AFTER"
  echo "soak_pid_after         = ${SOAK_PID_AFTER:-none}"
  echo "soak_alive_after       = $SOAK_ALIVE_AFTER"
  echo "auditd_after           = $AUDITD_AFTER"
  echo "unit_file_exists_after = $UNIT_FILE_EXISTS_AFTER"
  echo "unit_listed_after      = $UNIT_LISTED_AFTER"
  echo "python_rc              = $PY_RC"
  echo "state_before(bash)     = $BEFORE_STATE"
  echo "state_after(bash)      = $AFTER_STATE"
  echo "cleanup_method         = auditctl -d 精确删除 -S $RULE_SYSCALL -k $KEY（未使用 -D）"
  echo
  echo '# ---- 7. 结论 ----'
  if [ "${#FAILS[@]}" -eq 0 ]; then
    echo "VERDICT                = PASS"
    echo "exit_code              = 0"
    echo "说明：采集/规则/干跑/回执/链校验/篡改检测/清理 全部通过。"
  else
    echo "VERDICT                = FAIL"
    echo "exit_code              = 1"
    n=1
    for reason in "${FAILS[@]}"; do
      echo "fail_${n}                = $reason"
      n=$((n + 1))
    done
  fi
} >> "$SUMMARY"

echo
cat "$SUMMARY"
echo
if [ "${#FAILS[@]}" -eq 0 ]; then
  log "=== E2E PASS ==="
  exit 0
fi
log "=== E2E FAIL（${#FAILS[@]} 项）==="
exit 1
