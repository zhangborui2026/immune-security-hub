#!/usr/bin/env bash
# =============================================================================
# soak_linux.sh — auditd 采集压测（soak test）
#
# 目的：用可复现的方式回答两个问题——
#   1) 在持续负载下，auditd 采集链路会不会丢事件（lost/backlog 是否上涨）；
#   2) 持续采集对系统（CPU/内存）的代价是多少，日志体量增长多快。
#
# 做法：临时加审计规则 → 用安全无害的本地命令持续触发（echo / ls / 回环 curl）
#       → 每 30 秒采样一次指标 → 输出 CSV + 汇总 → 结束时清理规则、保留 auditd。
#
# 用法：
#   sudo bash soak_linux.sh --minutes 10 --out /tmp/soak-out
#   sudo bash soak_linux.sh --minutes 10 --out /tmp/soak-out --rules connect
#   sudo bash soak_linux.sh --minutes 10 --out /tmp/soak-out --rules both
#   bash soak_linux.sh --help
#
# 参数：
#   --minutes N        压测时长（分钟，默认 10）
#   --out DIR          产物目录（默认 ./soak-out，不存在会创建）
#   --rules WHICH      execve | connect | both（默认 execve）
#   --interval SEC     采样间隔秒（默认 30）
#   --drive-sleep SEC  每轮触发之间的间隔秒（默认 0.1）
#   --key KEY          审计 key（默认 aegis_soak）
#   --no-cleanup       结束时保留规则（仅排障用；默认清理并保留 auditd）
#   -h, --help         显示帮助
#
# 产物（都在 --out 目录，全部为纯文本）：
#   env.txt             运行环境快照（OS/内核/CPU/内存/auditd 配置）
#   auditctl-before.txt 运行前的审计规则
#   rules-added.txt     本次添加/删除的规则与结果
#   soak.csv            每 30 秒采样（核心证据）
#   summary.txt         汇总指标（事件速率/lost/日志增长/CPU/内存/清理结果）
#   sample-events.txt   带 key 的事件片段（≤60 行；不导出整份 audit.log）
#   auditctl-after.txt  清理结果与核对
#
# 设计/踩坑要点：
#   * ausearch 在非交互式 shell 必须带 `-if /var/log/audit/audit.log`，
#     否则它会去读 stdin，返回 0 行（项目此前已踩过这个坑）。
#   * auditd.conf 默认 max_log_file_action=ROTATE 时日志会滚动；本脚本按滚动点
#     用 audit.log.1 做累计补偿，保证事件数/字节数不因滚动而"归零"。
#   * 采样只用只读手段（/proc/stat、/proc/meminfo、/proc/<auditd>/stat、wc、ausearch），
#     不改 /etc 下任何配置，不安装软件，不重启 auditd。
#   * 清理策略：运行前规则为空 → `auditctl -D`（恢复空规则集）；
#     运行前已有规则 → 只 `auditctl -d` 删除本次添加的规则，避免误删他人规则。
#   * 本脚本本身也是"被审计对象"：采样命令（ausearch/wc/awk/date/sleep）同样产生
#     execve 事件，因此实测事件数 = 驱动器事件 + 采样器自身开销 + 系统其它活动。
# =============================================================================

set -u -o pipefail

PROG=$(basename "$0")
VERSION="1.0"

# ---- 默认参数 ---------------------------------------------------------------
MINUTES=10
OUT_DIR=""
RULES="execve"
SAMPLE_INTERVAL=30
DRIVE_SLEEP=0.1
KEY="aegis_soak"
DO_CLEANUP=1

AUDIT_LOG="/var/log/audit/audit.log"
AUDIT_DIR="/var/log/audit"
AUDITD_CONF="/etc/audit/auditd.conf"
PIDFILE="/var/run/auditd.pid"

# ---- 运行期状态 -------------------------------------------------------------
DURATION=0
START_EPOCH=0
CSV=""
ADDED_RULES=()
BEFORE_RULE_LINES=0
CLEANED=0
RULES_ACTIVE=0
RESIDUAL_KEY=0
AUDITD_STATE_END="unknown"
AUDITD_PID=""
DRIVE_ITERS=0
CMDS_PER_ITER=4

PREV_LOG_BYTES=0
PREV_KEY_EVENTS=0
PREV_KEY_LINES=0
PREV_CPU_TOTAL=0
PREV_CPU_IDLE=0
PREV_AUDITD_TICKS=0
CUM_BYTES=0
CUM_EVENTS=0
CUM_LINES=0
ROTATIONS=0

DRIVE_PID=""
SAMPLER_PID=""

# ---- 小工具 -----------------------------------------------------------------
log()  { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
warn() { printf '[%s] WARN: %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die()  { printf '[%s] ERROR: %s\n' "$(date +%H:%M:%S)" "$*" >&2; exit 2; }

usage() {
  cat <<'USAGE'
soak_linux.sh — auditd 采集压测（soak test）

用法:
  sudo bash soak_linux.sh --minutes 10 --out /tmp/soak-out
  sudo bash soak_linux.sh --minutes 10 --out /tmp/soak-out --rules connect|both
  bash soak_linux.sh --help

参数:
  --minutes N        压测时长（分钟，默认 10）
  --out DIR          产物目录（默认 ./soak-out，不存在会创建）
  --rules WHICH      execve | connect | both（默认 execve）
  --interval SEC     采样间隔秒（默认 30）
  --drive-sleep SEC  每轮触发之间的间隔秒（默认 0.1）
  --key KEY          审计 key（默认 aegis_soak）
  --no-cleanup       结束时保留规则（仅排障用）
  -h, --help         显示本帮助

行为概要:
  1) 前置检查（root / auditd active / audit enabled != 0,2）
  2) 采集环境快照 env.txt，记录运行前规则 auditctl-before.txt
  3) 添加临时规则（-k aegis_soak），预热并验证确实有事件落盘
  4) 驱动器持续触发 echo / ls / 回环 curl；采样器每 interval 秒写一行 soak.csv
  5) 结束时（默认）清理规则：运行前无规则用 auditctl -D，否则只删本次规则；
     保留 auditd 运行，并核对 auditctl -l 无残留
  6) 生成 summary.txt / sample-events.txt / auditctl-after.txt

退出码: 0 成功; 2 前置检查或执行失败; 130/143 被中断
USAGE
  exit 0
}

# 百分比（毫百分比 → "12.3"）
fmt_pct() {
  local mp=$1
  [ "$mp" -lt 0 ] && mp=0
  printf '%d.%d' $((mp / 1000)) $(((mp % 1000) / 100))
}

# ausearch 统计当前文件里带 key 的记录：输出 "总行数 SYSCALL数"
# SYSCALL 记录数 == 事件数（execve/connect 规则下每条事件恰好 1 条 SYSCALL）
key_stats() {
  local f=$1
  ausearch -if "$f" -k "$KEY" 2>/dev/null \
    | awk '/^type=SYSCALL/{s++} END{printf "%d %d\n", NR + 0, s + 0}'
}

# 从 /proc 读取一组瞬时值：cpu_total cpu_idle auditd_ticks mem_avail_kb mem_total_kb load1 auditd_rss_kb
read_gauges() {
  local pstat="/proc/${AUDITD_PID}/stat"
  local files=(/proc/stat /proc/meminfo /proc/loadavg)
  [ -r "$pstat" ] && files+=("$pstat")
  awk -v pstat="$pstat" '
    FILENAME == "/proc/stat" && $1 == "cpu" {
      total = 0
      for (i = 2; i <= 9; i++) total += $i
      idle = $5 + $6            # idle + iowait
      next
    }
    FILENAME == "/proc/meminfo" && $1 == "MemTotal:"     { mtot   = $2 }
    FILENAME == "/proc/meminfo" && $1 == "MemAvailable:" { mavail = $2 }
    FILENAME == "/proc/loadavg" { la1 = $1 }
    FILENAME == pstat           { ut = $14; st = $15; rss = $24 }
    END {
      printf "%d %d %d %d %d %s %d\n",
             total, idle, ut + st, mavail, mtot,
             (la1 == "" ? "0.00" : la1), rss * 4
    }
  ' "${files[@]}" 2>/dev/null
}

# ---- 参数解析 ---------------------------------------------------------------
while [ $# -gt 0 ]; do
  case "$1" in
    --minutes)       MINUTES=${2:-}; shift 2 ;;
    --out)           OUT_DIR=${2:-}; shift 2 ;;
    --rules)         RULES=${2:-}; shift 2 ;;
    --interval)      SAMPLE_INTERVAL=${2:-}; shift 2 ;;
    --drive-sleep)   DRIVE_SLEEP=${2:-}; shift 2 ;;
    --key)           KEY=${2:-}; shift 2 ;;
    --no-cleanup)    DO_CLEANUP=0; shift ;;
    -h|--help)       usage ;;
    *) die "未知参数：$1（用 --help 查看用法）" ;;
  esac
done

[[ "$MINUTES" =~ ^[0-9]+$ ]] && [ "$MINUTES" -ge 1 ] || die "--minutes 需要正整数（收到 '$MINUTES'）"
[[ "$SAMPLE_INTERVAL" =~ ^[0-9]+$ ]] && [ "$SAMPLE_INTERVAL" -ge 1 ] || die "--interval 需要正整数"
case "$RULES" in execve|connect|both) ;; *) die "--rules 只能是 execve / connect / both" ;; esac
case "$KEY" in ""|*[!A-Za-z0-9_]*) die "--key 只能是字母数字下划线" ;; esac
[ -n "$OUT_DIR" ] || OUT_DIR="./soak-out"

DURATION=$((MINUTES * 60))

# ---- 前置检查 ---------------------------------------------------------------
[ "$(id -u)" -eq 0 ] || die "需要 root（auditctl 需要 CAP_AUDIT_CONTROL）"

for bin in auditctl ausearch systemctl awk wc date stat; do
  command -v "$bin" >/dev/null 2>&1 || die "缺少命令：$bin"
done

if ! systemctl is-active --quiet auditd 2>/dev/null; then
  die "auditd 未运行（systemctl is-active auditd != active）。本脚本不负责启动/重启 auditd，请先处理好再跑压测。"
fi

AUDIT_ENABLED=$(auditctl -s 2>/dev/null | awk '$1=="enabled"{print $2}')
case "$AUDIT_ENABLED" in
  0) die "内核审计被关闭（auditctl -s: enabled 0），无法采集。" ;;
  2) die "审计处于 immutable/locked 模式（enabled 2），无法增删规则。" ;;
  1|"") : ;;
  *) warn "未识别的 audit enabled 值：$AUDIT_ENABLED" ;;
esac

AUDITD_PID=$(cat "$PIDFILE" 2>/dev/null || pgrep -x auditd | head -1 || true)
[ -n "$AUDITD_PID" ] || warn "取不到 auditd pid，auditd 自身 CPU/RSS 指标将记为 0"

if [ -r "$PIDFILE" ] && [ -n "$AUDITD_PID" ] && [ "$(cat "$PIDFILE" 2>/dev/null)" != "$AUDITD_PID" ]; then
  AUDITD_PID=$(cat "$PIDFILE")
fi

mkdir -p "$OUT_DIR" || die "无法创建产物目录：$OUT_DIR"
OUT_DIR=$(cd "$OUT_DIR" && pwd)
CSV="$OUT_DIR/soak.csv"

# 触发用的二进制定位（echo/ls 通常是 coreutils 的真二进制，能产生 execve）
ECHO_BIN=/bin/echo; [ -x "$ECHO_BIN" ] || ECHO_BIN=$(command -v echo || true)
LS_BIN=/bin/ls;     [ -x "$LS_BIN" ]   || LS_BIN=$(command -v ls || true)
CURL_BIN=$(command -v curl || true)
[ -x "$ECHO_BIN" ] || die "找不到可执行的 echo"
[ -x "$LS_BIN" ]   || die "找不到可执行的 ls"
CMDS_PER_ITER=3   # echo + ls + sleep
[ -n "$CURL_BIN" ] && CMDS_PER_ITER=4   # 再加 curl

RUN_START=$(date -Is)

# ---- 环境快照 ---------------------------------------------------------------
capture_env() {
  local f="$OUT_DIR/env.txt"
  local os_name
  os_name=$(grep -m1 '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"')
  [ -n "$os_name" ] || os_name="unknown"
  {
    echo "# auditd soak environment snapshot"
    echo "script            = $PROG v$VERSION"
    echo "run_start         = $RUN_START"
    echo "hostname          = $(hostname)"
    echo "kernel            = $(uname -r)"
    echo "kernel_full       = $(uname -a)"
    echo "machine           = $(uname -m)"
    echo "os                = $os_name"
    echo "bash              = $BASH_VERSION"
    echo "python3           = $(python3 --version 2>&1 || echo n/a)"
    echo "nproc             = $(nproc 2>/dev/null || echo n/a)"
    echo "cpu_model         = $(awk -F': *' '/model name/{print $2; exit}' /proc/cpuinfo)"
    echo "cpu_mhz           = $(awk -F': *' '/cpu MHz/{printf "%.0f", $2; exit}' /proc/cpuinfo)"
    echo "mem_total_kb      = $(awk '/^MemTotal:/{print $2}' /proc/meminfo)"
    echo "mem_available_kb  = $(awk '/^MemAvailable:/{print $2}' /proc/meminfo)"
    echo "loadavg           = $(cat /proc/loadavg)"
    echo "uptime_s          = $(awk '{printf "%.0f", $1}' /proc/uptime)"
    echo "auditd_active     = $(systemctl is-active auditd 2>&1)"
    echo "auditd_pid        = $AUDITD_PID"
    echo "audit_enabled     = $AUDIT_ENABLED"
    echo "auditctl_version  = $(auditctl -v 2>&1 | head -1)"
    echo
    echo "# auditctl -s（运行前）"
    auditctl -s 2>&1
    echo
    echo "# auditctl -l（运行前）"
    auditctl -l 2>&1
    echo
    echo "# /etc/audit/auditd.conf（去注释）"
    grep -vE '^[[:space:]]*#|^[[:space:]]*$' "$AUDITD_CONF" 2>/dev/null || echo "(读取失败)"
    echo
    echo "# 日志文件"
    ls -l "$AUDIT_LOG" 2>&1
    echo
    echo "# 磁盘"
    df -h "$AUDIT_DIR" 2>&1
    echo
    echo "# 本次参数"
    echo "minutes_arg       = $MINUTES"
    echo "duration_s        = $DURATION"
    echo "rules             = $RULES"
    echo "sample_interval_s = $SAMPLE_INTERVAL"
    echo "drive_sleep_s     = $DRIVE_SLEEP"
    echo "audit_key         = $KEY"
    echo "out_dir           = $OUT_DIR"
    echo
    echo "# 说明"
    echo "本文件在添加任何审计规则之前采集，因此不含本次压测产生的记录。"
  } > "$f" 2>&1
}

# ---- 规则管理 ---------------------------------------------------------------
remove_stale_rules() {
  local line spec n=0
  if auditctl -l 2>/dev/null | grep -q -- "-F key=$KEY"; then
    warn "发现上次遗留的 key=$KEY 规则，先清理"
    echo "# 清理遗留规则（key=$KEY）" >> "$OUT_DIR/rules-added.txt"
    while IFS= read -r line; do
      case "$line" in
        -a\ *) spec=${line#-a } ;;
        *) continue ;;
      esac
      # shellcheck disable=SC2086
      if auditctl -d $spec 2>>"$OUT_DIR/rules-added.txt"; then
        n=$((n + 1))
      fi
      echo "DELETE-STALE $spec" >> "$OUT_DIR/rules-added.txt"
    done < <(auditctl -l 2>/dev/null | grep -- "-F key=$KEY")
    log "已清理 $n 条遗留规则"
  fi
}

add_rule() {
  local spec=$1 rc=0
  # shellcheck disable=SC2086
  if auditctl -a $spec 2>>"$OUT_DIR/rules-added.txt"; then
    ADDED_RULES+=("$spec")
    echo "ADD  ok   auditctl -a $spec" >> "$OUT_DIR/rules-added.txt"
  else
    rc=$?
    echo "ADD  FAIL auditctl -a $spec (rc=$rc)" >> "$OUT_DIR/rules-added.txt"
    return 1
  fi
  return 0
}

setup_rules() {
  echo "# 添加时间 $(date -Is)" > "$OUT_DIR/rules-added.txt"
  case "$RULES" in
    execve)  add_rule "always,exit -F arch=b64 -S execve -k $KEY" || return 1 ;;
    connect) add_rule "always,exit -F arch=b64 -S connect -k $KEY" || return 1 ;;
    both)
      add_rule "always,exit -F arch=b64 -S execve -k $KEY"  || return 1
      add_rule "always,exit -F arch=b64 -S connect -k $KEY" || return 1
      ;;
  esac
  echo "# 当前规则：" >> "$OUT_DIR/rules-added.txt"
  auditctl -l >> "$OUT_DIR/rules-added.txt" 2>&1
  return 0
}

cleanup_rules() {
  local rc=0 spec
  {
    echo "# 清理时间 $(date -Is)"
    if [ "$BEFORE_RULE_LINES" -eq 0 ]; then
      echo "# 运行前没有其他审计规则 → 用 auditctl -D 恢复空规则集（保留 auditd）"
      auditctl -D 2>&1 || rc=1
    else
      echo "# 运行前已有 $BEFORE_RULE_LINES 条规则 → 只删除本次添加的规则，避免误删"
      local drc
      for spec in "${ADDED_RULES[@]}"; do
        # shellcheck disable=SC2086
        auditctl -d $spec 2>&1
        drc=$?
        [ "$drc" -ne 0 ] && rc=1
        echo "DELETE $spec (rc=$drc)"
      done
    fi
    echo "# auditctl -l（清理后）"
    auditctl -l 2>&1
    echo "# auditctl -s（清理后）"
    auditctl -s 2>&1
    echo "# systemctl is-active auditd: $(systemctl is-active auditd 2>&1)"
  } > "$OUT_DIR/auditctl-after.txt" 2>&1

  RESIDUAL_KEY=$(auditctl -l 2>/dev/null | grep -c -- "-F key=$KEY" || true)
  [ -n "$RESIDUAL_KEY" ] || RESIDUAL_KEY=0
  AUDITD_STATE_END=$(systemctl is-active auditd 2>/dev/null || echo unknown)
  echo "CLEANUP rc=$rc residual_key_rules=$RESIDUAL_KEY auditd=$AUDITD_STATE_END" >> "$OUT_DIR/rules-added.txt"
}

on_exit() {
  local rc=$?
  touch "$OUT_DIR/.stop" 2>/dev/null || true
  [ -n "$DRIVE_PID" ]   && kill -TERM "$DRIVE_PID"   2>/dev/null
  [ -n "$SAMPLER_PID" ] && kill -TERM "$SAMPLER_PID" 2>/dev/null
  if [ "$CLEANED" -eq 0 ] && [ "$RULES_ACTIVE" -eq 1 ]; then
    echo "# 异常退出（rc=$rc），执行兜底规则清理 $(date -Is)" >&2
    cleanup_rules || true
    CLEANED=1
  fi
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# ---- 采样 -------------------------------------------------------------------
write_csv_header() {
  echo "sample,elapsed_s,timestamp,auditd_state,audit_enabled,rotations,log_lines,log_bytes,key_lines,key_events,key_events_cum,key_lines_cum,events_interval,lines_interval,bytes_interval,log_bytes_cum,lost,backlog,backlog_limit,sys_cpu_pct,auditd_cpu_pct,auditd_rss_kb,mem_avail_kb,mem_total_kb,load1,drive_iters" > "$CSV"
}

do_sample() {
  local idx=$1 elapsed=$2
  local ts auditd_state enabled lost backlog blimit
  local log_lines log_bytes key_lines key_events
  local cpu_total cpu_idle auditd_ticks mem_avail mem_total load1 auditd_rss
  local bytes_interval events_interval lines_interval
  local dt didle dt_a busy_mp ad_mp sys_pct ad_pct
  local iters=0

  ts=$(date -Is)
  auditd_state=$(systemctl is-active auditd 2>/dev/null || true)
  [ -n "$auditd_state" ] || auditd_state="unknown"

  enabled="?"; lost="?"; backlog="?"; blimit="?"
  local s k v rest
  s=$(auditctl -s 2>/dev/null)
  while read -r k v rest; do
    case "$k" in
      enabled)        enabled=$v ;;
      lost)           lost=$v ;;
      backlog)        backlog=$v ;;
      backlog_limit)  blimit=$v ;;
    esac
  done <<< "$s"

  read -r log_lines log_bytes <<< "$(wc -lc < "$AUDIT_LOG" 2>/dev/null || echo '0 0')"
  read -r key_lines key_events <<< "$(key_stats "$AUDIT_LOG")"
  : "${log_lines:=0}" "${log_bytes:=0}" "${key_lines:=0}" "${key_events:=0}"

  # 日志滚动补偿：本次轮到上次采样之间若发生 ROTATE，
  # 用 audit.log.1（= 滚动前的完整 audit.log）补齐缺口。
  if [ "$log_bytes" -lt "$PREV_LOG_BYTES" ] || [ "$key_events" -lt "$PREV_KEY_EVENTS" ]; then
    ROTATIONS=$((ROTATIONS + 1))
    local rot="$AUDIT_DIR/audit.log.1"
    local rot_lines=0 rot_bytes=0 rot_key_lines=0 rot_key_events=0
    if [ -r "$rot" ]; then
      read -r rot_lines rot_bytes <<< "$(wc -lc < "$rot" 2>/dev/null || echo '0 0')"
      read -r rot_key_lines rot_key_events <<< "$(key_stats "$rot")"
    fi
    local gap_bytes=$((rot_bytes - PREV_LOG_BYTES));       [ "$gap_bytes" -lt 0 ]  && gap_bytes=0
    local gap_events=$((rot_key_events - PREV_KEY_EVENTS)); [ "$gap_events" -lt 0 ] && gap_events=0
    local gap_lines=$((rot_key_lines - PREV_KEY_LINES));    [ "$gap_lines" -lt 0 ]  && gap_lines=0
    bytes_interval=$((gap_bytes + log_bytes))
    events_interval=$((gap_events + key_events))
    lines_interval=$((gap_lines + key_lines))
    log "检测到日志滚动（第 $ROTATIONS 次）：audit.log.1=${rot_bytes}B，补偿事件 ${gap_events} 条"
  else
    bytes_interval=$((log_bytes - PREV_LOG_BYTES))
    events_interval=$((key_events - PREV_KEY_EVENTS))
    lines_interval=$((key_lines - PREV_KEY_LINES))
  fi

  CUM_BYTES=$((CUM_BYTES + bytes_interval))
  CUM_EVENTS=$((CUM_EVENTS + events_interval))
  CUM_LINES=$((CUM_LINES + lines_interval))

  read -r cpu_total cpu_idle auditd_ticks mem_avail mem_total load1 auditd_rss <<< "$(read_gauges)"
  : "${cpu_total:=0}" "${cpu_idle:=0}" "${auditd_ticks:=0}"
  : "${mem_avail:=0}" "${mem_total:=0}" "${load1:=0.00}" "${auditd_rss:=0}"

  dt=$((cpu_total - PREV_CPU_TOTAL))
  didle=$((cpu_idle - PREV_CPU_IDLE))
  dt_a=$((auditd_ticks - PREV_AUDITD_TICKS))
  busy_mp=0; ad_mp=0
  if [ "$dt" -gt 0 ]; then
    busy_mp=$(((dt - didle) * 100000 / dt))
    ad_mp=$((dt_a * 100000 / dt))
  fi
  [ "$busy_mp" -lt 0 ] && busy_mp=0
  [ "$ad_mp" -lt 0 ] && ad_mp=0
  # 第 0 个样本的窗口只有几百毫秒（基准→首采），不足以代表稳态 CPU，标记 n/a
  if [ "$idx" -eq 0 ] || [ "$dt" -lt 20 ]; then
    sys_pct="n/a"; ad_pct="n/a"
  else
    sys_pct=$(fmt_pct "$busy_mp")
    ad_pct=$(fmt_pct "$ad_mp")
  fi

  if [ -r "$OUT_DIR/.drive_count" ]; then
    read -r iters < "$OUT_DIR/.drive_count" || iters=$DRIVE_ITERS
  fi
  [ -n "$iters" ] || iters=$DRIVE_ITERS
  DRIVE_ITERS=$iters

  printf '%d,%d,%s,%s,%s,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%s,%s,%s,%s,%s,%d,%d,%d,%s,%d\n' \
    "$idx" "$elapsed" "$ts" "$auditd_state" "$enabled" "$ROTATIONS" \
    "$log_lines" "$log_bytes" "$key_lines" "$key_events" \
    "$CUM_EVENTS" "$CUM_LINES" "$events_interval" "$lines_interval" "$bytes_interval" "$CUM_BYTES" \
    "$lost" "$backlog" "$blimit" "$sys_pct" "$ad_pct" \
    "$auditd_rss" "$mem_avail" "$mem_total" "$load1" "$iters" >> "$CSV"

  log "样本 #$idx t=${elapsed}s 事件+${events_interval}(累计 ${CUM_EVENTS}) 日志+${bytes_interval}B(累计 ${CUM_BYTES}) 滚动 ${ROTATIONS} lost=${lost} backlog=${backlog} cpu=${sys_pct}% auditd_cpu=${ad_pct}% 可用内存=${mem_avail}kB"

  PREV_LOG_BYTES=$log_bytes
  PREV_KEY_EVENTS=$key_events
  PREV_KEY_LINES=$key_lines
  PREV_CPU_TOTAL=$cpu_total
  PREV_CPU_IDLE=$cpu_idle
  PREV_AUDITD_TICKS=$auditd_ticks
}

sampler() {
  local i=0 elapsed=0 next wait_s
  write_csv_header
  while :; do
    elapsed=$(( $(date +%s) - START_EPOCH ))
    if [ "$elapsed" -ge "$DURATION" ]; then
      # 先停驱动器，等 INCREMENTAL_ASYNC 把缓冲区刷盘，再取最后一个"结算样本"
      : > "$OUT_DIR/.stop"
      sleep 2
      do_sample "$i" "$DURATION"
      break
    fi
    do_sample "$i" "$elapsed"
    i=$((i + 1))
    next=$(( (elapsed / SAMPLE_INTERVAL + 1) * SAMPLE_INTERVAL ))
    [ "$next" -gt "$DURATION" ] && next=$DURATION
    wait_s=$(( next - ( $(date +%s) - START_EPOCH ) ))
    [ "$wait_s" -le 0 ] && wait_s=1
    sleep "$wait_s"
  done
  : > "$OUT_DIR/.sampler_done"
}

drive() {
  local iters=0
  printf '0\n' > "$OUT_DIR/.drive_count"
  while [ ! -f "$OUT_DIR/.stop" ]; do
    "$ECHO_BIN" "aegis-soak-tick $iters" >/dev/null 2>&1
    "$LS_BIN" -1 /tmp >/dev/null 2>&1
    if [ -n "$CURL_BIN" ]; then
      "$CURL_BIN" -s -o /dev/null --max-time 1 "http://127.0.0.1/x.sh" >/dev/null 2>&1 || true
    fi
    sleep "$DRIVE_SLEEP" 2>/dev/null || sleep 1
    iters=$((iters + 1))
    printf '%s\n' "$iters" > "$OUT_DIR/.drive_count"
  done
  printf '%s\n' "$iters" > "$OUT_DIR/.drive_count"
}

# ---- 汇总 -------------------------------------------------------------------
write_summary() {
  local run_end elapsed_actual
  run_end=$(date -Is)
  elapsed_actual=$(awk -F, 'NR>1{if($2+0>m)m=$2+0} END{print m+0}' "$CSV" 2>/dev/null)
  [ -n "$elapsed_actual" ] || elapsed_actual=0

  {
    echo "# auditd 采集压测 summary"
    echo "# 注意：这是 ${MINUTES} 分钟样本，不是 24h 长稳测试。"
    echo
    echo "run_start              = $RUN_START"
    echo "run_end                = $run_end"
    echo "minutes_arg            = $MINUTES"
    echo "duration_target_s      = $DURATION"
    echo "duration_actual_s      = $elapsed_actual"
    echo "rules                  = $RULES"
    echo "audit_key              = $KEY"
    echo "sample_interval_s      = $SAMPLE_INTERVAL"
    echo "drive_sleep_s          = $DRIVE_SLEEP"
    echo "drive_cmds_per_iter    = $CMDS_PER_ITER"
    echo "drive_iterations       = $DRIVE_ITERS"
    echo "drive_expected_execve  = $((DRIVE_ITERS * CMDS_PER_ITER))"
    echo "base_log_bytes         = $PREV_LOG_BYTES"
    echo "base_key_events        = $PREV_KEY_EVENTS"
    echo "log_rotations          = $ROTATIONS"
    echo "cleanup_residual_key   = $RESIDUAL_KEY"
    echo "auditd_state_end       = $AUDITD_STATE_END"
    echo
    echo "# ---- 从 soak.csv 推导的指标 ----"
    awk -F, '
      NR == 1 { next }
      {
        n++
        elapsed = $2 + 0
        evi = $13 + 0
        sum_ev += evi
        if (n > 1) { d = elapsed - prev_elapsed; if (d > 0) { sum_dt += d; sum_ev_rate += evi } }
        if (evi > max_evi) max_evi = evi
        rot = $6 + 0;      if (rot > max_rot) max_rot = rot
        lost = $17 + 0;    if (lost > max_lost) max_lost = lost
        if (lost > 0) lost_samples++
        backlog = $18 + 0; if (backlog > max_backlog) max_backlog = backlog
        blim = $19 + 0;    if (blim > blimit) blimit = blim
        sysp = $20 + 0; if ($20 != "n/a") { sum_sys += sysp; ncpu++; if (sysp > max_sys) max_sys = sysp }
        adp = $21 + 0;  if ($21 != "n/a") { sum_ad += adp; ncpu_ad++; if (adp > max_ad) max_ad = adp }
        rss = $22 + 0;     if (rss > max_rss) max_rss = rss
        ma = $23 + 0;      if (n == 1 || ma < min_ma) min_ma = ma
        la = $25 + 0;      if (la > max_la) max_la = la
        cum_ev = $11 + 0; cum_lines = $12 + 0; cum_bytes = $16 + 0
        stamp = $3
        prev_elapsed = elapsed
      }
      END {
        if (n == 0) { print "（没有采到任何样本，CSV 可能不完整）"; exit }
        printf "samples                = %d\n", n
        printf "key_events_total       = %d\n", cum_ev
        printf "key_lines_total        = %d\n", cum_lines
        printf "log_bytes_total        = %d\n", cum_bytes
        printf "log_bytes_total_mib    = %.2f\n", cum_bytes / 1048576.0
        if (elapsed > 0) printf "event_rate_per_s       = %.2f\n", cum_ev / elapsed
        if (sum_dt > 0)  printf "event_rate_interval_mean = %.2f\n", sum_ev_rate / sum_dt
        if (elapsed > 0) printf "line_rate_per_s        = %.2f\n", cum_lines / elapsed
        if (elapsed > 0) printf "log_bytes_per_s        = %.0f\n", cum_bytes / elapsed
        if (cum_ev > 0)  printf "log_bytes_per_event    = %.0f\n", cum_bytes / cum_ev
        if (cum_ev > 0)  printf "log_lines_per_event    = %.1f\n", cum_lines / cum_ev
        printf "max_events_interval    = %d\n", max_evi
        printf "log_rotations          = %d\n", max_rot
        printf "lost_max               = %d\n", max_lost
        printf "lost_samples_gt0       = %d / %d\n", lost_samples + 0, n
        printf "backlog_max            = %d\n", max_backlog
        printf "backlog_limit          = %d\n", blimit
        printf "sys_cpu_pct_mean       = %.2f\n", (ncpu > 0 ? sum_sys / ncpu : 0)
        printf "sys_cpu_pct_max        = %.2f\n", max_sys
        printf "auditd_cpu_pct_mean    = %.2f\n", (ncpu_ad > 0 ? sum_ad / ncpu_ad : 0)
        printf "auditd_cpu_pct_max     = %.2f\n", max_ad
        printf "cpu_samples_used       = %d / %d\n", ncpu + 0, n
        printf "auditd_rss_kb_max      = %d\n", max_rss
        printf "mem_available_kb_min   = %d\n", min_ma
        printf "loadavg1_max           = %.2f\n", max_la
        printf "last_sample_time       = %s\n", stamp
      }
    ' "$CSV"
    echo
    echo "# ---- 口径说明 ----"
    echo "key_events_total  = audit.log 中 key=$KEY 的 SYSCALL 记录数（= 事件数，已按日志滚动补偿）"
    echo "sys_cpu_pct       = /proc/stat 相邻采样差值算出的整机 CPU 忙碌率（含压测驱动与采样器自身）"
    echo "auditd_cpu_pct    = /proc/<auditd pid>/stat utime+stime 差值 / 整机 jiffies 差值"
    echo "log_bytes_total   = audit.log 自规则生效起的净增长字节（滚动已补偿），不含历史日志"
    echo "lost / backlog    = 采样时刻 auditctl -s 的内核侧丢事件数与排队深度（瞬时值，非累计峰值）"
  } > "$OUT_DIR/summary.txt"
}

write_sample_events() {
  # 只导出很小的一段（≤60 行），避免把整份 audit.log 带出服务器
  ausearch -if "$AUDIT_LOG" -k "$KEY" 2>/dev/null | sed -n '1,60p' > "$OUT_DIR/sample-events.txt" || true
  if [ ! -s "$OUT_DIR/sample-events.txt" ]; then
    echo "(本次未能在当前 audit.log 中筛到 key=$KEY 的记录；若期间发生滚动，样例可能已被移入 audit.log.1)" > "$OUT_DIR/sample-events.txt"
  fi
}

# =============================== 主流程 =====================================
log "=== auditd soak: ${MINUTES} 分钟 / rules=$RULES / out=$OUT_DIR ==="

capture_env
auditctl -l > "$OUT_DIR/auditctl-before.txt" 2>&1
BEFORE_RULE_LINES=$(grep -vcE '^No rules$|^[[:space:]]*$' "$OUT_DIR/auditctl-before.txt" 2>/dev/null || true)
[ -n "$BEFORE_RULE_LINES" ] || BEFORE_RULE_LINES=0
log "运行前审计规则条数：$BEFORE_RULE_LINES"

remove_stale_rules
RULES_ACTIVE=1
setup_rules || die "添加审计规则失败，详见 $OUT_DIR/rules-added.txt"

# 预热 + 验证：确认规则真的在工作（否则采样全是 0，毫无意义）
/bin/bash -c "$CURL_BIN -s -o /dev/null --max-time 1 http://127.0.0.1/x.sh || true" >/dev/null 2>&1 || true
sleep 2
read -r w_lines w_events <<< "$(key_stats "$AUDIT_LOG")"
log "预热验证：key=$KEY 事件数=$w_events（行数=$w_lines）"
if [ "$w_events" -lt 1 ]; then
  die "规则已添加但 2 秒内没采到任何带 key 的事件；请检查 auditctl -l / auditctl -s 与内核审计状态。CSV 未开始采样。"
fi

read -r PREV_KEY_LINES PREV_KEY_EVENTS <<< "$(key_stats "$AUDIT_LOG")"
read -r _ PREV_LOG_BYTES <<< "$(wc -lc < "$AUDIT_LOG")"
read -r PREV_CPU_TOTAL PREV_CPU_IDLE PREV_AUDITD_TICKS _ _ _ _ <<< "$(read_gauges)"
: "${PREV_CPU_TOTAL:=0}" "${PREV_CPU_IDLE:=0}" "${PREV_AUDITD_TICKS:=0}" "${PREV_LOG_BYTES:=0}"

START_EPOCH=$(date +%s)
log "基准：base_log_bytes=$PREV_LOG_BYTES base_key_events=$PREV_KEY_EVENTS；开始 $DURATION 秒压测"

drive   & DRIVE_PID=$!
sampler & SAMPLER_PID=$!

wait "$SAMPLER_PID" 2>/dev/null || true
: > "$OUT_DIR/.stop"
wait "$DRIVE_PID" 2>/dev/null || true

DRIVE_ITERS=$(cat "$OUT_DIR/.drive_count" 2>/dev/null || echo 0)
[ -n "$DRIVE_ITERS" ] || DRIVE_ITERS=0

if [ "$DO_CLEANUP" -eq 1 ]; then
  cleanup_rules
  CLEANED=1
else
  warn "--no-cleanup：保留本次审计规则（结束前请手动 auditctl -D）"
  CLEANED=1
fi

# 采样的累计量在 sampler 子 shell 里更新，主 shell 看不到；从 CSV 最后一行取回
LAST_ROW=$(tail -n 1 "$CSV" 2>/dev/null || true)
if [ -n "$LAST_ROW" ]; then
  IFS=, read -r _ r_elapsed _ _ _ ROTATIONS _ _ _ _ CUM_EVENTS CUM_LINES _ _ _ CUM_BYTES _rest <<< "$LAST_ROW"
fi
: "${ROTATIONS:=0}" "${CUM_EVENTS:=0}" "${CUM_LINES:=0}" "${CUM_BYTES:=0}"

write_summary
write_sample_events
rm -f "$OUT_DIR/.stop" "$OUT_DIR/.sampler_done" "$OUT_DIR/.drive_count" 2>/dev/null || true

log "=== 压测结束：drive_iterations=$DRIVE_ITERS 事件累计=$CUM_EVENTS 日志累计=${CUM_BYTES}B 滚动=$ROTATIONS ==="
log "规则清理：残留 key 规则=$RESIDUAL_KEY，auditd=$AUDITD_STATE_END"

if [ "$RESIDUAL_KEY" -ne 0 ]; then
  die "清理后仍存在 key=$KEY 的规则，请手动检查（见 $OUT_DIR/auditctl-after.txt）"
fi
if [ "$AUDITD_STATE_END" != "active" ]; then
  die "压测后 auditd 不是 active（$AUDITD_STATE_END），请人工检查"
fi

echo "SOAK_OK minutes=$MINUTES dir=$OUT_DIR"
exit 0
