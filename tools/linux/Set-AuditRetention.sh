#!/usr/bin/env bash
# Set-AuditRetention.sh —— 调整 auditd 日志留存（Aegis-Immune v1.4.6）
#
# 背景：24h 采集压测实测 auditd 写入 47,538 B/s（≈163.21 MiB/小时）。
#   原配置 max_log_file=8 × num_logs=5 = 40 MiB，只能回看 ≈14 分 42 秒。
#   本脚本把留存改成 512 MiB × 10 ≈ 5 GiB（≈31 小时），或由参数覆盖。
#
# 只改 /etc/audit/auditd.conf 的 5 个键，其余行保持原样：
#   max_log_file / num_logs / max_log_file_action / space_left_action /
#   admin_space_left_action
#
# 用法：
#   sudo bash Set-AuditRetention.sh                                # 默认 512/10
#   sudo bash Set-AuditRetention.sh --max-mb 640 --num-logs 8      # 自定义
#   sudo bash Set-AuditRetention.sh --dry-run                      # 只打印，不写文件
#   sudo bash Set-AuditRetention.sh --revert /var/backups/aegis-auditd.conf.20261108143000
#
# 安全约束：
#   * 修改前强制备份配置 + 保存 auditctl -s / auditctl -l 快照；
#   * 绝不执行 auditctl -D，不清空既有的审计规则；
#   * 只重启 auditd，不重启整机；
#   * 重启失败按 systemctl → service auditd → SIGHUP 顺序回退；
#     仍失败则自动恢复备份并尝试恢复 auditd 运行，然后以非零退出。
set -euo pipefail

# ---------------------------------------------------------------- 默认参数
MAX_MB=512
NUM_LOGS=10
CONF=/etc/audit/auditd.conf
BACKUP_DIR=/var/backups
# 24h 压测实测平均写入速率（字节/秒），仅用于估算可回看时长
WRITE_BPS=47538
DRY_RUN=0
SKIP_RESTART=0
REVERT_FILE=''
RESTART_MODE=''

log()  { printf '%s\n' "$*"; }
warn() { printf '⚠ %s\n' "$*" >&2; }
die()  { printf '✗ %s\n' "$*" >&2; exit 1; }

usage() {
    sed -n '2,30p' "$0" | sed -e 's/^# \{0,1\}//'
}

# ---------------------------------------------------------------- 参数解析
while [[ $# -gt 0 ]]; do
    case "$1" in
        --max-mb)        MAX_MB="${2:-}"; shift 2 ;;
        --num-logs)      NUM_LOGS="${2:-}"; shift 2 ;;
        --conf)          CONF="${2:-}"; shift 2 ;;
        --write-bps)     WRITE_BPS="${2:-}"; shift 2 ;;
        --revert)        REVERT_FILE="${2:-}"; shift 2 ;;
        --dry-run)       DRY_RUN=1; shift ;;
        --skip-restart)  SKIP_RESTART=1; shift ;;
        -h|--help)       usage; exit 0 ;;
        *)               die "未知参数：$1（--help 查看用法）" ;;
    esac
done

[[ "$MAX_MB" =~ ^[0-9]+$ ]]  || die "--max-mb 必须是整数（MiB）：$MAX_MB"
[[ "$NUM_LOGS" =~ ^[0-9]+$ ]] || die "--num-logs 必须是整数：$NUM_LOGS"
[[ "$WRITE_BPS" =~ ^[0-9]+$ ]] || die "--write-bps 必须是整数（字节/秒）：$WRITE_BPS"
(( MAX_MB >= 64 && MAX_MB <= 1024 )) || die "--max-mb 必须在 64–1024 MiB 之间：$MAX_MB"
(( NUM_LOGS >= 3 && NUM_LOGS <= 20 )) || die "--num-logs 必须在 3–20 之间：$NUM_LOGS"
(( WRITE_BPS > 0 )) || die "--write-bps 必须大于 0"
[[ "$(id -u)" -eq 0 ]] || die "需要 root 权限（请用 sudo 运行）"
[[ -n "$CONF" && -f "$CONF" ]] || die "auditd.conf 不存在：$CONF"

# ---------------------------------------------------------------- 工具函数
# 读取 auditd.conf 中某个键的生效值（后出现的覆盖先出现的；忽略注释行）
read_conf_value() {
    awk -v key="$1" '
        BEGIN { val = "" }
        /^[[:space:]]*#/ { next }
        {
            eq = index($0, "=")
            if (eq == 0) next
            k = substr($0, 1, eq - 1)
            gsub(/[[:space:]]/, "", k)
            if (tolower(k) != tolower(key)) next
            v = substr($0, eq + 1)
            sub(/#.*/, "", v)
            gsub(/^[[:space:]]+/, "", v)
            gsub(/[[:space:]]+$/, "", v)
            val = v
        }
        END { print val }
    ' "$CONF"
}

# 只替换一个键：优先改已生效行；其次取消注释行；都没有则追加
set_conf_key() {
    local key="$1" value="$2"
    if grep -Eq "^[[:space:]]*${key}[[:space:]]*=" "$CONF"; then
        sed -i -E "s|^[[:space:]]*${key}[[:space:]]*=.*|${key} = ${value}|" "$CONF"
    elif grep -Eq "^[[:space:]]*#[[:space:]]*${key}[[:space:]]*=" "$CONF"; then
        sed -i -E "0,/^[[:space:]]*#[[:space:]]*${key}[[:space:]]*=.*/s//${key} = ${value}/" "$CONF"
    else
        printf '%s = %s\n' "$key" "$value" >> "$CONF"
    fi
}

# 可回看小时数（配置上限 ÷ 写入速率）；保留 4 位小数，避免"14 分 42 秒"被四舍五入成 15 分
est_hours() {
    awk -v mb="$1" -v n="$2" -v bps="$3" \
        'BEGIN { printf "%.4f", (mb * n * 1048576) / bps / 3600 }'
}

# 小时数 → 中文可读时长
human_hours() {
    awk -v h="$1" 'BEGIN {
        if (h < 1) {
            s = int(h * 3600 + 0.5)
            if (s < 60) { printf "%d 秒", s }
            else { printf "%d 分 %d 秒", int(s / 60), s % 60 }
        } else {
            wh = int(h); mi = int((h - wh) * 60 + 0.5)
            if (mi == 60) { wh++; mi = 0 }
            if (wh >= 24) { printf "%d 小时 %d 分钟（≈%.1f 天）", wh, mi, h / 24 }
            else { printf "%d 小时 %d 分钟", wh, mi }
        }
    }'
}

# 让 auditd 重读配置：systemctl → service → SIGHUP 逐级回退
restart_auditd() {
    local err1 err2
    err1="$(mktemp)"; err2="$(mktemp)"
    if systemctl restart auditd 2>"$err1"; then
        RESTART_MODE='systemctl restart auditd'
        rm -f "$err1" "$err2"; return 0
    fi
    warn "systemctl restart auditd 失败：$(tr '\n' ' ' < "$err1")"
    log "→ 回退尝试：service auditd restart"
    if service auditd restart 2>"$err2"; then
        RESTART_MODE='service auditd restart'
        rm -f "$err1" "$err2"; return 0
    fi
    warn "service auditd restart 也失败：$(tr '\n' ' ' < "$err2")"
    log "→ 最后尝试：向 auditd 发 SIGHUP（重读 auditd.conf）"
    local pid
    pid="$(pidof auditd 2>/dev/null || true)"
    if [[ -n "$pid" ]] && kill -HUP "$pid" 2>/dev/null; then
        RESTART_MODE='SIGHUP（kill -HUP auditd）'
        rm -f "$err1" "$err2"; return 0
    fi
    rm -f "$err1" "$err2"
    warn "无法让 auditd 重读配置。手动命令：service auditd restart"
    return 1
}

# 确认 auditd 处于 active
check_auditd_active() {
    local state
    state="$(systemctl is-active auditd 2>/dev/null || true)"
    [[ "$state" == "active" ]]
}

# ---------------------------------------------------------------- 恢复模式
if [[ -n "$REVERT_FILE" ]]; then
    [[ -f "$REVERT_FILE" ]] || die "备份文件不存在：$REVERT_FILE"
    TS="$(date +%Y%m%d%H%M%S)"
    CURRENT_BACKUP="${BACKUP_DIR}/aegis-auditd.conf.${TS}"
    if [[ "$DRY_RUN" -eq 1 ]]; then
        log "[dry-run] 将用 $REVERT_FILE 覆盖 $CONF"
        log "[dry-run] 当前配置会先备份到 $CURRENT_BACKUP"
        log "[dry-run] 随后重启 auditd 并核对状态；不会真的写文件"
        exit 0
    fi
    mkdir -p "$BACKUP_DIR"
    cp -a "$CONF" "$CURRENT_BACKUP"
    cp -a "$REVERT_FILE" "$CONF"
    log "已用备份恢复配置：$REVERT_FILE → $CONF"
    log "恢复前的配置已另存：$CURRENT_BACKUP"
    if ! restart_auditd || ! check_auditd_active; then
        warn "恢复配置后 auditd 未能正常起来，请手动执行：service auditd restart"
        exit 1
    fi
    log "auditd 状态：$(systemctl is-active auditd)（重载方式：$RESTART_MODE）"
    log "当前关键配置："
    grep -E '^[[:space:]]*(max_log_file|num_logs|max_log_file_action|space_left_action|admin_space_left_action)' "$CONF" || true
    exit 0
fi

# ---------------------------------------------------------------- 改前快照
TS="$(date +%Y%m%d%H%M%S)"
BACKUP_FILE="${BACKUP_DIR}/aegis-auditd.conf.${TS}"
BEFORE_S="${BACKUP_DIR}/aegis-auditctl-s-before.${TS}.txt"
BEFORE_L="${BACKUP_DIR}/aegis-auditctl-l-before.${TS}.txt"
AFTER_S="${BACKUP_DIR}/aegis-auditctl-s-after.${TS}.txt"
AFTER_L="${BACKUP_DIR}/aegis-auditctl-l-after.${TS}.txt"

OLD_MAX="$(read_conf_value max_log_file)"
OLD_NUM="$(read_conf_value num_logs)"
OLD_ACTION="$(read_conf_value max_log_file_action)"
OLD_SPACE="$(read_conf_value space_left_action)"
OLD_ADMIN="$(read_conf_value admin_space_left_action)"
OLD_HOURS="$(est_hours "${OLD_MAX:-0}" "${OLD_NUM:-0}" "$WRITE_BPS")"
NEW_HOURS="$(est_hours "$MAX_MB" "$NUM_LOGS" "$WRITE_BPS")"

log "===== Aegis 审计日志留存调整 ====="
log "配置文件：$CONF"
log "改前：max_log_file=${OLD_MAX:-未设置}  num_logs=${OLD_NUM:-未设置} " \
    "→ 总上限 $(( ${OLD_MAX:-0} * ${OLD_NUM:-0} )) MiB，可回看 $(human_hours "$OLD_HOURS")"
log "目标：max_log_file=${MAX_MB}  num_logs=${NUM_LOGS} " \
    "→ 总上限 $(( MAX_MB * NUM_LOGS )) MiB，可回看 $(human_hours "$NEW_HOURS")"
if awk -v h="$NEW_HOURS" 'BEGIN { exit !(h < 168) }'; then
    warn "提示：目标仍不足 7 天（168 小时）；7 天需降低审计量或外发日志到 SIEM/对象存储。"
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
    log ""
    log "[dry-run] 将执行以下修改（不写任何文件）："
    log "  1) 备份 $CONF → $BACKUP_FILE"
    log "  2) 写入：max_log_file = $MAX_MB"
    log "             num_logs = $NUM_LOGS"
    log "             max_log_file_action = ROTATE"
    log "             space_left_action = SYSLOG"
    log "             admin_space_left_action = SUSPEND"
    log "  3) 保存 auditctl -s / auditctl -l 快照到 $BACKUP_DIR/"
    log "  4) 重启 auditd 并核对 active / 规则 / auditctl -s"
    log "[dry-run] 未修改任何文件。"
    exit 0
fi

# ---------------------------------------------------------------- 备份 + 快照
mkdir -p "$BACKUP_DIR"
cp -a "$CONF" "$BACKUP_FILE"
auditctl -s > "$BEFORE_S" 2>&1 || true
auditctl -l > "$BEFORE_L" 2>&1 || true
log "已备份：$BACKUP_FILE"
log "改前 auditctl -s：$(tr '\n' ' ' < "$BEFORE_S")"
log "改前 auditctl -l：$(tr '\n' ' ' < "$BEFORE_L")"

# ---------------------------------------------------------------- 只改 5 个键
set_conf_key max_log_file "$MAX_MB"
set_conf_key num_logs "$NUM_LOGS"
set_conf_key max_log_file_action ROTATE
set_conf_key space_left_action SYSLOG
set_conf_key admin_space_left_action SUSPEND

log ""
log "配置差异（备份 → 新）："
diff -u "$BACKUP_FILE" "$CONF" || true

# ---------------------------------------------------------------- 重启 / 重读
if [[ "$SKIP_RESTART" -eq 1 ]]; then
    warn "已指定 --skip-restart：配置已写入文件，将在下次 auditd 重启后生效；本次不做运行态验证。"
    exit 0
fi
if ! restart_auditd; then
    cp -a "$BACKUP_FILE" "$CONF"
    warn "已恢复原配置：$BACKUP_FILE"
    systemctl start auditd 2>/dev/null || service auditd start 2>/dev/null || true
    warn "auditd 当前状态：$(systemctl is-active auditd 2>/dev/null || true)（已恢复配置，请人工核对）"
    die "重启 auditd 失败，已恢复备份并退出"
fi
sleep 1
if ! check_auditd_active; then
    cp -a "$BACKUP_FILE" "$CONF"
    warn "restart 后 auditd 不是 active；已恢复原配置：$BACKUP_FILE"
    die "auditd 未处于 active，已回滚，请人工检查 journalctl -u auditd"
fi

auditctl -s > "$AFTER_S" 2>&1 || true
auditctl -l > "$AFTER_L" 2>&1 || true

# ---------------------------------------------------------------- 验证 + 汇总
NEW_MAX="$(read_conf_value max_log_file)"
NEW_NUM="$(read_conf_value num_logs)"
log ""
log "===== 应用结果 ====="
log "重载方式：$RESTART_MODE"
log "auditd 状态：$(systemctl is-active auditd)  enabled=$(systemctl is-enabled auditd 2>/dev/null || echo unknown)"
log "生效配置：max_log_file=${NEW_MAX}  num_logs=${NEW_NUM} " \
    "→ 总上限 $(( ${NEW_MAX:-0} * ${NEW_NUM:-0} )) MiB"
log "可回看估算：$(human_hours "$(est_hours "${NEW_MAX:-0}" "${NEW_NUM:-0}" "$WRITE_BPS")")" \
    "（按 ${WRITE_BPS} B/s，即 24h 压测实测速率）"
log "auditctl -s（改后）：$(tr '\n' ' ' < "$AFTER_S")"
log "规则数（改后）：$(grep -c . "$AFTER_L" 2>/dev/null || true) 行"

if grep -Eq '^[[:space:]]*enabled[[:space:]]+1' "$AFTER_S"; then
    log "✓ 内核审计已启用（enabled 1）"
else
    warn "auditctl -s 显示 enabled 不为 1，请检查：$(cat "$AFTER_S")"
fi
if diff -q "$BEFORE_L" "$AFTER_L" >/dev/null 2>&1; then
    log "✓ 审计规则与重启前一致（未被清空）"
else
    warn "审计规则在重启前后有差异（运行时规则不会跨重启，请核对）："
    diff -u "$BEFORE_L" "$AFTER_L" || true
fi
log ""
log "回滚命令：sudo bash $0 --revert $BACKUP_FILE"
log "手动核对：grep -E 'max_log_file|num_logs' $CONF; auditctl -s; auditctl -l; systemctl is-active auditd"
