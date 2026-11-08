"""auditd 日志留存策略（纯标准库、跨平台可单测）。

背景：Aegis-Immune v1.4.6 的 Linux 24h 压测（``docs/platforms/linux-soak-24h.md``）
实测 auditd 写入 47,538 B/s（≈163.21 MiB/小时）。原配置
``max_log_file=8`` × ``num_logs=5`` = 40 MiB，只能回看 **≈14 分 42 秒**，
出事后根本不够复盘。本模块回答三个问题：

1. 给定可用磁盘与写入速率，推荐多大的 ``max_log_file`` / ``num_logs``；
2. 给定配置，能回看多少小时；
3. 现有 ``/etc/audit/auditd.conf`` 离目标差多少。

约束（与任务需求一致）：

* 目标至少保留 ``min_hours``（默认 168 小时 = 7 天）；
* 单文件 64–1024 MiB；
* ``num_logs`` 3–20；
* 总占用不超过可用磁盘的 10%。

CLI 用法（仓库根目录）::

    python -m adapters.linux.retention plan --write-mbps 163 --disk-free-mb 26000
    python -m adapters.linux.retention verify --conf /etc/audit/auditd.conf

两个子命令都输出 JSON（便于脚本/控制台消费）；**只读，不修改任何配置文件**。
真正落盘修改由 ``tools/linux/Set-AuditRetention.sh`` 负责（默认 dry-run 可预览）。
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, List, Optional, Sequence

# ---------------------------------------------------------------- 常量

MIB = 1024 * 1024
#: 单文件下限 / 上限（MiB）
MIN_LOG_FILE_MB = 64
MAX_LOG_FILE_MB = 1024
#: num_logs 下限 / 上限
MIN_NUM_LOGS = 3
MAX_NUM_LOGS = 20
#: 总占用不得超过可用磁盘的比例
DISK_BUDGET_RATIO = 0.10
#: 默认目标留存（7 天）
DEFAULT_MIN_HOURS = 168.0
#: 24h 压测实测平均写入速率（47,538 B/s ≈ 163.21 MiB/小时）
DEFAULT_WRITE_BYTES_PER_HOUR = 47538.0 * 3600.0
DEFAULT_WRITE_MIB_PER_HOUR = DEFAULT_WRITE_BYTES_PER_HOUR / MIB

#: 单文件取值步进（用 64 MiB 的整数倍，生成"好记"的配置）
_LOG_FILE_STEPS = tuple(range(MIN_LOG_FILE_MB, MAX_LOG_FILE_MB + 1, 64))

#: 压测里需要写进 auditd.conf 的 5 个键（其它键保持原值）
CONF_KEYS = (
    'max_log_file',
    'num_logs',
    'max_log_file_action',
    'space_left_action',
    'admin_space_left_action',
)


# ---------------------------------------------------------------- 基础计算

def estimate_retention_hours(max_log_file_mb: float, num_logs: int,
                             write_bytes_per_hour: float) -> float:
    """按"单文件大小 × 文件数 ÷ 写入速率"估算可回看小时数。

    参数：
        max_log_file_mb: 单个日志文件上限（MiB）。
        num_logs: 轮转保留的日志文件份数（含当前文件）。
        write_bytes_per_hour: 平均写入速率（字节/小时），必须 > 0。

    返回：
        可回看小时数（float）。参数非法时抛 ``ValueError``。
    """
    if write_bytes_per_hour <= 0:
        raise ValueError('write_bytes_per_hour 必须大于 0')
    if max_log_file_mb <= 0 or num_logs < 1:
        return 0.0
    total_bytes = float(max_log_file_mb) * int(num_logs) * MIB
    return total_bytes / float(write_bytes_per_hour)


def _round2(value: float) -> float:
    return round(float(value), 2)


def humanize_hours(hours: float) -> str:
    """把小时数转成便于阅读的中文描述（用于日志/文档/汇报）。"""
    hours = max(float(hours), 0.0)
    if hours < 1.0:
        total_seconds = int(round(hours * 3600))
        if total_seconds < 60:
            return '%d 秒' % total_seconds
        return '%d 分 %d 秒' % (total_seconds // 60, total_seconds % 60)
    whole = int(hours)
    minutes = int(round((hours - whole) * 60))
    if minutes == 60:
        whole += 1
        minutes = 0
    if whole >= 24:
        return '%d 小时 %d 分钟（≈%.1f 天）' % (whole, minutes, hours / 24.0)
    return '%d 小时 %d 分钟' % (whole, minutes)


# ---------------------------------------------------------------- 策略推荐

def recommended_policy(disk_free_mb: float, write_bytes_per_hour: float,
                       min_hours: float = DEFAULT_MIN_HOURS) -> Dict[str, Any]:
    """计算推荐的 auditd 日志留存配置。

    规则：
      1. 目标留存 ≥ ``min_hours``（默认 168 h = 7 天）；
      2. 单文件 64–1024 MiB（64 的整数倍），``num_logs`` 3–20；
      3. 总占用 ≤ 可用磁盘的 10%。

    若约束内无法达到 ``min_hours``（磁盘太小或 auditd 配置上限不够），
    仍返回**当前约束下可回看最久**的配置，并在 ``warnings`` 里说明差距；
    不会抛异常、也不会假装达标。

    返回字段（JSON 友好）::

        {'max_log_file_mb', 'num_logs', 'total_mb', 'retention_hours',
         'retention_days', 'meets_min_hours', 'within_disk_budget',
         'min_hours', 'disk_free_mb', 'disk_budget_mb',
         'write_bytes_per_hour', 'write_mib_per_hour', 'warnings'}
    """
    if disk_free_mb < 0:
        raise ValueError('disk_free_mb 不能为负数')
    if write_bytes_per_hour <= 0:
        raise ValueError('write_bytes_per_hour 必须大于 0')
    if min_hours <= 0:
        raise ValueError('min_hours 必须大于 0')

    budget_mb = float(disk_free_mb) * DISK_BUDGET_RATIO
    candidates = [(mb, num, mb * num)
                  for mb in _LOG_FILE_STEPS
                  for num in range(MIN_NUM_LOGS, MAX_NUM_LOGS + 1)]
    feasible = [item for item in candidates if item[2] <= budget_mb + 1e-9]
    meeting = [item for item in feasible
               if estimate_retention_hours(item[0], item[1], write_bytes_per_hour) >= min_hours]

    if meeting:
        # 达标者里选"总占用最小"的，尽量少占磁盘；同总量时优先大文件（轮转次数少）
        chosen = min(meeting, key=lambda item: (item[2], -item[0], -item[1]))
    elif feasible:
        # 达不到目标：在 10% 预算内选可回看最久的（总量越大留存越久）
        chosen = max(feasible, key=lambda item: (item[2], item[0], item[1]))
    else:
        # 连最小配置都放不进 10% 预算：退回最小配置并警告（诚实标注超预算）
        chosen = (MIN_LOG_FILE_MB, MIN_NUM_LOGS,
                  MIN_LOG_FILE_MB * MIN_NUM_LOGS)

    max_mb, num_logs, total_mb = chosen
    retention_hours = estimate_retention_hours(max_mb, num_logs, write_bytes_per_hour)
    meets = retention_hours + 1e-9 >= min_hours
    within_budget = total_mb <= budget_mb + 1e-9

    warnings: List[str] = []
    if not meets:
        max_cap_hours = estimate_retention_hours(MAX_LOG_FILE_MB, MAX_NUM_LOGS,
                                                 write_bytes_per_hour)
        if max_cap_hours < min_hours:
            warnings.append(
                'auditd 单机上限 %d MiB × %d = %.1f GiB，按当前速率最长只能回看 %.2f 小时'
                '（%.1f 天），达不到目标 %.0f 小时；要达到 %d 天需降低审计量'
                '（缩小规则范围/减少 watch），或把日志外发到 syslog/SIEM/对象存储。'
                % (MAX_LOG_FILE_MB, MAX_NUM_LOGS,
                   MAX_LOG_FILE_MB * MAX_NUM_LOGS / 1024.0, max_cap_hours,
                   max_cap_hours / 24.0, min_hours, min_hours // 24))
        else:
            needed_mb = write_bytes_per_hour * min_hours / MIB
            warnings.append(
                '可用磁盘的 %.0f%% 预算只有 %.1f MiB，而 %.0f 小时需要约 %.1f MiB；'
                '已返回预算内可回看最久的配置，请清理磁盘或降低审计量。'
                % (DISK_BUDGET_RATIO * 100, budget_mb, min_hours, needed_mb))
    if not within_budget:
        warnings.append(
            '可用磁盘的 %.0f%% 预算（%.1f MiB）低于最小配置 %d MiB；'
            '返回的是最小配置，实际占用会超过 10%% 预算。'
            % (DISK_BUDGET_RATIO * 100, budget_mb,
               MIN_LOG_FILE_MB * MIN_NUM_LOGS))
    elif budget_mb < MIN_LOG_FILE_MB * MIN_NUM_LOGS:
        warnings.append('磁盘可用空间过低，10%% 预算不足以容纳最小配置。')

    return {
        'max_log_file_mb': int(max_mb),
        'num_logs': int(num_logs),
        'total_mb': _round2(total_mb),
        'retention_hours': _round2(retention_hours),
        'retention_days': _round2(retention_hours / 24.0),
        'meets_min_hours': bool(meets),
        'within_disk_budget': bool(within_budget),
        'min_hours': _round2(min_hours),
        'disk_free_mb': _round2(disk_free_mb),
        'disk_budget_mb': _round2(budget_mb),
        'write_bytes_per_hour': _round2(write_bytes_per_hour),
        'write_mib_per_hour': _round2(write_bytes_per_hour / MIB),
        'warnings': warnings,
    }


# ---------------------------------------------------------------- auditd.conf

def parse_auditd_conf(text: str) -> Dict[str, str]:
    """解析 auditd.conf 文本为字典（键小写；后出现的同名键覆盖前面）。

    只处理 ``key = value`` 形式；``#`` 开头为注释，值后的 ``#`` 注释会被去掉。
    空行、无 ``=`` 的行直接跳过。
    """
    conf: Dict[str, str] = {}
    for raw_line in (text or '').splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue
        if '=' not in line:
            continue
        key, _, value = line.partition('=')
        key = key.strip().lower()
        value = value.strip()
        if '#' in value:
            value = value.split('#', 1)[0].strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            value = value[1:-1]
        if key:
            conf[key] = value
    return conf


def _conf_int(conf: Dict[str, str], key: str) -> Optional[int]:
    value = conf.get(key)
    if value is None:
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def build_auditd_conf_lines(policy: Dict[str, Any]) -> List[str]:
    """根据策略生成要写入 ``auditd.conf`` 的键值行（含轮转/磁盘阈值动作）。

    返回顺序固定为 5 行，便于 ``sed/awk`` 精确替换：
    ``max_log_file`` / ``num_logs`` / ``max_log_file_action`` /
    ``space_left_action`` / ``admin_space_left_action``。
    """
    max_mb = int(policy['max_log_file_mb'])
    num_logs = int(policy['num_logs'])
    return [
        'max_log_file = %d' % max_mb,
        'num_logs = %d' % num_logs,
        'max_log_file_action = ROTATE',
        'space_left_action = SYSLOG',
        'admin_space_left_action = SUSPEND',
    ]


def verify_auditd_conf(text: str, write_bytes_per_hour: float,
                       min_hours: float = DEFAULT_MIN_HOURS,
                       conf_path: str = '',
                       disk_free_mb: Optional[float] = None) -> Dict[str, Any]:
    """解析现有 auditd.conf 并估算留存，输出结构化自检结果。

    这是"改前/改后"都能用的只读检查：不依赖 Linux，也不读写真实路径。
    ``text`` 传配置内容；``conf_path`` 仅用于回显。
    """
    conf = parse_auditd_conf(text)
    max_log_file_mb = _conf_int(conf, 'max_log_file')
    num_logs = _conf_int(conf, 'num_logs')
    total_mb = (max_log_file_mb or 0) * (num_logs or 0)
    retention_hours = 0.0
    if max_log_file_mb and num_logs and write_bytes_per_hour > 0:
        retention_hours = estimate_retention_hours(max_log_file_mb, num_logs,
                                                   write_bytes_per_hour)

    warnings: List[str] = []
    if max_log_file_mb is None:
        warnings.append('缺少 max_log_file（将无法计算留存）')
    if num_logs is None:
        warnings.append('缺少 num_logs（将无法计算留存）')
    if max_log_file_mb is not None and not (MIN_LOG_FILE_MB <= max_log_file_mb <= MAX_LOG_FILE_MB):
        warnings.append('max_log_file=%d MiB 超出建议范围 %d–%d MiB'
                        % (max_log_file_mb, MIN_LOG_FILE_MB, MAX_LOG_FILE_MB))
    if num_logs is not None and not (MIN_NUM_LOGS <= num_logs <= MAX_NUM_LOGS):
        warnings.append('num_logs=%d 超出建议范围 %d–%d'
                        % (num_logs, MIN_NUM_LOGS, MAX_NUM_LOGS))
    if (conf.get('max_log_file_action') or '').upper() != 'ROTATE':
        warnings.append('max_log_file_action 不是 ROTATE，轮转行为可能不符合预期')
    if (conf.get('space_left_action') or '').upper() != 'SYSLOG':
        warnings.append('建议 space_left_action = SYSLOG（磁盘将满时先告警）')
    if (conf.get('admin_space_left_action') or '').upper() != 'SUSPEND':
        warnings.append('建议 admin_space_left_action = SUSPEND（磁盘耗尽时暂停审计）')

    meets = retention_hours + 1e-9 >= min_hours
    if retention_hours and not meets:
        warnings.append('当前配置只能回看 %.2f 小时（%s），低于目标 %.0f 小时'
                        % (retention_hours, humanize_hours(retention_hours), min_hours))

    result: Dict[str, Any] = {
        'conf': conf_path,
        'exists': bool(conf),
        'config': {key: conf[key] for key in CONF_KEYS if key in conf},
        'max_log_file_mb': max_log_file_mb,
        'num_logs': num_logs,
        'total_mb': _round2(total_mb),
        'retention_hours': _round2(retention_hours),
        'retention_days': _round2(retention_hours / 24.0),
        'retention_human': humanize_hours(retention_hours),
        'min_hours': _round2(min_hours),
        'meets_min_hours': bool(meets),
        'write_bytes_per_hour': _round2(write_bytes_per_hour),
        'write_mib_per_hour': _round2(write_bytes_per_hour / MIB),
        'warnings': warnings,
    }
    if disk_free_mb is not None:
        policy = recommended_policy(disk_free_mb, write_bytes_per_hour, min_hours)
        result['recommended'] = policy
        result['within_disk_budget'] = (total_mb <= policy['disk_budget_mb'] + 1e-9)
    return result


# ---------------------------------------------------------------- CLI

def _write_mib_to_bytes(args: argparse.Namespace) -> float:
    """统一 ``--write-bytes-per-hour`` 与 ``--write-mbps``（MiB/小时）两种入参。"""
    explicit = getattr(args, 'write_bytes_per_hour', None)
    if explicit is not None:
        return float(explicit)
    return float(args.write_mbps) * MIB


def cmd_plan(args: argparse.Namespace) -> int:
    try:
        policy = recommended_policy(args.disk_free_mb, _write_mib_to_bytes(args),
                                    args.min_hours)
    except ValueError as exc:
        print(json.dumps({'error': str(exc)}, ensure_ascii=False))
        return 2
    policy['command'] = 'plan'
    print(json.dumps(policy, ensure_ascii=False, indent=2))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    path = args.conf
    try:
        with open(path, 'r', encoding='utf-8-sig', errors='replace') as handle:
            text = handle.read()
    except FileNotFoundError:
        print(json.dumps({'conf': path, 'exists': False,
                          'error': '配置文件不存在'}, ensure_ascii=False, indent=2))
        return 1
    except OSError as exc:
        print(json.dumps({'conf': path, 'exists': False,
                          'error': str(exc)}, ensure_ascii=False, indent=2))
        return 1
    result = verify_auditd_conf(
        text,
        write_bytes_per_hour=_write_mib_to_bytes(args),
        min_hours=args.min_hours,
        conf_path=path,
        disk_free_mb=args.disk_free_mb,
    )
    result['command'] = 'verify'
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result['exists'] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='retention',
        description='auditd 日志留存策略计算与现有配置自检（只读，不修改配置）')
    sub = parser.add_subparsers(dest='command', required=True)

    plan = sub.add_parser('plan', help='按磁盘余量与写入速率推荐 max_log_file/num_logs')
    plan.add_argument('--disk-free-mb', type=float, required=True,
                      help='根分区可用空间（MiB）')
    plan.add_argument('--write-mbps', '--write-mib-per-hour', dest='write_mbps',
                      type=float, default=DEFAULT_WRITE_MIB_PER_HOUR,
                      help='平均写入速率（MiB/小时，默认 %.2f）' % DEFAULT_WRITE_MIB_PER_HOUR)
    plan.add_argument('--write-bytes-per-hour', type=float, default=None,
                      help='平均写入速率（字节/小时），优先于 --write-mbps')
    plan.add_argument('--min-hours', type=float, default=DEFAULT_MIN_HOURS,
                      help='目标留存小时数（默认 168 = 7 天）')
    plan.set_defaults(func=cmd_plan)

    verify = sub.add_parser('verify', help='解析现有 auditd.conf 并估算留存')
    verify.add_argument('--conf', default='/etc/audit/auditd.conf',
                        help='auditd.conf 路径（默认 /etc/audit/auditd.conf）')
    verify.add_argument('--write-mbps', '--write-mib-per-hour', dest='write_mbps',
                        type=float, default=DEFAULT_WRITE_MIB_PER_HOUR,
                        help='平均写入速率（MiB/小时，默认 %.2f）' % DEFAULT_WRITE_MIB_PER_HOUR)
    verify.add_argument('--write-bytes-per-hour', type=float, default=None,
                        help='平均写入速率（字节/小时），优先于 --write-mbps')
    verify.add_argument('--min-hours', type=float, default=DEFAULT_MIN_HOURS,
                        help='目标留存小时数（默认 168 = 7 天）')
    verify.add_argument('--disk-free-mb', type=float, default=None,
                        help='可选：传入磁盘可用空间，顺带给出推荐配置对比')
    verify.set_defaults(func=cmd_verify)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == '__main__':
    raise SystemExit(main())
