# -*- coding: utf-8 -*-
"""auditd 日志留存策略（adapters/linux/retention.py）的单元测试。

不依赖 Linux/auditd：策略计算、conf 解析、CLI 都是纯函数，Windows 开发机可跑。
另外对 tools/linux/Set-AuditRetention.sh 做静态契约检查（不用 bash 也能守住关键行为：
备份路径、只改 5 个键、dry-run/revert、重启失败回退提示、LF 换行）。

运行：python -m unittest discover -s tests -p "test_*.py"
"""
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from adapters.linux import retention

MIB = retention.MIB
#: 24h 压测实测平均写入速率：47,538 B/s
SOAK_WRITE_BYTES_PER_HOUR = 47538.0 * 3600.0
SCRIPT = os.path.join(ROOT, 'tools', 'linux', 'Set-AuditRetention.sh')

#: 24h 压测时的原配置（8 MiB × 5 = 40 MiB）
OLD_CONF = """\
# auditd.conf（压测时的原配置，节选）
log_file = /var/log/audit/audit.log
log_format = RAW
max_log_file = 8
max_log_file_action = ROTATE
num_logs = 5
space_left_action = SYSLOG
admin_space_left_action = SUSPEND
"""


class EstimateRetentionTest(unittest.TestCase):
    def test_soak_baseline_is_about_14_minutes(self):
        """40 MiB ÷ 47,538 B/s ≈ 14 分 42 秒（24h 压测暴露的问题数字）。"""
        hours = retention.estimate_retention_hours(8, 5, SOAK_WRITE_BYTES_PER_HOUR)
        self.assertAlmostEqual(hours, 0.2451, places=3)
        self.assertEqual(retention.humanize_hours(hours), '14 分 42 秒')

    def test_512x10_is_about_31_hours(self):
        hours = retention.estimate_retention_hours(512, 10, SOAK_WRITE_BYTES_PER_HOUR)
        self.assertAlmostEqual(hours, 31.37, places=1)

    def test_invalid_rate_raises(self):
        with self.assertRaises(ValueError):
            retention.estimate_retention_hours(64, 3, 0)
        with self.assertRaises(ValueError):
            retention.estimate_retention_hours(64, 3, -1)

    def test_zero_capacity_returns_zero(self):
        self.assertEqual(retention.estimate_retention_hours(0, 3, SOAK_WRITE_BYTES_PER_HOUR), 0.0)


class RecommendedPolicyTest(unittest.TestCase):
    def test_meets_seven_days_when_rate_is_low(self):
        policy = retention.recommended_policy(26_000, 1 * MIB)
        self.assertTrue(policy['meets_min_hours'])
        self.assertEqual(policy['max_log_file_mb'], 64)   # 达标里选总占用最小的
        self.assertEqual(policy['num_logs'], 3)
        self.assertEqual(policy['total_mb'], 192)
        self.assertAlmostEqual(policy['retention_hours'], 192.0, places=1)

    def test_total_never_exceeds_ten_percent_disk_budget(self):
        policy = retention.recommended_policy(26_000, SOAK_WRITE_BYTES_PER_HOUR)
        self.assertTrue(policy['within_disk_budget'])
        self.assertLessEqual(policy['total_mb'], policy['disk_budget_mb'] + 1e-6)
        self.assertEqual(policy['disk_budget_mb'], 2_600)
        # 本机速率下 7 天 = 约 26.8 GiB，10% 预算装不下（如实不达标 + 警告）
        self.assertFalse(policy['meets_min_hours'])
        self.assertTrue(policy['warnings'])

    def test_auditd_caps_limit_seven_days_even_with_huge_disk(self):
        """单机上限 1024 MiB × 20 = 20 GiB，按 163 MiB/h 最多 ≈125.6 小时。"""
        policy = retention.recommended_policy(10 ** 9, SOAK_WRITE_BYTES_PER_HOUR)
        self.assertEqual(policy['max_log_file_mb'], 1024)
        self.assertEqual(policy['num_logs'], 20)
        self.assertAlmostEqual(policy['retention_hours'], 125.48, places=1)
        self.assertFalse(policy['meets_min_hours'])
        self.assertTrue(any('单机上限' in item for item in policy['warnings']))

    def test_disk_too_small_for_minimal_config(self):
        policy = retention.recommended_policy(1000, SOAK_WRITE_BYTES_PER_HOUR)
        self.assertEqual(policy['max_log_file_mb'], 64)
        self.assertEqual(policy['num_logs'], 3)
        self.assertFalse(policy['within_disk_budget'])
        self.assertTrue(any('预算' in item for item in policy['warnings']))

    def test_policy_constraints_hold(self):
        for disk, rate in ((26_000, SOAK_WRITE_BYTES_PER_HOUR),
                           (26_000, 1 * MIB),
                           (200, SOAK_WRITE_BYTES_PER_HOUR),
                           (10 ** 9, 1000 * MIB)):
            policy = retention.recommended_policy(disk, rate)
            self.assertGreaterEqual(policy['max_log_file_mb'], retention.MIN_LOG_FILE_MB)
            self.assertLessEqual(policy['max_log_file_mb'], retention.MAX_LOG_FILE_MB)
            self.assertGreaterEqual(policy['num_logs'], retention.MIN_NUM_LOGS)
            self.assertLessEqual(policy['num_logs'], retention.MAX_NUM_LOGS)
            self.assertGreaterEqual(policy['retention_hours'], 0)

    def test_output_fields_for_json(self):
        policy = retention.recommended_policy(26_000, SOAK_WRITE_BYTES_PER_HOUR)
        for key in ('max_log_file_mb', 'num_logs', 'total_mb', 'retention_hours',
                    'retention_days', 'meets_min_hours', 'within_disk_budget',
                    'disk_budget_mb', 'warnings'):
            self.assertIn(key, policy)
        json.dumps(policy, ensure_ascii=False)  # 可直接给控制台/脚本消费

    def test_invalid_inputs_raise(self):
        for kwargs in ({'disk_free_mb': -1, 'write_bytes_per_hour': 1},
                       {'disk_free_mb': 100, 'write_bytes_per_hour': 0},
                       {'disk_free_mb': 100, 'write_bytes_per_hour': 1, 'min_hours': 0}):
            with self.assertRaises(ValueError):
                retention.recommended_policy(**kwargs)


class ConfLinesTest(unittest.TestCase):
    def test_build_five_conf_lines_exactly(self):
        lines = retention.build_auditd_conf_lines(
            {'max_log_file_mb': 512, 'num_logs': 10})
        self.assertEqual(lines, [
            'max_log_file = 512',
            'num_logs = 10',
            'max_log_file_action = ROTATE',
            'space_left_action = SYSLOG',
            'admin_space_left_action = SUSPEND',
        ])

    def test_lines_roundtrip_through_verify(self):
        policy = retention.recommended_policy(26_000, SOAK_WRITE_BYTES_PER_HOUR)
        text = '\n'.join(retention.build_auditd_conf_lines(policy)) + '\n'
        result = retention.verify_auditd_conf(text, SOAK_WRITE_BYTES_PER_HOUR)
        self.assertEqual(result['max_log_file_mb'], policy['max_log_file_mb'])
        self.assertEqual(result['num_logs'], policy['num_logs'])
        self.assertAlmostEqual(result['retention_hours'],
                               policy['retention_hours'], places=2)


class ParseAuditdConfTest(unittest.TestCase):
    def test_comments_quotes_and_inline_comments(self):
        text = """\
# 注释行
max_log_file = 512   # 512 MiB
num_logs=10
space_left_action = "SYSLOG"
broken line without equals
"""
        conf = retention.parse_auditd_conf(text)
        self.assertEqual(conf['max_log_file'], '512')
        self.assertEqual(conf['num_logs'], '10')
        self.assertEqual(conf['space_left_action'], 'SYSLOG')

    def test_last_value_wins(self):
        conf = retention.parse_auditd_conf('num_logs = 5\nnum_logs = 10\n')
        self.assertEqual(conf['num_logs'], '10')

    def test_verify_old_config_reports_14m42s(self):
        result = retention.verify_auditd_conf(OLD_CONF, SOAK_WRITE_BYTES_PER_HOUR,
                                              conf_path='/etc/audit/auditd.conf')
        self.assertTrue(result['exists'])
        self.assertEqual(result['max_log_file_mb'], 8)
        self.assertEqual(result['num_logs'], 5)
        self.assertEqual(result['total_mb'], 40)
        self.assertAlmostEqual(result['retention_hours'], 0.25, places=2)
        self.assertEqual(result['retention_human'], '14 分 42 秒')
        self.assertFalse(result['meets_min_hours'])
        self.assertTrue(any('只能回看' in item for item in result['warnings']))

    def test_verify_missing_keys_warns(self):
        result = retention.verify_auditd_conf('log_format = RAW\n', SOAK_WRITE_BYTES_PER_HOUR)
        self.assertIsNone(result['max_log_file_mb'])
        self.assertIsNone(result['num_logs'])
        self.assertTrue(any('缺少 max_log_file' in item for item in result['warnings']))
        self.assertTrue(any('缺少 num_logs' in item for item in result['warnings']))

    def test_verify_bad_actions_warn(self):
        text = 'max_log_file = 64\nnum_logs = 3\nmax_log_file_action = NONE\n'
        result = retention.verify_auditd_conf(text, SOAK_WRITE_BYTES_PER_HOUR)
        joined = '；'.join(result['warnings'])
        self.assertIn('max_log_file_action', joined)
        self.assertIn('space_left_action', joined)
        self.assertIn('admin_space_left_action', joined)

    def test_verify_with_disk_budget_recommendation(self):
        result = retention.verify_auditd_conf(
            OLD_CONF, SOAK_WRITE_BYTES_PER_HOUR, disk_free_mb=26_000)
        self.assertIn('recommended', result)
        self.assertTrue(result['within_disk_budget'])  # 40 MiB 远小于 2.6 GiB 预算


class RetentionCliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='aegis-retention-')
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _run(self, argv):
        out = io.StringIO()
        with redirect_stdout(out):
            code = retention.main(argv)
        return code, out.getvalue()

    def test_plan_prints_json(self):
        code, output = self._run(
            ['plan', '--write-mbps', '163', '--disk-free-mb', '26000'])
        self.assertEqual(code, 0)
        data = json.loads(output)
        self.assertEqual(data['command'], 'plan')
        self.assertIn('max_log_file_mb', data)
        self.assertIn('num_logs', data)
        self.assertIn('retention_hours', data)
        self.assertLessEqual(data['total_mb'], data['disk_budget_mb'] + 1e-6)

    def test_plan_accepts_bytes_per_hour(self):
        code, output = self._run(
            ['plan', '--write-bytes-per-hour', str(SOAK_WRITE_BYTES_PER_HOUR),
             '--disk-free-mb', '26000'])
        self.assertEqual(code, 0)
        data = json.loads(output)
        self.assertAlmostEqual(data['write_mib_per_hour'], 163.21, places=1)

    def test_plan_invalid_rate_returns_2(self):
        code, output = self._run(
            ['plan', '--write-mbps', '0', '--disk-free-mb', '26000'])
        self.assertEqual(code, 2)
        self.assertIn('error', json.loads(output))

    def test_verify_missing_conf_returns_1(self):
        missing = os.path.join(self.tmp, 'nope.conf')
        code, output = self._run(['verify', '--conf', missing])
        self.assertEqual(code, 1)
        data = json.loads(output)
        self.assertFalse(data['exists'])

    def test_verify_reads_temp_conf(self):
        path = os.path.join(self.tmp, 'auditd.conf')
        with io.open(path, 'w', encoding='utf-8', newline='\n') as handle:
            handle.write(OLD_CONF)
        code, output = self._run(
            ['verify', '--conf', path, '--write-mbps', '163.21'])
        self.assertEqual(code, 0)
        data = json.loads(output)
        self.assertEqual(data['conf'], path)
        self.assertEqual(data['max_log_file_mb'], 8)
        self.assertEqual(data['num_logs'], 5)
        self.assertFalse(data['meets_min_hours'])


class SetAuditRetentionScriptTest(unittest.TestCase):
    """静态契约：脚本关键行为不靠"跑一遍 bash"才能保证（Windows 无 auditd）。"""

    @classmethod
    def setUpClass(cls):
        if not os.path.isfile(SCRIPT):
            raise unittest.SkipTest('脚本尚未创建：%s' % SCRIPT)
        with io.open(SCRIPT, 'r', encoding='utf-8', errors='replace') as handle:
            cls.text = handle.read()

    def test_has_strict_bash_header(self):
        self.assertTrue(self.text.startswith('#!'), '缺少 shebang')
        self.assertIn('set -euo pipefail', self.text)
        self.assertNotIn('\r\n', self.text, '脚本必须是 LF 换行（bash 在 Linux 上运行）')

    def test_defaults_are_512_and_10(self):
        self.assertIn('MAX_MB=512', self.text)
        self.assertIn('NUM_LOGS=10', self.text)

    def test_supports_dry_run_and_revert(self):
        self.assertIn('--dry-run', self.text)
        self.assertIn('--revert', self.text)

    def test_backs_up_before_modifying(self):
        self.assertIn('BACKUP_DIR=/var/backups', self.text)
        self.assertIn('aegis-auditd.conf.', self.text)
        self.assertIn('date +%Y%m%d%H%M%S', self.text)
        self.assertIn('cp -a', self.text)

    def test_never_clears_rules(self):
        for key in retention.CONF_KEYS:
            self.assertIn(key, self.text)
        # 注释里可以写"绝不执行 auditctl -D"，但任何非注释行都不许真的执行它
        for line in self.text.splitlines():
            stripped = line.strip()
            if stripped.startswith('#'):
                continue
            self.assertNotIn('auditctl -D', stripped,
                             '不允许清空审计规则：%s' % stripped)

    def test_restart_with_fallback_and_verification(self):
        self.assertIn('systemctl restart auditd', self.text)
        self.assertIn('service auditd restart', self.text)
        self.assertIn('auditctl -s', self.text)
        self.assertIn('auditctl -l', self.text)
        self.assertIn('systemctl is-active auditd', self.text)


if __name__ == '__main__':
    unittest.main(verbosity=2)
