# -*- coding: utf-8 -*-
"""service.config 单测：严格校验 + 按基线回滚（自愈第 2 项）。"""
from __future__ import annotations

import json
import logging
import sys
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from service import config as cfg_mod
from service.config import ConfigError, EngineConfig
from service.paths import Layout


def _logger() -> logging.Logger:
    """安静但仍记录错误的 logger（避免测试输出噪音）。"""
    logger = logging.getLogger('test.service.config')
    logger.handlers = [logging.NullHandler()]
    logger.propagate = False
    logger.setLevel(logging.DEBUG)
    return logger


class TestValidation(unittest.TestCase):
    def test_default_config_is_valid(self):
        config = cfg_mod.default_config()
        self.assertEqual(config.version, cfg_mod.CONFIG_VERSION)
        self.assertFalse(config.sysmon_reapply, '默认不得自动重装 Sysmon 配置（红线）')
        self.assertTrue(config.include_image_load, '默认开启 ImageLoad，确保 R7 可达')
        self.assertEqual(config.log_level, 'INFO')

    def test_unknown_key_rejected(self):
        raw = cfg_mod.default_config().to_dict()
        raw['evil'] = 1
        with self.assertRaises(ConfigError) as ctx:
            cfg_mod.config_from_mapping(raw)
        self.assertIn('未知配置键', str(ctx.exception))

    def test_missing_key_rejected(self):
        raw = cfg_mod.default_config().to_dict()
        raw.pop('heartbeat_seconds')
        with self.assertRaises(ConfigError) as ctx:
            cfg_mod.config_from_mapping(raw)
        self.assertIn('缺少配置键', str(ctx.exception))

    def test_bool_is_not_number(self):
        raw = cfg_mod.default_config().to_dict()
        raw['poll_seconds'] = True
        with self.assertRaises(ConfigError):
            cfg_mod.config_from_mapping(raw)

    def test_out_of_range_rejected(self):
        raw = cfg_mod.default_config().to_dict()
        raw['poll_seconds'] = 999.0
        with self.assertRaises(ConfigError) as ctx:
            cfg_mod.config_from_mapping(raw)
        self.assertIn('越界', str(ctx.exception))

    def test_log_level_validated(self):
        raw = cfg_mod.default_config().to_dict()
        raw['log_level'] = 'LOUD'
        with self.assertRaises(ConfigError):
            cfg_mod.config_from_mapping(raw)

    def test_digest_validated(self):
        raw = cfg_mod.default_config().to_dict()
        raw['sysmon_config_sha256'] = 'xyz'
        with self.assertRaises(ConfigError):
            cfg_mod.config_from_mapping(raw)

    def test_digest_lowercased(self):
        raw = cfg_mod.default_config().to_dict()
        raw['sysmon_config_sha256'] = 'A' * 64
        self.assertEqual(cfg_mod.config_from_mapping(raw).sysmon_config_sha256, 'a' * 64)


class TestFileIo(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.layout = Layout(repo_root=ROOT, home=Path(self._tmp.name))
        self.layout.ensure_dirs()

    def test_write_load_roundtrip(self):
        config = cfg_mod.default_config(poll_seconds=1.5)
        cfg_mod.write_config_file(self.layout.config_path, config)
        self.assertEqual(cfg_mod.load_config_file(self.layout.config_path), config)

    def test_digest_ignores_formatting(self):
        config = cfg_mod.default_config()
        cfg_mod.write_config_file(self.layout.config_path, config)
        first = cfg_mod.config_digest(cfg_mod.load_config_file(self.layout.config_path))
        # 用不同缩进重写同一份配置 → 语义摘要不变
        self.layout.config_path.write_text(
            json.dumps(config.to_dict(), ensure_ascii=False), encoding='utf-8')
        second = cfg_mod.config_digest(cfg_mod.load_config_file(self.layout.config_path))
        self.assertEqual(first, second)

    def test_load_rejects_broken_json(self):
        self.layout.config_path.write_text('{not json', encoding='utf-8')
        with self.assertRaises(ConfigError):
            cfg_mod.load_config_file(self.layout.config_path)

    def test_load_missing_file_raises(self):
        with self.assertRaises(ConfigError):
            cfg_mod.load_config_file(self.layout.config_path)

    def test_install_config_writes_baseline(self):
        config = cfg_mod.default_config()
        cfg_mod.install_config(self.layout, config)
        self.assertTrue(self.layout.config_path.is_file())
        self.assertTrue(self.layout.baseline_path.is_file())
        self.assertEqual(cfg_mod.config_digest(cfg_mod.load_baseline(self.layout)),
                         cfg_mod.config_digest(config))


class TestRollback(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.layout = Layout(repo_root=ROOT, home=Path(self._tmp.name))
        self.layout.ensure_dirs()
        self.baseline = cfg_mod.default_config(poll_seconds=2.0)
        cfg_mod.install_config(self.layout, self.baseline)
        self.logger = _logger()

    def test_no_drift_when_unchanged(self):
        drift = cfg_mod.check_and_rollback(self.layout, self.logger)
        self.assertFalse(drift.drifted)
        self.assertFalse(drift.restored)
        self.assertEqual(drift.error, '')

    def test_changed_config_rolled_back(self):
        tampered = cfg_mod.default_config(poll_seconds=30.0)
        cfg_mod.write_config_file(self.layout.config_path, tampered)
        drift = cfg_mod.check_and_rollback(self.layout, self.logger)
        self.assertTrue(drift.drifted)
        self.assertTrue(drift.restored)
        self.assertEqual(drift.reason, 'changed')
        self.assertEqual(cfg_mod.load_config_file(self.layout.config_path), self.baseline)

    def test_missing_config_restored(self):
        self.layout.config_path.unlink()
        drift = cfg_mod.check_and_rollback(self.layout, self.logger)
        self.assertEqual(drift.reason, 'missing')
        self.assertTrue(drift.restored)
        self.assertTrue(self.layout.config_path.is_file())

    def test_corrupt_config_restored(self):
        self.layout.config_path.write_text('{broken', encoding='utf-8')
        drift = cfg_mod.check_and_rollback(self.layout, self.logger)
        self.assertEqual(drift.reason, 'invalid')
        self.assertTrue(drift.restored)
        self.assertEqual(cfg_mod.load_config_file(self.layout.config_path), self.baseline)

    def test_missing_baseline_reports_error(self):
        self.layout.baseline_path.unlink()
        drift = cfg_mod.check_and_rollback(self.layout, self.logger)
        self.assertFalse(drift.restored)
        self.assertIn('基线不存在', drift.error)

    def test_corrupt_baseline_reports_error(self):
        self.layout.baseline_path.write_text('{broken', encoding='utf-8')
        drift = cfg_mod.check_and_rollback(self.layout, self.logger)
        self.assertFalse(drift.restored)
        self.assertIn('基线自身非法', drift.error)

    def test_rollback_preserves_baseline(self):
        before = self.layout.baseline_path.read_bytes()
        cfg_mod.write_config_file(self.layout.config_path, cfg_mod.default_config(log_level='DEBUG'))
        cfg_mod.check_and_rollback(self.layout, self.logger)
        self.assertEqual(self.layout.baseline_path.read_bytes(), before)

    def test_extra_key_counts_as_drift(self):
        raw = self.baseline.to_dict()
        raw['surprise'] = True
        self.layout.config_path.write_text(json.dumps(raw, ensure_ascii=False), encoding='utf-8')
        drift = cfg_mod.check_and_rollback(self.layout, self.logger)
        self.assertTrue(drift.drifted)
        self.assertTrue(drift.restored)

    def test_engine_config_is_immutable(self):
        config = EngineConfig()
        with self.assertRaises(FrozenInstanceError):
            config.poll_seconds = 1.0  # type: ignore[misc]


if __name__ == '__main__':
    unittest.main(verbosity=2)
