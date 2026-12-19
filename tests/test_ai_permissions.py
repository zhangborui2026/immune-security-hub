# -*- coding: utf-8 -*-
"""内置智能体权限的持久化、降级与动作矩阵测试（v2.0.3）。"""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from service import ai_permissions


READONLY_ACTIONS = {'read', 'status', 'metrics', 'alerts', 'logs', 'civ', 'processes', 'report'}
WORKSPACE_ACTIONS = READONLY_ACTIONS | {'scan', 'whitelist', 'config'}
FORBIDDEN_ACTIONS = {'service', 'task', 'proc_kill', 'eradicate', 'unknown'}


class TestAiPermissions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='aegis-ai-perm-')
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        patcher = mock.patch.object(ai_permissions, '_home', return_value=self.home)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.config = self.home / ai_permissions.CONFIG_NAME
        self.audit = self.home / ai_permissions.AUDIT_NAME

    def write_mode(self, mode):
        self.config.write_text(json.dumps({'mode': mode}), encoding='utf-8')

    def test_default_is_readonly_when_no_config(self):
        self.assertEqual(ai_permissions.get_mode(), 'readonly')
        self.assertEqual(ai_permissions.snapshot()['mode'], 'readonly')

    def test_set_mode_roundtrip_writes_config_and_audit(self):
        result = ai_permissions.set_mode('workspace', actor='unit-test')
        self.assertEqual(result, {'mode': 'workspace', 'label': '工作区内修改'})
        self.assertEqual(ai_permissions.get_mode(), 'workspace')
        data = json.loads(self.config.read_text(encoding='utf-8'))
        self.assertEqual(data['mode'], 'workspace')
        self.assertIn('updated_at', data)
        lines = [json.loads(line) for line in self.audit.read_text(encoding='utf-8').splitlines()]
        self.assertEqual(lines[-1]['actor'], 'unit-test')
        self.assertEqual(lines[-1]['mode'], 'workspace')
        self.assertFalse((self.home / 'ai-permission.tmp').exists())

        ai_permissions.set_mode('readonly', actor='unit-test')
        self.assertEqual(ai_permissions.get_mode(), 'readonly')
        lines = [json.loads(line) for line in self.audit.read_text(encoding='utf-8').splitlines()]
        self.assertEqual([item['mode'] for item in lines], ['workspace', 'readonly'])

    def test_disabled_and_unknown_modes_are_rejected_without_side_effects(self):
        for mode in ('full', 'auto_review', 'unknown', '', ' ', None):
            with self.assertRaises(ValueError) as ctx:
                ai_permissions.set_mode(mode)
            self.assertIn('权限模式', str(ctx.exception))
        self.assertFalse(self.config.exists())
        self.assertFalse(self.audit.exists())
        self.assertEqual(ai_permissions.get_mode(), 'readonly')

    def test_rejected_mode_does_not_change_existing_mode(self):
        ai_permissions.set_mode('workspace')
        with self.assertRaises(ValueError):
            ai_permissions.set_mode('full')
        self.assertEqual(ai_permissions.get_mode(), 'workspace')
        self.assertEqual(json.loads(self.config.read_text(encoding='utf-8'))['mode'], 'workspace')

    def test_legacy_disabled_or_corrupt_config_falls_back_to_readonly(self):
        for mode in ('full', 'auto_review', 'bogus', '', None):
            self.write_mode(mode)
            self.assertEqual(ai_permissions.get_mode(), 'readonly', mode)
        self.config.write_text('{broken json', encoding='utf-8')
        self.assertEqual(ai_permissions.get_mode(), 'readonly')
        self.config.write_text(json.dumps({'other': 'value'}), encoding='utf-8')
        self.assertEqual(ai_permissions.get_mode(), 'readonly')

    def test_legacy_full_config_is_upgraded_when_user_picks_workspace(self):
        self.write_mode('full')
        self.assertEqual(ai_permissions.get_mode(), 'readonly')
        ai_permissions.set_mode('workspace')
        self.assertEqual(ai_permissions.get_mode(), 'workspace')

    def test_readonly_action_matrix(self):
        self.write_mode('readonly')
        for action in READONLY_ACTIONS:
            self.assertTrue(ai_permissions.can(action), action)
        for action in FORBIDDEN_ACTIONS | {'scan', 'whitelist', 'config'}:
            self.assertFalse(ai_permissions.can(action), action)
            self.assertFalse(ai_permissions.can(action, approved=True), action)

    def test_workspace_action_matrix_never_grants_destructive_actions(self):
        self.write_mode('workspace')
        for action in WORKSPACE_ACTIONS:
            self.assertTrue(ai_permissions.can(action), action)
        for action in FORBIDDEN_ACTIONS:
            self.assertFalse(ai_permissions.can(action), action)
            self.assertFalse(ai_permissions.can(action, approved=True), action)

    def test_snapshot_exposes_only_readonly_and_workspace(self):
        snap = ai_permissions.snapshot()
        self.assertEqual([item['id'] for item in snap['modes']], ['readonly', 'workspace'])
        self.assertEqual([item['label'] for item in snap['modes']], ['仅可查看', '工作区内修改'])
        self.assertEqual([item['rank'] for item in snap['modes']], [0, 1])
        self.assertFalse(snap['can_destructive'])
        self.assertNotIn('完全权限', json.dumps(snap, ensure_ascii=False))
        self.assertNotIn('自动审查', json.dumps(snap, ensure_ascii=False))
        self.assertIn('内置智能体', snap['modes'][0]['desc'])


if __name__ == '__main__':
    unittest.main(verbosity=2)