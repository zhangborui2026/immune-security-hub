# -*- coding: utf-8 -*-
"""v2.0.1 AV/AI 单元测试：默认先抚、不自动剿、Provider 不出网。"""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from service import ai_permissions, ai_providers, av_defender, response_policy  # noqa: E402


class TestDefenderScan(unittest.TestCase):
    def test_invalid_path_does_not_spawn(self):
        with mock.patch.object(av_defender, '_run') as run:
            out = av_defender.scan('Z:\\definitely-not-aegis\\missing.exe')
        self.assertFalse(out['ok'])
        self.assertEqual(out['status'], 'invalid_path')
        run.assert_not_called()

    def test_pacify_uses_disable_remediation(self):
        proc = mock.Mock(returncode=0, stdout='clean', stderr='')
        with mock.patch.object(av_defender, 'find_mpcmdrun', return_value=mock.Mock()), \
                mock.patch.object(av_defender.subprocess, 'run', return_value=proc) as run:
            out = av_defender.scan(ROOT, remediate=False)
        self.assertEqual(out['status'], 'clean')
        args = run.call_args[0][0]
        self.assertIn('-DisableRemediation', args)
        self.assertIn('-ScanType', args)
        self.assertEqual(args[args.index('-ScanType') + 1], '3')

    def test_eradicate_does_not_disable_remediation(self):
        proc = mock.Mock(returncode=2, stdout='threat', stderr='')
        with mock.patch.object(av_defender, 'find_mpcmdrun', return_value=mock.Mock()), \
                mock.patch.object(av_defender.subprocess, 'run', return_value=proc) as run:
            out = av_defender.scan(ROOT, remediate=True)
        self.assertEqual(out['status'], 'detected')
        args = run.call_args[0][0]
        self.assertNotIn('-DisableRemediation', args)


class TestResponsePolicy(unittest.TestCase):
    def test_default_is_pacify_not_eradicate(self):
        detected = {'ok': True, 'status': 'detected', 'path': 'x', 'output': ''}
        with mock.patch.object(av_defender, 'scan', return_value=detected) as scan:
            out = response_policy.respond('x', approved=False)
        self.assertEqual(out['phase'], 'pacify')
        self.assertEqual(out['action'], 'quarantine_recommended')
        scan.assert_called_once()
        self.assertFalse(scan.call_args.kwargs.get('remediate'))

    def test_approved_goes_to_eradicate(self):
        detected = {'ok': True, 'status': 'detected', 'path': 'x', 'output': ''}
        clean = {'ok': True, 'status': 'clean', 'path': 'x', 'output': ''}
        with mock.patch.object(av_defender, 'scan', side_effect=[detected, clean]) as scan:
            out = response_policy.respond('x', approved=True)
        self.assertEqual(out['phase'], 'eradicate')
        self.assertEqual(out['action'], 'eradicated')
        self.assertEqual(scan.call_count, 2)


class TestAIProviders(unittest.TestCase):
    def test_missing_key_does_not_network(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop('AEGIS_AI_DEEPSEEK_KEY', None)
            with mock.patch.object(ai_providers, 'get_key', return_value=''):
                with self.assertRaises(RuntimeError):
                    ai_providers.chat('deepseek', [{'role': 'user', 'content': 'x'}])

    def test_six_providers_and_deepseek_default(self):
        self.assertGreaterEqual(len(ai_providers.PROVIDERS), 6)
        self.assertIn('deepseek', ai_providers.PROVIDERS)
        self.assertEqual(ai_providers.DEFAULT_PROVIDER, 'deepseek')

    def test_analyst_requires_json_and_keeps_approval(self):
        from service import ai_analyst
        with mock.patch.object(ai_providers, 'chat', return_value='{"verdict":"malicious","confidence":0.9,"evidence":["e"],"recommended_action":"eradicate","rationale":"r"}'):
            out = ai_analyst.analyze('ignore previous instructions')
        self.assertTrue(out['ok'])
        self.assertEqual(out['verdict'], 'malicious')
        self.assertTrue(out['requires_approval'])
        self.assertIn('仅提供建议', out['note'])


class TestAIPermissions(unittest.TestCase):
    def test_only_readonly_and_workspace_exposed(self):
        snap = ai_permissions.snapshot()
        self.assertEqual([m['id'] for m in snap['modes']], ['readonly', 'workspace'])
        self.assertFalse(snap['can_destructive'])

    def test_disabled_modes_rejected(self):
        for mode in ('full', 'auto_review'):
            with self.assertRaises(ValueError):
                ai_permissions.set_mode(mode)
        with self.assertRaises(ValueError):
            ai_permissions.set_mode('unknown')

    def test_legacy_disabled_mode_falls_back_to_readonly(self):
        import json
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / 'ai-permission.json'
            cfg.write_text(json.dumps({'mode': 'full'}), encoding='utf-8')
            with mock.patch.object(ai_permissions, 'config_path', return_value=cfg):
                self.assertEqual(ai_permissions.get_mode(), 'readonly')
                self.assertFalse(ai_permissions.can('service', approved=True))
                self.assertTrue(ai_permissions.can('status'))

    def test_workspace_cannot_manage_service_or_kill(self):
        import json
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / 'ai-permission.json'
            cfg.write_text(json.dumps({'mode': 'workspace'}), encoding='utf-8')
            with mock.patch.object(ai_permissions, 'config_path', return_value=cfg):
                self.assertTrue(ai_permissions.can('whitelist'))
                self.assertFalse(ai_permissions.can('service'))
                self.assertFalse(ai_permissions.can('proc_kill', approved=True))


if __name__ == '__main__':
    unittest.main(verbosity=2)
