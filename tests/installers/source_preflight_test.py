#!/usr/bin/python3 -IB
# source_preflight_test.py|tests/installers/source_preflight_test.py|rev 4.0.0
"""Exercise a failing staged agent on a disposable Ubuntu 26.04 guest."""
import importlib.util
import os
import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('source', REPO / 'installers/native/source.py')
source = importlib.util.module_from_spec(spec)
spec.loader.exec_module(source)


@unittest.skipUnless(os.geteuid() == 0, 'use a disposable guest as root')
class Preflight(unittest.TestCase):
    def test_git_status_does_not_publish_a_root_index(self):
        with tempfile.TemporaryDirectory(dir='/root') as tmp:
            repo = Path(tmp)
            subprocess.run(['git', 'init', '-q', '-b', 'main', repo], check=True)
            path = repo / 'tracked'
            path.write_bytes(b'unchanged')
            subprocess.run(['git', '-C', repo, 'add', 'tracked'], check=True)
            index = repo / '.git/index'
            before = index.stat()
            # Changed timestamp, identical content. Git can refresh the stat cache.
            os.utime(path, (1234567890, 1234567890))
            with patch.object(source, 'REPO', repo):
                self.assertIn('tracked', source.git('status', '--porcelain'))
                self.assertEqual(index.stat().st_ino, before.st_ino)
                self.assertEqual(index.stat().st_mtime_ns, before.st_mtime_ns)
                path.write_bytes(b'changed')
                self.assertEqual(source.git('diff', '--name-only'), 'tracked')

    def test_legacy_agent_cannot_deploy(self):
        with tempfile.TemporaryDirectory(dir='/root') as tmp:
            work = Path(tmp)
            root = work / 'build'
            (root / 'work').mkdir(parents=True)
            cfg, token = source.inputs(dict(role='join', coordinator='https://connect.example.org',
                                           dependencies='offline', endpoint='192.0.2.11:51820', go_bin='/usr/bin/false'), 'join', False)
            def stage_agent(cfg, rev, root, account):
                binary = root / 'usr/local/libexec/netbranch/netbranch-mesh-agent'
                source.write(binary, """#!/bin/sh
test "$1" = '-action' && test "$2" = 'check-v6' && test "$3" = '-config' || exit 0
test -r "$4" || exit 0
exit 2
""", 0o755)
                return 'fixture'

            def fake_git(*args):
                return '' if args[0] == 'status' else 'a' * 40

            with (patch.object(source, 'BUILD', root),
                  patch.object(source, 'RECEIPT', work / 'receipt.json'),
                  patch.object(source, 'git', fake_git),
                  patch.object(source, 'ensure_account'),
                  patch.object(source, 'disk_budget'),
                  patch.object(source, 'compile_sources', stage_agent),
                  patch.object(source, 'deploy') as deploy,
                  patch.object(source, 'activate') as activate):
                with self.assertRaisesRegex(ValueError, 'rejected check-v6'):
                    source.install_sources(cfg, token, False)
                deploy.assert_not_called()
                activate.assert_not_called()
                self.assertFalse(source.RECEIPT.exists())
                self.assertFalse(list((root / 'work').iterdir()))
                self.assertFalse(list((root / 'transactions').glob('*/rootfs')))


if __name__ == '__main__':
    unittest.main()
