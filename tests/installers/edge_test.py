# edge_test.py|tests/installers/edge_test.py|rev 4.1.0
"""Check the generated HTTPS and DNS artifacts without changing local services."""
from pathlib import Path
import sys
import subprocess
import tempfile
import tomllib
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'installers/native'))
import edge
import dns

EXAMPLES = ROOT / 'examples/installers'
CENTRAL = tomllib.loads((EXAMPLES / 'central.toml').read_text())


class EdgeTest(unittest.TestCase):
    def test_managed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            edge.stage(root, CENTRAL)
            profile = root / edge.CONFIG
            result = profile.read_text()
            self.assertEqual(result, (EXAMPLES / 'generated/netbranch.Caddyfile').read_text())
            self.assertEqual((root / edge.UNIT).read_text(), (EXAMPLES / 'generated/netbranch-caddy.service').read_text())
            self.assertEqual(result.count('eab example-eab-id ' + 'A' * 43), 1)
            self.assertEqual(result.count('https://acme.zerossl.com/v2/DV90'), 1)
            self.assertIn('admin off', result)
            self.assertIn('default_bind 0.0.0.0', result)
            self.assertEqual(profile.stat().st_mode & 0o777, 0o640)
            self.assertNotIn(CENTRAL['zerossl_eab_hmac'], (root / edge.UNIT).read_text())

    def test_direct_render_inherits_domain(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            recipe = root / 'central.toml'
            text = (EXAMPLES / 'central.toml').read_text()
            recipe.write_text('\n'.join(row for row in text.splitlines() if not row.startswith('public_url =')))
            recipe.chmod(0o600)
            subprocess.run([sys.executable, '-IB', edge.__file__, 'render', '--config', recipe, '--root', root],
                           check=True, timeout=120)
            self.assertIn('connect.wavenet.zone', (root / edge.CONFIG).read_text())

    def test_invalid_bindings(self):
        for changes in (dict(zerossl_eab_kid=''), dict(zerossl_eab_hmac=''),
                        dict(zerossl_eab_hmac='', zerossl_eab_kid=''),
                        dict(zerossl_eab_hmac='A' * 17), dict(zerossl_eab_hmac='A' * 42 + 'B'),
                        dict(zerossl_eab_kid='id\nother'), dict(zerossl_eab_hmac='A' * 43 + '=='),
                        dict(email=''), dict(public_url='https://nb.wave.lan')):
            with self.subTest(keys=tuple(changes)), self.assertRaises(ValueError):
                edge.render(dict(CENTRAL, **changes))

    def test_paste_provider_value(self):
        cfg = dict(CENTRAL, zerossl_eab_kid='abc', zerossl_eab_hmac='+/' * 21 + 'A=')
        self.assertIn('eab abc ' + '-_' * 21 + 'A\n', edge.render(cfg))

    def test_existing_proxy(self):
        other = dict(CENTRAL, https_mode='existing')
        for key in ('zerossl_eab_kid', 'zerossl_eab_hmac', 'email'):
            other.pop(key)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            edge.stage(root, other)
            self.assertFalse((root / edge.UNIT).exists())
            self.assertNotIn('eab ', (root / edge.CONFIG).read_text())

    def test_examples_are_inert(self):
        with mock.patch.object(edge.os, 'geteuid', return_value=0), mock.patch.object(edge, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'replace the example ZeroSSL'):
                edge.install(CENTRAL, None)
            run.assert_not_called()

    def test_matching_backend(self):
        version = 'installed 5.1.8-1pdns.ubuntu26.04'
        with mock.patch.object(dns.subprocess, 'check_output', return_value=version) as installed, \
                mock.patch.object(dns.shutil, 'which', return_value='/usr/bin/psql'), \
                mock.patch.object(dns, 'run') as run:
            dns.verify_packages()
            self.assertEqual(run.call_count, 1)
            installed.side_effect = [version, 'installed 5.1.7-1pdns.ubuntu26.04']
            with self.assertRaisesRegex(ValueError, 'versions differ'):
                dns.verify_packages()
            installed.side_effect = ['installed 4.9.0']
            with self.assertRaisesRegex(ValueError, '5.1'):
                dns.verify_packages()

    def test_dns_fetchers_and_key_change(self):
        for tool in ('wget', 'curl'):
            with self.subTest(tool=tool), tempfile.TemporaryDirectory() as temp, \
                    mock.patch.object(dns.shutil, 'which', side_effect=lambda name: name == tool), \
                    mock.patch.object(dns, 'run') as run:
                root = Path(temp)
                (root / 'key.asc').write_bytes(b'invalid')
                with self.assertRaisesRegex(ValueError, 'key changed'):
                    dns.acquire_packages(root)
                self.assertEqual(run.call_count, 1)
                self.assertEqual(run.call_args.args[:2], (tool, '-4'))


if __name__ == '__main__':
    unittest.main()
