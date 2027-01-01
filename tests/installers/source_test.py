#!/usr/bin/python3 -IB
# source_test.py|tests/installers/source_test.py|rev 4.1.0
"""Run in the Ubuntu 26.04 guest, without a privileged installation or a live issuer."""
import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest
import uuid

REPO = Path(__file__).resolve().parents[2]
INSTALL = REPO / 'installers/install'
COMMAND = [sys.executable, '-IB', str(INSTALL)]
if '--native' in sys.argv:
    sys.argv.remove('--native')
    COMMAND = [str(REPO / 'installers/native/netbranch-install/netbranch-install')]
EXAMPLES = REPO / 'examples/installers'


class SourceInstaller(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / 'rootfs'
        for name in ('wave.link', 'build.invite', 'central.toml', 'join.toml', 'server.toml'):
            file = self.base / name
            file.write_text((EXAMPLES / name).read_text().replace('/root/', str(self.base) + '/'))
            if name in ('join.toml', 'server.toml'):
                file.write_text(file.read_text().replace('endpoint = ""', 'endpoint = "192.0.2.55:51820"'))
            file.chmod(0o600)

    def execute(self, name, action='render', *, code=0):
        argv = [*COMMAND, action, '--config', self.base / name,
                '--non-interactive', '--json']
        if action == 'render':
            argv.extend(['--output', self.root])
        result = subprocess.run(argv, text=True, capture_output=True)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertNotIn('AAECAwQF', result.stdout + result.stderr)
        return result

    def test_public_domain_default_and_override(self):
        join = self.base / 'join.toml'
        raw = 'role = "join"\nendpoint = "192.0.2.55:51820"\n'
        join.write_text(raw)
        result = self.execute('join.toml', 'plan')
        self.assertEqual(json.loads(result.stdout)['coordinator'], 'https://connect.wavenet.zone')
        join.write_text(raw + 'public_domain = "example.org"\n')
        self.execute('join.toml')
        cfg = tomllib.loads((self.root / 'etc/netbranch/agent.toml').read_text())
        self.assertEqual(cfg['coordinator'], 'https://connect.example.org')
        self.assertNotIn('public_domain', cfg)
        join.write_text(raw + 'public_domain = "wave.lan"\n')
        self.execute('join.toml', 'plan', code=2)

    def test_central_default_with_wave_link(self):
        central = self.base / 'central.toml'
        raw = '\n'.join(line for line in central.read_text().splitlines()
                        if not line.startswith(('public_domain =', 'public_url =', 'issuer =')))
        central.write_text(raw + '\n')
        self.execute('central.toml')
        cfg = tomllib.loads((self.root / 'etc/netbranch/central.toml').read_text())
        self.assertEqual(cfg['public_url'], 'https://connect.wavenet.zone')
        self.assertEqual(cfg['issuer'], 'https://login.example.org')
        self.assertNotIn('public_domain', cfg)
        self.assertIn('connect.wavenet.zone', (self.root / 'etc/caddy/netbranch.Caddyfile').read_text())
        self.assertIn('wave.lan', (self.root / 'usr/local/share/netbranch/dns/zones.sql').read_text())

    def test_central_plan(self):
        result = self.execute('central.toml', 'plan')
        self.assertEqual(json.loads(result.stdout)['coordinator'], 'https://connect.example.org')
        self.assertFalse(self.root.exists())

    def test_central_render(self):
        self.execute('central.toml')
        cfg = tomllib.loads((self.root / 'etc/netbranch/central.toml').read_text())
        self.assertEqual(cfg['network'], '100.64.0.0/10')
        self.assertTrue(cfg['all_to_all'])
        self.assertEqual(cfg['issuer'], 'https://login.example.org')
        self.assertNotIn('pg_password', cfg)
        self.assertNotIn('zerossl_eab_hmac', cfg)
        self.assertEqual((self.root / cfg['pairing_file'][1:]).stat().st_mode & 0o777, 0o400)

    def test_caddy_settings_and_role_separation(self):
        file = self.base / 'central.toml'
        original = file.read_text()
        for field in ('email', 'zerossl_eab_kid', 'zerossl_eab_hmac'):
            file.write_text('\n'.join(line for line in original.splitlines() if not line.startswith(field + ' =')))
            rejected = self.execute('central.toml', 'plan', code=2)
            self.assertIn(field, rejected.stderr)
        file.write_text(original.replace('caddy_source_zip = ""', 'caddy_source_zip = "relative.zip"'))
        self.execute('central.toml', 'plan', code=2)
        file.write_text(original + 'coordinator = "https://connect.example.org"\n')
        self.execute('central.toml', 'plan', code=2)
        self.assertFalse(self.root.exists())

    def test_offline_bundle_paths(self):
        proxy = self.base / 'proxy'
        proxy.mkdir()
        zipfile = self.base / 'sources/caddy-2.11.9.zip'
        zipfile.parent.mkdir()
        # Planning resolves paths without accepting this file for installation.
        zipfile.touch()
        file = self.base / 'central.toml'
        content = file.read_text().replace('source_cache = ""', f'source_cache = "{proxy}"')
        file.write_text(content)
        result = json.loads(self.execute('central.toml', 'plan').stdout)
        self.assertEqual(result['dependencies'], 'offline')
        self.assertEqual(result['go_archive'], str(self.base / 'toolchain/go1.26.12.linux-amd64.tar.gz'))
        self.assertEqual(result['caddy_archive'], str(zipfile))
        other = self.base / 'another.zip'
        file.write_text(content.replace('caddy_source_zip = ""', f'caddy_source_zip = "{other}"'))
        self.assertEqual(json.loads(self.execute('central.toml', 'plan').stdout)['caddy_archive'], str(other))

    def test_transport(self):
        self.execute('central.toml')
        etc = self.root / 'etc/netbranch'
        units = self.root / 'usr/local/lib/systemd/system'
        signing_key = etc / 'secrets/mesh/transport.pem'
        self.assertEqual(signing_key.stat().st_mode & 0o777, 0o400)
        der = subprocess.check_output(['openssl', 'pkey', '-in', signing_key, '-pubout', '-outform', 'DER'])
        public_key = base64.b64encode(der[-32:]).decode('ascii')
        for role in ['signal', 'relay']:
            config = tomllib.loads((etc / (role + '.toml')).read_text())
            self.assertEqual(config['public_key'], public_key)
            unit = (units / ('netbranch-' + role + '.service')).read_text()
            self.assertIn('--peer-auth-required', unit)
            self.assertIn('RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK', unit)
            self.assertNotIn('AF_INET6', unit)
            self.assertIn('--peer-auth-public-keys=' + public_key, unit)
            self.assertIn('--peer-auth-hostnames=connect.example.org', unit)
            self.assertNotIn('PRIVATE KEY', unit)
        self.assertIn('--stun-ipv4-only', (units / 'netbranch-relay.service').read_text())
        self.assertIn('--metrics-listen-host=127.0.0.1', (units / 'netbranch-relay.service').read_text())
        self.assertIn('run --port=33074', (units / 'netbranch-signal.service').read_text())

    def test_existing_https_and_policy(self):
        path = self.base / 'central.toml'
        path.write_text(path.read_text().replace('https_mode = "auto"', 'https_mode = "existing"')
                        .replace('all_to_all = true', 'all_to_all = false')
                        .replace('dns_enabled = true', 'dns_enabled = false'))
        self.execute('central.toml')
        self.assertFalse((self.root / 'etc/systemd/system/netbranch-caddy.service').exists())
        self.assertFalse((self.root / 'etc/powerdns/pdns-netbranch.conf').exists())
        self.assertIn('/relay', (self.root / 'etc/netbranch/proxy.Caddyfile').read_text())
        self.assertFalse(tomllib.loads((self.root / 'etc/netbranch/central.toml').read_text())['all_to_all'])

    def test_reusable_recipe(self):
        self.execute('server.toml')
        generated = self.root / 'installer.toml'
        self.assertEqual(generated.stat().st_mode & 0o777, 0o600)
        self.assertIn('#', generated.read_text())
        self.assertNotIn('AAECAwQF', generated.read_text())
        config = tomllib.loads(generated.read_text())
        self.assertTrue(Path(config['invitation_file']).is_file())
        self.execute(generated, 'plan')

    def test_roles(self):
        for command, role in [('join', 'human'), ('server', 'machine')]:
            self.root = self.base / role
            self.execute(command + '.toml')
            cfg = tomllib.loads((self.root / 'etc/netbranch/agent.toml').read_text())
            self.assertEqual(cfg['role'], role)
            self.assertEqual(cfg['coordinator'], 'https://connect.example.org')
            self.assertEqual(uuid.UUID(cfg['installation_id']).version, 4)
            self.assertEqual('invitation_file' in cfg, role == 'machine')
            self.assertTrue((self.root / 'usr/local/lib/systemd/system/netbranch-mesh-agent.service').is_file())

    def test_invalid_inputs(self):
        file = self.base / 'join.toml'
        original = file.read_text()
        for url in ['http://bad.test', 'https://name:pass@bad.test', 'https://bad.test/path',
                    'https://bad.test/', 'https://bad.test:443', 'https://bad.test?redirect=x']:
            file.write_text(original.replace('https://connect.example.org', url))
            self.execute('join.toml', code=2)
            self.assertFalse(self.root.exists())
        file.write_text(original + 'invented = true\n')
        self.execute('join.toml', code=2)
        file.write_text(original)
        file.chmod(0o644)
        self.execute('join.toml', code=2)

    def test_origin_binding_and_secret_encoding(self):
        file = self.base / 'central.toml'
        original = file.read_text()
        file.write_text(original.replace('https://login.example.org', 'https://other.example.org'))
        self.execute('central.toml', 'plan', code=2)
        file.write_text(original)
        link = self.base / 'wave.link'
        link.write_text((self.base / 'build.invite').read_text())
        self.execute('central.toml', 'plan', code=2)
        link.write_text('WAV1.YQ.AAECAwQF\n')
        self.execute('central.toml', 'plan', code=2)
        link.unlink()
        link.symlink_to(self.base / 'build.invite')
        self.execute('central.toml', 'plan', code=2)

    def test_root_collision(self):
        self.root.mkdir()
        sentinel = self.root / 'keep'
        sentinel.write_text('existing')
        self.execute('join.toml', code=2)
        self.assertEqual(sentinel.read_text(), 'existing')


if __name__ == '__main__':
    unittest.main()
