# file_matrix_test.py|tests/installers/file_matrix_test.py|rev 4.0.0
"""Check full render inventories and private inputs. No network, APT or service activation."""
from itertools import product
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest

REPO = Path(__file__).resolve().parents[2]
EXAMPLES = REPO / 'examples/installers'
NATIVE = REPO / 'installers/native/netbranch-install/netbranch-install'
SYSTEMD = 'usr/local/lib/systemd/system/'
UNITS = SYSTEMD + 'netbranch-'
ORDER = '.service.d/95-netbranch-firewall.conf'
FIREWALL = {'etc/netbranch/firewall.nft', UNITS + 'firewall.service',
            'usr/local/libexec/netbranch/netbranch-firewall.py',
            *(UNITS + item + ORDER for item in ('mesh', 'signal', 'relay'))}
DNS = {SYSTEMD + 'pdns' + ORDER, 'etc/apt/sources.list.d/pdns.list', 'etc/apt/preferences.d/auth-51',
       'etc/powerdns/pdns-netbranch.conf', 'etc/systemd/system/pdns.service.d/90-netbranch.conf',
       'usr/local/share/netbranch/dns/zones.sql'}
HTTPS = {UNITS + 'caddy' + ORDER, 'etc/caddy/netbranch.Caddyfile', 'etc/systemd/system/netbranch-caddy.service'}
CENTRAL = {'etc/netbranch/secrets/mesh/management.key', 'etc/netbranch/secrets/mesh/database.toml',
           'etc/netbranch/secrets/mesh/wrapping.key', 'etc/netbranch/secrets/mesh/wave.link', 'etc/netbranch/secrets/mesh/transport.pem',
           'etc/netbranch/central.toml', 'etc/netbranch/signal.toml', 'etc/netbranch/relay.toml',
           UNITS + 'mesh.service', UNITS + 'signal.service', UNITS + 'relay.service'}
AGENT = {'etc/netbranch/agent.toml', UNITS + 'mesh-agent.service'}


class FileMatrix(unittest.TestCase):
    def render(self, directory, cfg, files):
        src, dest = directory / 'test.toml', directory / 'render'
        src.write_text(''.join(f'{k} = {json.dumps(v)}\n' for k, v in cfg.items()))
        src.chmod(0o600)
        result = subprocess.run([NATIVE, 'render', '--non-interactive', '--config', src,
                                 '--output', dest], text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        for secret in ('AAECAwQF', 'test-writer-fixture', 'A' * 43):
            self.assertNotIn(secret, result.stdout + result.stderr)
        actual = {str(p.relative_to(dest)) for p in dest.rglob('*') if p.is_file()}
        self.assertEqual(actual, files | {'installer.toml'})
        for item in actual:
            p = dest / item
            if item.endswith('.toml'):
                tomllib.loads(p.read_text())
            if item in ('installer.toml', 'etc/netbranch/firewall.nft') or '/secrets/' in item:
                self.assertIn(stat.S_IMODE(p.stat().st_mode), (0o400, 0o600))
            elif item.endswith(('.conf', '.Caddyfile')) and (item in DNS or item in HTTPS):
                if 'systemd/' not in item:
                    self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o640)
            if item.endswith('.service'):
                self.assertNotIn('AF_INET6', p.read_text())
                self.assertNotIn('test-writer-fixture', p.read_text())
                self.assertNotIn('example-eab-id', p.read_text())
        return dest

    def test_coordinator_combinations(self):
        for site, mode, dns, peers, offline in product((0, 1), ('auto', 'existing'), (False, True),
                                                       (False, True), (False, True)):
            with self.subTest(site=site, mode=mode, dns=dns, peers=peers, offline=offline), \
                    tempfile.TemporaryDirectory() as tmp:
                wd = Path(tmp)
                path = wd / 'wave.link'
                path.write_bytes((EXAMPLES / path.name).read_bytes())
                path.chmod(0o600)
                cfg = dict(role='central', site=site, public_url='https://connect.example.org',
                           pairing_file=str(path), https_mode=mode, dns_enabled=dns, all_to_all=peers)
                if mode == 'auto':
                    cfg.update(email='ops@example.org', zerossl_eab_kid='example-eab-id', zerossl_eab_hmac='A'*43)
                if offline:
                    cfg.update(dependencies='offline', source_cache='/srv/offline/proxy')
                if dns:
                    cfg.update(pg_host='db.example.org', pg_password='test-writer-fixture')
                files = CENTRAL | FIREWALL | (DNS if dns else set()) | (HTTPS if mode == 'auto' else {'etc/netbranch/proxy.Caddyfile'})
                dest = self.render(wd, cfg, files)
                rules = (dest / 'etc/netbranch/firewall.nft').read_text()
                self.assertIn('udp dport 3478 accept', rules)
                self.assertEqual('tcp dport { 80, 443 } accept' in rules, mode == 'auto')
                self.assertEqual(f'ip daddr 172.16.{site}.254' in rules, dns)
                self.assertNotIn('5432', rules)
                self.assertNotIn('flush', rules)
                active = tomllib.loads((dest / 'etc/netbranch/central.toml').read_text())
                self.assertEqual(active['issuer'], 'https://login.example.org')
                for key in ('database_file', 'management_key_file', 'wrapping_key_file'):
                    self.assertTrue((dest / active[key].lstrip('/')).is_file())
                self.assertNotIn('mesh_password', active)
                self.assertEqual(active['site'], site)
                self.assertEqual(active['all_to_all'], peers)
                self.assertEqual(active['network'], '100.64.0.0/10')
                if dns:
                    self.assertIn(f'local-address=172.16.{site}.254\n',
                                  (dest / 'etc/powerdns/pdns-netbranch.conf').read_text())
                if mode == 'existing':
                    self.assertNotIn('eab ', (dest / 'etc/netbranch/proxy.Caddyfile').read_text())

    def test_join_combinations(self):
        for machine, offline in product((False, True), repeat=2):
            with self.subTest(machine=machine, offline=offline), tempfile.TemporaryDirectory() as tmp:
                wd = Path(tmp)
                cfg = dict(role='join', endpoint='192.0.2.147:51820', label='test-agent')
                files = set(AGENT)
                if machine:
                    path = wd / 'build.invite'
                    path.write_bytes((EXAMPLES / path.name).read_bytes())
                    path.chmod(0o600)
                    cfg.update(invitation_file=str(path))
                    files.add('etc/netbranch/secrets/agent/build.invite')
                else:
                    files.add('usr/local/bin/netbranch')
                    cfg.update(coordinator='https://connect.example.org')
                if offline:
                    cfg.update(dependencies='offline', source_cache='/srv/offline/proxy')
                dest = self.render(wd, cfg, files)
                agent = tomllib.loads((dest / 'etc/netbranch/agent.toml').read_text())
                self.assertEqual(agent['endpoint'], cfg['endpoint'])
                self.assertEqual(agent['label'], cfg['label'])
                self.assertEqual(agent['role'], 'machine' if machine else 'human')
                self.assertEqual(agent['coordinator'], 'https://connect.example.org')

    def test_package_inventory(self):
        roles = json.loads((REPO / 'installers/native/mesh/roles.json').read_text())['packages']
        profiles = set()
        for package, members in roles.items():
            for member in members:
                if member in ('readers', 'site-manager', 'approval-client', 'station-leaf-verification'):
                    continue
                cfg = tomllib.loads((EXAMPLES / (member + '.toml')).read_text())
                self.assertEqual(cfg['role'], member, package)
                self.assertTrue({'network', 'dependencies', 'packages', 'manifest_sha256'} <= cfg.keys())
                profiles.add(member)
        self.assertEqual(len(profiles), 8)


if __name__ == '__main__':
    unittest.main()
