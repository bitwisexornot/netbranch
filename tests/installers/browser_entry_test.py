# browser_entry_test.py|tests/installers/browser_entry_test.py|rev 1.1.0
"""Check browser shortcuts without activating listeners or changing firewall policy."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'installers/native'))
import browser_entry as entry

LAN = b"""site_manager = "https://connect.example.org"
[private]
hostname = "nb-auth.lan"
ip = "172.16.2.254"
"""
PUBLIC = b"""[public]
hostname = "access.example.org"
ip = "192.0.2.13"
interface = "lab0"
"""
BOTH = LAN + PUBLIC


class BrowserEntryTest(unittest.TestCase):
    def test_private_only(self):
        cfg = entry.parse(LAN)
        self.assertFalse(cfg.get('public'))
        with self.assertRaises(ValueError):
            entry.public_args(cfg)
        self.assertEqual(entry.render(cfg, False), entry.render(entry.parse(BOTH), False))
        for name in (b'nb-auth', b'nb-auth.example.org', b'foo.nb-auth.lan', b'nb-auth.lan/path'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                entry.parse(LAN.replace(b'nb-auth.lan', name))

    def test_domain_defaults_and_overrides(self):
        private = b'[private]\nip = "172.16.2.254"\n'
        cfg = entry.parse(private)
        self.assertNotIn('public', cfg)
        self.assertEqual(cfg['site_manager'], 'https://connect.wavenet.zone')
        self.assertEqual(cfg['private']['hostname'], 'nb-auth.wave.lan')
        self.assertIn('nb-auth.wave.lan.', entry.lan_zone(cfg['private']))
        self.assertIn('redir @entry https://connect.wavenet.zone/ 303', entry.render(cfg, False))
        public = b'[public]\nip = "192.0.2.13"\ninterface = "lab0"\n'
        cfg = entry.parse(private + public)
        self.assertEqual(cfg['public']['hostname'], 'access.wavenet.zone')
        cfg = entry.parse(b'public_domain = "example.org"\n' + private + public)
        self.assertEqual(cfg['site_manager'], 'https://connect.example.org')
        self.assertEqual(cfg['public']['hostname'], 'access.example.org')
        self.assertEqual(cfg['private']['hostname'], 'nb-auth.wave.lan')
        for domain in ('wave.lan', 'https://example.org', 'example.org/path', 'bad..zone'):
            with self.subTest(domain=domain), self.assertRaises(ValueError):
                entry.parse(f'public_domain = "{domain}"\n'.encode() + LAN)

    def test_public_port(self):
        self.assertEqual(entry.parse(BOTH)['public']['port'], 9443)
        for port in (1024, 9443, 65535):
            with self.subTest(port=port):
                cfg = entry.parse(BOTH + f'port = {port}\n'.encode())
                self.assertIn(f'https://access.example.org:{port}', entry.render(cfg, True))
        for port in ('1023', '65536', '-1', 'true', '9443.0', '"9443"'):
            with self.subTest(port=port), self.assertRaises(ValueError):
                entry.parse(BOTH + f'port = {port}\n'.encode())

    def test_exact_manager_origin(self):
        for origin in (b'http://connect.example.org', b'https://connect.example.org/',
                       b'https://connect.example.org:9443', b'https://user@connect.example.org',
                       b'https://connect.example.org?next=other', b'https://connect.example.org#part',
                       b'https://connect.lan', b'https://connect.example.org\\nheader X value'):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                entry.parse(BOTH.replace(b'https://connect.example.org', origin))

    def test_required_fields_and_unknown_keys(self):
        for line in BOTH.splitlines(keepends=True):
            if line.startswith((b'ip =', b'interface =')):
                with self.subTest(missing=line), self.assertRaises(ValueError):
                    entry.parse(BOTH.replace(line, b''))
        for pos in (0, len(LAN), len(BOTH)):
            with self.subTest(offset=pos), self.assertRaises(ValueError):
                entry.parse(BOTH[:pos] + b'unknown = true\n' + BOTH[pos:])

    def test_address_and_listener_separation(self):
        for original, invalid in (
            (b'172.16.2.254', (b'127.0.0.1', b'192.0.2.5', b'169.254.23.5', b'::1')),
            (b'192.0.2.13', (b'172.16.2.254', b'0.0.0.0', b'::1')),
            (b'access.example.org', (b'access.lan', b'connect.example.org', b'access.example.org:443',
                                     b'access.example.org\\nbind 0.0.0.0')),
            (b'lab0', (b'', b'lo', b'lab 0', b'lab0\\naccept', b'lab0\\" drop \\"')),
        ):
            for value in invalid:
                with self.subTest(original=original, value=value), self.assertRaises(ValueError):
                    entry.parse(BOTH.replace(original, value))

    def test_fixed_browser_redirect(self):
        cfg = entry.parse(BOTH)
        for public, address, host in ((False, '172.16.2.254', 'nb-auth.lan'),
                                      (True, '192.0.2.13', 'access.example.org:9443')):
            with self.subTest(public=public):
                text = entry.render(cfg, public)
                self.assertIn('https://' + host, text)
                self.assertIn('bind ' + address, text)
                lines = [line.strip() for line in text.splitlines()]
                redirects = [line for line in lines if line.startswith('redir ')]
                self.assertEqual(len(redirects), 1)
                self.assertEqual(redirects[0], 'redir @entry https://connect.example.org/ 303')
                self.assertIn('method GET HEAD', lines)
                self.assertIn('expression `{http.request.uri} == "/"`', lines)
                self.assertEqual('remote_ip 172.16.2.0/24' in lines, not public)
                self.assertIn('Referrer-Policy "no-referrer"', lines)
                self.assertIn('respond 404', lines)
                self.assertNotIn('reverse_proxy', text)
        other = entry.parse(BOTH.replace(b'connect.example.org', b'central.example.org'))
        self.assertIn('redir @entry https://central.example.org/ 303', entry.render(other, True))

    def test_public_unit_has_no_boot_target(self):
        public = entry.unit(True)
        self.assertIn('DynamicUser=yes', public)
        self.assertIn('LoadCredential=public.key:', public)
        self.assertNotIn('CAP_NET_BIND_SERVICE', public)
        self.assertNotIn('[Install]', public)
        self.assertIn('WantedBy=multi-user.target', entry.unit(False))

    def test_status_checks_owner_and_socket(self):
        cfg = entry.parse(BOTH)
        for address, pid, expected in (('192.0.2.13:9443', 12, True),
                                       ('192.0.2.13:9443', 123, False),
                                       ('192.0.2.13:94430', 12, False),
                                       ('0.0.0.0:9443', 12, False)):
            row = f'LISTEN 0 4096 {address} 0.0.0.0:* users:(("caddy",pid={pid},fd=4))'
            with self.subTest(address=address, pid=pid), patch.object(entry, 'run', side_effect=['12', row]):
                self.assertEqual(entry.running(entry.PUBLIC_UNIT, cfg['public']), expected)

    def test_entry_help(self):
        result = subprocess.run(['./setup', 'entry', '--help'], cwd=ROOT, check=True,
                                text=True, capture_output=True, timeout=15)
        for command in ('open', 'status', 'close'):
            self.assertIn(command, result.stdout)


class PublicLifecycleTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        runtime = root / 'run'
        runtime.mkdir()
        self.fw = Mock()
        self.run = Mock(side_effect=lambda *cmd: 'not-found' if cmd[:2] == ('systemctl', 'show') else '')
        self.start = Mock()
        self.enterContext(patch.dict(sys.modules, {'entry_firewall': self.fw}))
        self.enterContext(patch.multiple(
            entry, ETC=root, RUN=runtime, PUBLIC_UNIT=runtime / 'nb-auth-public.service',
            SNAPSHOT=runtime / 'active.toml', read=lambda path, private=False: path.read_bytes(),
            credentials=Mock(), running=Mock(return_value=True), start=self.start, run=self.run))
        self.cfg = entry.parse(BOTH)
        self.lan = root / 'Caddyfile'
        self.lan.write_text(entry.render(self.cfg, False))

    def test_private_status_requires_installed_settings(self):
        with patch.multiple(entry, LAN_UNIT=entry.ETC / 'nb-auth.service', DNS=entry.ETC / 'dns'):
            self.assertEqual(entry.private_status(self.cfg), 'not installed')
            entry.LAN_UNIT.write_text(entry.unit(False))
            entry.DNS.write_text(entry.lan_zone(self.cfg['private']))
            self.run.side_effect = None
            self.run.return_value = 'enabled'
            self.assertEqual(entry.private_status(self.cfg), 'https://nb-auth.lan/')
            for before, after in [(b'nb-auth', b'private'), (b'connect', b'newsite')]:
                with self.assertRaisesRegex(ValueError, 'settings changed'):
                    entry.private_status(entry.parse(BOTH.replace(before, after)))
            self.run.return_value = 'disabled'
            with self.assertRaisesRegex(ValueError, 'boot activation'):
                entry.private_status(self.cfg)

    def test_failed_start_removes_temporary_state(self):
        self.fw.status.side_effect = ['absent', 'closed']
        self.start.side_effect = RuntimeError('start failed')
        with self.assertRaisesRegex(RuntimeError, 'start failed'):
            entry.open_public(BOTH, self.cfg)
        self.fw.allow.assert_not_called()
        self.fw.remove.assert_called_once_with('192.0.2.13', 9443, 'lab0')
        self.run.assert_any_call('systemctl', 'stop', entry.PUBLIC_UNIT.name)
        self.assertFalse(list(entry.RUN.iterdir()))
        self.assertEqual(self.lan.read_text(), entry.render(self.cfg, False))

    def test_changed_config_requires_close_using_original_address(self):
        self.fw.status.side_effect = ['absent', 'open', 'open']
        entry.open_public(BOTH, self.cfg)
        changed = BOTH + b'port = 9444\n'
        with self.assertRaises(ValueError):
            entry.open_public(changed, entry.parse(changed))
        self.start.assert_called_once()
        self.fw.allow.assert_called_once_with('192.0.2.13', 9443, 'lab0')
        entry.close_public()
        self.fw.remove.assert_called_once_with('192.0.2.13', 9443, 'lab0')
        self.assertFalse(entry.SNAPSHOT.exists())


if __name__ == '__main__':
    unittest.main()
