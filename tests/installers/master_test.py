# master_test.py|tests/installers/master_test.py|rev 1.2.0
"""Run as root on a disposable Ubuntu guest. No activation or network required."""
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import tomllib
from types import SimpleNamespace
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'installers/native'))
import master

COORDINATOR = 'https://connect.example.org'
ISSUER = 'https://login.example.org'
SECRET = master.source.b64(b'test-key' * 4)
LINK = f'WAV1.{master.source.b64(ISSUER.encode())}.{SECRET}'
INVITE = f'NBI1.{master.source.b64(COORDINATOR.encode())}.{SECRET}'
CENTRAL = f'''schema = 1
role = "central"
coordinator = "{COORDINATOR}"
[build]
source_cache = "/opt/seed/proxy"
[central]
pairing = "{LINK}"
https_mode = "existing"
pg_host = "writer.example.org"
mesh_password = 'private#mesh'
pg_password = 'private-dns'
'''
JOIN = f'''schema = 1
role = "join"
coordinator = "{COORDINATOR}"
[join]
endpoint = "192.0.2.61:51820"
'''
SITE = '''
[site]
label = "cedar"
interface = "enp2s0"
requested_site = 42
[site.expected_hosts]
files = "172.16.42.202"
'''


@unittest.skipUnless(os.geteuid() == 0, 'requires a disposable guest as root')
class Master(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(dir='/root')
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.path = self.root / 'install.toml'
        self.out = self.root / 'generated'

    def write(self, content):
        self.path.write_text(content)
        self.path.chmod(0o600)

    def run_setup(self, action='expand', *, success=True):
        result = subprocess.run([REPO / 'setup', action, self.path], capture_output=True,
                                text=True, stdin=subprocess.DEVNULL, timeout=120)
        for value in (SECRET, 'private#mesh', 'private-dns'):
            self.assertNotIn(value, result.stdout + result.stderr)
        self.assertNotIn('Traceback', result.stderr)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        return result.stdout

    def settings(self, filename):
        path = self.out / filename
        info = path.lstat()
        self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)), (0, 0, 0o600))
        return tomllib.loads(path.read_text())

    def test_central_companion_and_site(self):
        self.write(CENTRAL + '[companion]\nlabel = "coordinator-a"\n' + SITE)
        self.run_setup('check-master')
        self.assertFalse(self.out.exists())
        self.run_setup()
        self.assertEqual(stat.S_IMODE(self.out.stat().st_mode), 0o700)
        central = self.settings('central.toml')
        self.assertEqual(central['public_url'], COORDINATOR)
        self.assertEqual(central['issuer'], ISSUER)
        self.assertEqual(central['mesh_password'], 'private#mesh')
        self.assertEqual(Path(central['pairing_file']).read_text(), LINK + '\n')
        companion = self.settings('companion.toml')
        self.assertEqual(companion['coordinator'], COORDINATOR)
        self.assertEqual(companion['role'], 'join')
        self.assertNotIn('mesh_password', companion)
        self.assertEqual((central['dependencies'], companion['dependencies']), ('offline', 'offline'))
        request = self.settings('site-request.toml')
        self.assertEqual(request['expected_hosts'], dict(postgresql='172.16.42.252', resolver='172.16.42.253',
                                                         gateway='172.16.42.254', files='172.16.42.202'))
        self.assertEqual(request['output'], str(self.out / 'cedar'))
        first = {file: file.stat().st_ino for file in self.out.iterdir()}
        self.run_setup()
        self.assertEqual(first, {file: file.stat().st_ino for file in self.out.iterdir()})
        if master.NATIVE.is_file():
            preview = self.root / 'preview'
            subprocess.run([master.NATIVE, 'render', self.out / 'central.toml', preview], check=True, timeout=120)
            runtime = tomllib.loads((preview / 'etc/netbranch/central.toml').read_text())
            self.assertEqual(runtime['issuer'], ISSUER)
            self.assertNotIn('pg_password', runtime)

    def test_verify_after_reservation_request_rewrite(self):
        self.addCleanup(os.umask, os.umask(0o077))
        self.write(CENTRAL + SITE + '[site.hosts]\narchive=204\n')
        self.run_setup()

        def options(action):
            args = SimpleNamespace(action=action, request=self.out / 'site-request.toml',
                                   config=self.out / 'central.toml', non_interactive=True,
                                   label=None, interface=None, output=None, hosts=None, tsig=None)
            master.dns.request_options(args)
            return args

        args = options('reserve')
        self.assertEqual(args.output, self.out / 'cedar')
        with patch.object(master.dns, 'psql', return_value='42') as writer:
            for _ in range(2):
                master.dns.reserve({'dns_site_count': 255}, self.root, args.output, args.label,
                                   args.interface, args.requested_site, args.expected_hosts, args.extra_hosts)
            with self.assertRaises(ValueError):
                master.dns.reserve({'dns_site_count': 255}, self.root, args.output, args.label,
                                   args.interface, args.requested_site, args.expected_hosts, dict(archive=205))
            self.assertEqual(writer.call_count, 2)
        lan = tomllib.loads((args.output / 'lan.toml').read_text())
        self.assertEqual(lan['hosts'], dict(archive=204))
        self.assertEqual(lan['tsig_file'], str(args.output / 'tsig.key'))
        original = (args.output / 'tsig.key').read_bytes()
        self.run_setup('verify-master')
        self.run_setup()
        self.assertEqual((args.output / 'tsig.key').read_bytes(), original)
        expected = options('enroll').expected_hosts
        self.assertEqual(expected['archive'], '172.16.42.204')
        self.assertEqual(expected['files'], '172.16.42.202')
        with self.assertRaises(ValueError):
            master.dns.check_expected_hosts(dict(hosts=args.expected_hosts), expected)

    def test_static_slot_validation_and_first_free(self):
        for invalid in ('archive = true', 'archive = "204"', 'archive = 100', 'archive = 252',
                        'archive = 202', 'archive = 204\ndata = 204', 'files = 204',
                        'gateway = 204', 'unbound = 204', 'lease-new = 204'):
            with self.assertRaises(ValueError):
                master.project(tomllib.loads(CENTRAL + SITE + '[site.hosts]\n' + invalid), self.out)
        self.write(CENTRAL + SITE.split('requested_site')[0] + '[site.hosts]\narchive=204\n')
        self.run_setup()
        request = self.settings('site-request.toml')
        self.assertNotIn('requested_site', request)
        self.assertEqual(request['hosts'], dict(archive=204))

    def test_verify_requires_all_files_and_never_repairs(self):
        self.write(CENTRAL)
        self.run_setup('verify-master', success=False)
        self.assertFalse(self.out.exists())
        self.run_setup()
        self.run_setup('verify-master')
        token = self.out / 'wave.link'
        token.unlink()
        self.run_setup('verify-master', success=False)
        self.assertFalse(token.exists())
        self.run_setup()
        token.chmod(0o644)
        self.run_setup('verify-master', success=False)
        self.assertEqual(stat.S_IMODE(token.stat().st_mode), 0o644)
        token.chmod(0o600)
        token.write_text('X' + LINK[1:] + '\n')
        self.run_setup('verify-master', success=False)
        self.assertTrue(token.read_text().startswith('X'))

    def test_attended_master_and_conflict(self):
        self.write(JOIN)
        self.run_setup()
        self.assertNotIn('invitation_file', self.settings('join.toml'))
        self.write(JOIN + f'invitation = "{INVITE}"\n')
        self.run_setup(success=False)
        self.assertFalse((self.out / 'build.invite').exists())
        self.assertNotIn('invitation_file', self.settings('join.toml'))

    def test_machine_derives_origin_and_checks_tokens(self):
        self.write(f'schema=1\nrole="join"\n[join]\ninvitation="{INVITE}"\ngateway_site=42\n')
        self.run_setup()
        result = self.settings('join.toml')
        self.assertEqual(result['coordinator'], COORDINATOR)
        self.assertEqual(result['gateway_site'], 42)
        self.assertEqual(Path(result['invitation_file']).read_text(), INVITE + '\n')

    def test_existing_private_input(self):
        invite = self.root / 'original'
        invite.write_text(INVITE)
        self.write(JOIN + f'invitation_file="{invite}"\n')
        invite.chmod(0o640)
        self.run_setup(success=False)
        invite.chmod(0o400)
        self.run_setup()
        self.assertEqual(self.settings('join.toml')['invitation_file'], str(invite))
        self.assertFalse((self.out / 'build.invite').exists())

    def test_invalid_settings_never_publish(self):
        for raw in (JOIN + 'bad_field=true', JOIN + 'gateway_site=true', JOIN + 'gateway_site=0',
                    JOIN + '[central]\n', JOIN + 'label="a"\nlabel="b"', JOIN + 'coordinator="duplicate"',
                    JOIN.replace(COORDINATOR, ISSUER) + f'invitation="{INVITE}"',
                    CENTRAL + 'site=1', CENTRAL + 'mesh_owner="owner"', CENTRAL + 'pg_user="netbranch_mesh"',
                    CENTRAL + 'dns_enabled=false' + SITE, CENTRAL + 'dns_site_count=42' + SITE,
                    CENTRAL + SITE.replace('.202', '.120'), CENTRAL.replace(SECRET, master.source.EXAMPLE_SECRET),
                    CENTRAL + 'pairing_file="/root/file"', CENTRAL.replace('schema = 1', 'schema = true')):
            self.write(raw)
            with self.assertRaises(ValueError):
                master.project(tomllib.loads(raw), self.out)
        self.run_setup(success=False)
        self.assertFalse(self.out.exists())

    def test_reject_master_paths_and_links(self):
        self.write(JOIN)
        self.path.chmod(0o644)
        self.run_setup(success=False)
        self.path.chmod(0o600)
        os.link(self.path, self.root / 'other')
        self.run_setup(success=False)
        (self.root / 'other').unlink()
        self.out.symlink_to(self.root)
        self.run_setup(success=False)
        self.assertFalse((self.root / 'join.toml').exists())

    def test_reject_stale_credentials_and_role_switch(self):
        self.write(JOIN)
        self.run_setup()
        stale = self.out / 'build.invite'
        stale.write_text(INVITE)
        stale.chmod(0o600)
        self.run_setup(success=False)
        self.assertEqual(stale.read_text(), INVITE)
        stale.unlink()
        self.write(CENTRAL)
        self.run_setup(success=False)
        self.assertFalse((self.out / 'wave.link').exists())

    def test_no_input_or_site_overlap(self):
        for target in (self.path, self.out / 'central.toml', self.out / 'wave.link'):
            self.write(CENTRAL + SITE.replace('[site]', f'[site]\noutput = "{target}"'))
            self.run_setup(success=False)
            self.assertFalse(self.out.exists())
        self.write(JOIN + '[build]\ngo_bin="{}"\n'.format(self.out / 'join.toml'))
        self.run_setup(success=False)
        self.assertFalse(self.out.exists())

    def test_invalid_typed_values_are_redacted(self):
        for content in ('[build]\nsource_cache=42', '[trust]\ncoordinator=[]', 'invitation={}',
                        'endpoint="private#mesh:1000"', 'endpoint="private#mesh"'):
            self.write(JOIN.replace('endpoint = "192.0.2.61:51820"', '') + content)
            self.run_setup(success=False)
        self.assertFalse(self.out.exists())

    def test_install_master_delegates_without_prompts(self):
        self.write(JOIN)
        release = '/netbranch-build/releases/26d12d65-8ffe-4a2f-a01a-fc8ecfdb0f9c'
        self.addCleanup(os.umask, os.umask(0o077))
        with patch.object(master, 'NATIVE', Path('/usr/bin/true')), patch.object(os, 'execv') as execute:
            with patch.object(sys, 'argv', ['setup', 'install-master', str(self.path), release]):
                master.main()
            execute.assert_called_once_with(master.NATIVE, [
                master.NATIVE, 'install', self.out / 'join.toml', release, '--non-interactive'])

    def test_rollback_after_second_link_error(self):
        outputs = master.project(tomllib.loads(CENTRAL), self.out)
        link = os.link

        def fail(src, dst):
            if dst.name == 'central.toml':
                raise OSError('simulated write failure')
            link(src, dst)
        with patch.object(os, 'link', fail), self.assertRaises(OSError):
            master.publish(outputs, self.out)
        self.assertEqual(list(self.out.iterdir()), [])

    def test_entry_credentials_and_trust(self):
        cert, key = self.root / 'test.crt', self.root / 'test.key'
        subprocess.run(['/usr/bin/openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                        '-nodes', '-keyout', key, '-out', cert, '-days', '1', '-subj', '/CN=nb-auth.lan',
                        '-addext', 'subjectAltName=DNS:nb-auth.lan,DNS:access.example.org'],
                       capture_output=True, timeout=120, check=True)
        cert.chmod(0o644)
        key.chmod(0o600)
        binary = self.root / 'reviewed'
        binary.write_bytes(Path('/usr/bin/true').read_bytes())
        binary.chmod(0o755)
        data = dict(schema=1, role='entry', coordinator=COORDINATOR,
                    entry=dict(private=dict(hostname='nb-auth.lan', ip='172.16.42.254'),
                               public=dict(hostname='access.example.org', ip='192.0.2.13', interface='eth0'),
                               files=dict(ca=str(cert), private_cert=str(cert), private_key=str(key),
                                          public_cert=str(cert), public_key=str(key), caddy=str(binary),
                                          caddy_sha256=hashlib.sha256(binary.read_bytes()).hexdigest())))
        base = self.root / 'etc/nb-auth'
        with patch.object(master.browser_entry, 'ETC', base), patch.object(master.browser_entry, 'BIN', base / 'bin'):
            outputs = master.project(data, self.out)
            master.publish(master.preflight(outputs, self.out), self.out)
            self.assertEqual(master.preflight(outputs, self.out), {})
            self.assertEqual(master.browser_entry.parse((base / 'entry.toml').read_bytes())['public']['port'], 9443)
            for name, mode in [('entry.toml', 0o600), ('nb-auth.crt', 0o644), ('public.key', 0o600),
                               ('nb-auth.key', 0o600), ('ca.crt', 0o644), ('bin', 0o755)]:
                self.assertEqual(stat.S_IMODE((base / name).stat().st_mode), mode)
            data['entry']['files']['caddy_sha256'] = '0' * 64
            with self.assertRaises(ValueError):
                master.project(data, self.out)
        with patch.object(master, 'ROOTS', self.root / 'roots'):
            outputs = master.project(tomllib.loads(JOIN + f'[trust]\ncoordinator="{cert}"'), self.out)
            self.assertEqual(outputs[master.ROOTS / 'coordinator.crt'], (cert.read_bytes(), 0o644))
            master.publish(master.preflight(outputs, self.out), self.out)
            self.assertEqual(stat.S_IMODE(master.ROOTS.stat().st_mode), 0o755)
            self.assertEqual(master.preflight(outputs, self.out), {})
            master.ROOTS.chmod(0o700)
            with self.assertRaises(ValueError):
                master.preflight(outputs, self.out)
        cert.write_bytes(cert.read_bytes() + key.read_bytes())
        with self.assertRaises(ValueError):
            master.certificates(cert)


if __name__ == '__main__':
    unittest.main(verbosity=2)
