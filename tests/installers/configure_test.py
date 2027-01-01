#!/usr/bin/python3 -IB
# configure_test.py|tests/installers/configure_test.py|rev 6.1.0
"""Exercise the guided root installer using a guest-local pseudo-terminal."""
import base64
import json
import os
from pathlib import Path
import pty
import select
import signal
import subprocess
import sys
import tempfile
import tomllib
import unittest

REPO = Path(__file__).resolve().parents[2]
INSTALL = REPO / 'installers/install'
COMMAND = [sys.executable, '-IB', str(INSTALL)]
if '--native' in sys.argv:
    sys.argv.remove('--native')
    COMMAND = [str(REPO / 'installers/native/netbranch-install/netbranch-install')]
EXAMPLES = REPO / 'examples/installers'
# Each turn can include several child processes and a real render under
# full-system software emulation. This bound affects only the test driver.
COMMAND_TIMEOUT = 120


def terminal(argv, steps):
    pid, fd = pty.fork()
    if not pid:
        os.execv(COMMAND[0], [*COMMAND, *argv])
    response = b''
    try:
        for expected, answer in steps:
            marker = expected.encode()
            while marker not in response:
                if not select.select([fd], [], [], COMMAND_TIMEOUT)[0]:
                    raise AssertionError('timed out before prompt ' + expected)
                response += os.read(fd, 4096)
            response = response.split(marker, 1)[1]
            os.write(fd, (answer + '\n').encode())
        while True:
            if not select.select([fd], [], [], COMMAND_TIMEOUT)[0]:
                raise AssertionError('no command completion after final prompt')
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            response += chunk
        _, status = os.waitpid(pid, 0)
        pid = 0
        if os.waitstatus_to_exitcode(status) != 0:
            raise AssertionError('guided setup failed')
        return response.decode()
    finally:
        os.close(fd)
        if pid:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)


@unittest.skipUnless(os.geteuid() == 0, 'requires root on a disposable guest')
class Configure(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir='/root')
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.path = self.base / 'installer.toml'

    def private(self, path):
        st = path.lstat()
        self.assertEqual((st.st_uid, st.st_gid, st.st_mode & 0o777), (0, 0, 0o600))

    def command(self, role):
        return ['configure-source', '--config', str(self.path), '--role', role, '--json']

    def unattended(self, role):
        return subprocess.run([*COMMAND, *self.command(role), '--non-interactive'],
                              text=True, capture_output=True, timeout=COMMAND_TIMEOUT)

    def test_enroll_central_refuses_foreign_or_unsafe_handoff(self):
        self.path.write_text('schema = 1\nrole = "central"\nsite = 1\npg_password = "synthetic"\n')
        self.path.chmod(0o600)
        inventory = self.base / 'hosts.json'
        key = self.base / 'tsig.key'
        key.symlink_to(self.path)
        argv = [*COMMAND, 'enroll-central', '--config', str(self.path),
                '--handoff', str(self.base), '--non-interactive']
        for site, message in [(0, 'configured central site'), (2, 'configured central site'),
                              (1, 'canonical private TSIG path')]:
            inventory.write_text(json.dumps(dict(site=site, hosts={})))
            inventory.chmod(0o600)
            result = subprocess.run(argv, text=True, capture_output=True, timeout=COMMAND_TIMEOUT)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(message, result.stderr)
            self.assertNotIn('synthetic', result.stderr)
        self.assertFalse((self.base / 'hosts.tsv').exists())

    def test_missing_report(self):
        result = self.unattended('central')
        self.assertEqual(result.returncode, 2)
        self.assertNotIn('public_url', result.stderr)
        for key in ('email', 'zerossl_eab_kid', 'zerossl_eab_hmac', 'pg_password', 'pairing_file'):
            self.assertIn(key, result.stderr)
        self.assertFalse(self.path.exists())

    def test_complete_central_from_partial(self):
        self.path.write_text('# preserve this site note\nsite = 1  # secondary site\n')
        self.path.chmod(0o600)
        pairing = (EXAMPLES / 'wave.link').read_text().strip()
        # Site B must use the same protected identity files as site A during trial rendering.
        replica = self.base / 'replica'
        replica.mkdir(mode=0o700)
        transport = subprocess.check_output(['openssl', 'genpkey', '-algorithm', 'ed25519'])
        for name, material in [('transport.pem', transport),
                               ('management.key', base64.b64encode(os.urandom(32)) + b'\n'),
                               ('wrapping.key', base64.b64encode(os.urandom(32)) + b'\n')]:
            seed = replica / name
            seed.write_bytes(material)
            seed.chmod(0o400)
        answers = [('Public coordinator HTTPS origin', 'https://connect.example.org'),
                   ('Permit communication', ''), ('HTTPS owner', ''), ('ZeroSSL ACME contact email', 'acme@example.org'),
                   ('ZeroSSL EAB key ID', 'example-eab-id'), ('ZeroSSL EAB HMAC key: ', 'A' * 43),
                   ('Absolute Caddy source ZIP', ''), ('Configure authoritative PowerDNS', ''),
                   ('Number of LAN sites', ''),
                   ('Shared writable PostgreSQL', 'writer.example.org'), ('PostgreSQL TCP port', '5433'),
                   ('Dedicated PowerDNS database', ''), ('Database role for PowerDNS', ''),
                   ('Absolute path to the PostgreSQL CA bundle', ''),
                   ('PowerDNS PostgreSQL password: ', 'fixture-db-password'),
                   ('Coordinator database', ''), ('Coordinator runtime login', ''),
                   ('Coordinator runtime password', 'fixture-coordinator-password'), ('Migration login', ''),
                   ('Writer IPv4', ''), ('Issuer CA file', ''), ('Private directory with A', str(replica)),
                   ('System prerequisites', ''), ('Absolute path to Go', '/usr/bin/go'),
                   ('Local Go file proxy directory', ''), ('Paste WAV1 enrollment string: ', pairing)]
        result = terminal(self.command('central'), answers)
        self.assertNotIn(pairing, result)
        self.private(self.path)
        content = self.path.read_text()
        self.assertIn('preserve this site note', content)
        self.assertIn('secondary site', content)
        self.assertNotIn(pairing, content)
        cfg = tomllib.loads(content)
        self.assertEqual(cfg['site'], 1)
        self.assertEqual(cfg['ha_seed_directory'], str(replica))
        self.assertEqual(cfg['pg_port'], 5433)
        self.assertEqual(cfg['go_bin'], '/usr/bin/go')
        self.assertEqual(cfg['issuer'], 'https://login.example.org')
        link = Path(cfg['pairing_file'])
        self.private(link)
        self.assertEqual(link.name, 'wave.link')
        self.assertEqual(link.read_text().strip(), pairing)
        result = self.unattended('central')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['state'], 'configured')
        self.assertNotIn('fixture-db-password', result.stdout + result.stderr)
        self.assertEqual(self.path.read_text(), content)

    def test_default_workstation_origin(self):
        terminal(self.command('join'), [('Local IPv4:UDP port', '192.0.2.11:51820'),
                                        ('Device label', ''), ('Coordinator CA file', ''),
                                        ('default for https://connect.wavenet.zone', 'default'),
                                        ('System prerequisites', ''), ('Absolute path to Go', ''),
                                        ('Local Go file proxy directory', '')])
        cfg = tomllib.loads(self.path.read_text())
        self.assertEqual(cfg['public_domain'], 'wavenet.zone')
        self.assertEqual(cfg['coordinator'], 'https://connect.wavenet.zone')
        self.assertFalse(cfg.get('invitation_file'))

    def test_template_prompts_for_placeholders(self):
        link = self.base / 'wave.link'
        link.write_text((EXAMPLES / 'wave.link').read_text())
        link.chmod(0o600)
        self.path.write_text((EXAMPLES / 'central.toml').read_text().replace('/root/wave.link', str(link)))
        self.path.chmod(0o600)
        answers = [('Public coordinator HTTPS origin', 'https://new.example.org'),
                   ('ZeroSSL ACME contact email', 'operator@example.org'),
                   ('ZeroSSL EAB key ID', 'fixture-eab'), ('ZeroSSL EAB HMAC key: ', 'A' * 43),
                   ('Shared writable PostgreSQL', 'new-writer.example.org'),
                   ('PowerDNS PostgreSQL password: ', 'test-database-password'),
                   ('Coordinator runtime password', 'fixture-coordinator-password'),
                   ('Paste WAV1 enrollment string: ', link.read_text().strip())]
        terminal(self.command('central'), answers)
        cfg = tomllib.loads(self.path.read_text())
        self.assertEqual(cfg['public_url'], 'https://new.example.org')
        self.assertEqual(cfg['zerossl_eab_kid'], 'fixture-eab')
        self.assertEqual(cfg['pg_host'], 'new-writer.example.org')
        self.assertNotEqual(Path(cfg['pairing_file']), link)
        self.private(Path(cfg['pairing_file']))

    def test_external_https_and_no_dns(self):
        link = self.base / 'wave.link'
        link.write_text((EXAMPLES / 'wave.link').read_text())
        link.chmod(0o600)
        self.path.write_text('public_url = "https://site.example.org"\nhttps_mode = "existing"\n'
                             'dns_enabled = false\nmesh_password = "fixture-coordinator-password"\n' + f'pairing_file = "{link}"\n')
        self.path.chmod(0o600)
        result = self.unattended('central')
        self.assertEqual(result.returncode, 0, result.stderr)
        cfg = tomllib.loads(self.path.read_text())
        self.assertEqual(cfg['zerossl_eab_hmac'], '')
        self.assertEqual(cfg['pg_password'], '')
        self.assertEqual(cfg['issuer'], 'https://login.example.org')
        self.assertEqual(cfg['network'], '100.64.0.0/10')
        self.assertTrue(cfg['all_to_all'])

    def test_missing_offline_and_endpoint_inputs(self):
        self.path.write_text('dependencies = "offline"\n')
        self.path.chmod(0o600)
        result = self.unattended('join')
        self.assertEqual(result.returncode, 2)
        self.assertIn('source_cache', result.stderr)
        self.assertNotIn('coordinator', result.stderr)
        # Explicitly blank is still incomplete, different from selecting defaults.
        self.path.write_text('coordinator = ""\n')
        result = self.unattended('join')
        self.assertEqual(result.returncode, 2)
        self.assertIn('coordinator or invitation_file', result.stderr)

    def test_join_invitation_and_offline_cache(self):
        token = (EXAMPLES / 'build.invite').read_text().strip()
        terminal(self.command('join'), [('Local IPv4:UDP port', '192.0.2.11:51820'), ('Device label', ''), ('Coordinator CA file', ''), ('Coordinator HTTPS origin', ''),
                                        ('Gateway site number', ''), ('System prerequisites', 'offline'),
                                        ('Absolute path to Go', ''), ('Local Go file proxy directory', '/srv/proxy'),
                                        ('Paste NBI1 enrollment string: ', token)])
        cfg = tomllib.loads(self.path.read_text())
        self.private(self.path)
        self.private(Path(cfg['invitation_file']))
        self.assertEqual(cfg['dependencies'], 'offline')
        self.assertEqual(cfg['gateway_site'], -1)
        self.assertEqual(cfg['coordinator'], 'https://connect.example.org')
        self.assertEqual(cfg['source_cache'], '/srv/proxy')
        self.assertEqual(Path(cfg['invitation_file']).name, 'build.invite')

    def test_gateway_requires_machine_and_site(self):
        self.path.write_text('coordinator = "https://connect.example.org"\ngateway_site = 2\n')
        self.path.chmod(0o600)
        result = self.unattended('join')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('gateway_site', result.stderr)
        invite = self.base / 'build.invite'
        invite.write_bytes((EXAMPLES / 'build.invite').read_bytes())
        invite.chmod(0o600)
        for site in (0, 254, -2, 255):
            with self.subTest(site=site):
                self.path.write_text(f'invitation_file = "{invite}"\ngateway_site = {site}\n'
                                     'endpoint = "192.0.2.10:51820"\n')
                result = self.unattended('join')
                if 0 <= site <= 254:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(tomllib.loads(self.path.read_text())['gateway_site'], site)
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('gateway_site', result.stderr)

    def test_bad_input_preserves_previous(self):
        previous = 'role = "join"\ncoordinator = "https://connect.example.org:8443"\n'
        self.path.write_text(previous)
        self.path.chmod(0o600)
        self.assertEqual(self.unattended('join').returncode, 2)
        self.assertEqual(self.path.read_text(), previous)
        self.assertEqual(list(self.base.iterdir()), [self.path])

    def test_partial_plan_is_read_only(self):
        previous = 'role = "join"\n'
        self.path.write_text(previous)
        self.path.chmod(0o600)
        terminal(['plan', '--config', str(self.path)], [
            ('Local IPv4:UDP port', '192.0.2.11:51820'), ('Device label', ''), ('Coordinator CA file', ''), ('Coordinator HTTPS origin', 'https://connect.example.org'), ('System prerequisites', ''),
            ('Absolute path to Go', ''), ('Local Go file proxy directory', '')])
        self.assertEqual(self.path.read_text(), previous)
        self.assertEqual(list(self.base.iterdir()), [self.path])


if __name__ == '__main__':
    unittest.main()
