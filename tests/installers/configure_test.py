#!/usr/bin/python3 -IB
# configure_test.py|tests/installers/configure_test.py|rev 4.0.0
"""Exercise the guided root installer using a guest-local pseudo-terminal."""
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


def terminal(argv, steps):
    pid, fd = pty.fork()
    if not pid:
        os.execv(COMMAND[0], [*COMMAND, *argv])
    response = b''
    try:
        for expected, answer in steps:
            marker = expected.encode()
            while marker not in response:
                if not select.select([fd], [], [], 25)[0]:
                    raise AssertionError('timed out before prompt ' + expected)
                response += os.read(fd, 4096)
            response = response.split(marker, 1)[1]
            os.write(fd, (answer + '\n').encode())
        while True:
            if not select.select([fd], [], [], 25)[0]:
                raise AssertionError('unexpected question after final prompt')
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
                              text=True, capture_output=True, timeout=30)

    def test_missing_report(self):
        result = self.unattended('central')
        self.assertEqual(result.returncode, 2)
        for key in ('public_url', 'email', 'pg_password', 'pairing_file'):
            self.assertIn(key, result.stderr)
        self.assertFalse(self.path.exists())

    def test_complete_central_from_partial(self):
        self.path.write_text('# preserve this site note\nsite = 1  # secondary site\n')
        self.path.chmod(0o600)
        pairing = (EXAMPLES / 'wave.link').read_text().strip()
        answers = [('Public coordinator HTTPS origin', 'https://connect.example.org'),
                   ('HTTPS owner', ''), ('ZeroSSL ACME contact email', 'acme@example.org'),
                   ('ZeroSSL EAB key ID', ''), ('Configure authoritative PowerDNS', ''),
                   ('Shared writable PostgreSQL', 'writer.example.org'), ('PostgreSQL TCP port', '5433'),
                   ('Dedicated PowerDNS database', ''), ('Database role for PowerDNS', ''),
                   ('Absolute path to the PostgreSQL CA bundle', ''),
                   ('PowerDNS PostgreSQL password: ', 'fixture-db-password'),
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

    def test_join_invitation_and_offline_cache(self):
        token = (EXAMPLES / 'build.invite').read_text().strip()
        terminal(self.command('join'), [('Coordinator HTTPS origin', ''), ('System prerequisites', 'offline'),
                                        ('Absolute path to Go', ''), ('Local Go file proxy directory', '/srv/proxy'),
                                        ('Paste NBI1 enrollment string: ', token)])
        cfg = tomllib.loads(self.path.read_text())
        self.private(self.path)
        self.private(Path(cfg['invitation_file']))
        self.assertEqual(cfg['dependencies'], 'offline')
        self.assertEqual(cfg['coordinator'], 'https://connect.example.org')
        self.assertEqual(cfg['source_cache'], '/srv/proxy')
        self.assertEqual(Path(cfg['invitation_file']).name, 'build.invite')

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
            ('Coordinator HTTPS origin', 'https://connect.example.org'), ('System prerequisites', ''),
            ('Absolute path to Go', ''), ('Local Go file proxy directory', '')])
        self.assertEqual(self.path.read_text(), previous)
        self.assertEqual(list(self.base.iterdir()), [self.path])


if __name__ == '__main__':
    unittest.main()
