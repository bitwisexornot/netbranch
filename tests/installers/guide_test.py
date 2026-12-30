# guide_test.py|tests/installers/guide_test.py|rev 1.1.0
"""Drive a copied guide in a guest PTY without running real sudo, APT or services."""
import errno
import os
from pathlib import Path
import pty
import pwd
import select
import shutil
import signal
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
NATIVE = Path('installers/native/netbranch-install')


def script(path, body):
    path.write_text('#!/bin/bash\nset -eu\n' + body)
    path.chmod(0o755)


class Guide(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.user = pwd.getpwnam('nobody') if os.geteuid() == 0 else None
        self.native = self.home / NATIVE
        self.native.mkdir(parents=True)
        self.bin = self.home / 'bin'
        self.bin.mkdir()
        self.calls = self.home / 'calls'
        self.program = self.native / 'netbranch-install'
        self.states = self.home / 'states'
        self.states.write_text('no-source-receipt\nservices-active\n')
        shutil.copy2(ROOT / 'setup', self.home / 'setup')
        shutil.copy2(ROOT / NATIVE / 'guide.sh', self.native)
        (self.bin / 'dirname').symlink_to('/usr/bin/dirname')
        script(self.bin / 'sudo', '[[ $1 == -- ]]\nshift\nexec "$@"\n')
        script(self.native / 'bootstrap.sh', """
echo "build $*" >>calls
/bin/cp native-fixture installers/native/netbranch-install/netbranch-install
""")
        script(self.home / 'native-fixture', r"""
echo "$*" >>calls
case "$1" in
    status)
        if [[ -e checked ]]; then
            { read -r first; read -r state; } <states
        else
            read -r state <states
            : >checked
        fi
        units='{}'
        case "$state" in
            services-active) units='{"netbranch-mesh":true}' ;;
            service-stopped) units='{"netbranch-mesh":false,"netbranch-relay":true}' ;;
        esac
        printf '{"state":"%s","units":%s}\n' "$state" "$units" ;;
    prepare) echo 'planned'; [[ ! -e fail-prepare ]] || exit 7 ;;
    install|resume-install) [[ ! -e fail-install ]] || exit 8 ;;
    --help) echo 'Native help' ;;
    *) exit 91 ;;
esac
""")
        shutil.copy2(self.home / 'native-fixture', self.program)
        if self.user:
            for folder in [self.home, *self.home.rglob('*')]:
                if folder.is_symlink():
                    continue
                os.chown(folder, self.user.pw_uid, self.user.pw_gid)
                if folder.is_dir():
                    folder.chmod(0o700)
                elif folder.name == 'guide.sh':
                    folder.chmod(0o600)
        self.states.chmod(0o644)

    def invoke(self, answers, args=('guide',), expected=0):
        self.calls.unlink(missing_ok=True)
        (self.home / 'checked').unlink(missing_ok=True)
        pid, fd = pty.fork()
        if not pid:
            if self.user:
                os.setgroups([])
                os.setgid(self.user.pw_gid)
                os.setuid(self.user.pw_uid)
            os.chdir(self.home)
            # The fixture directory supplies every PATH lookup, including sudo.
            os.execve('./setup', ['./setup', *args], {'PATH': str(self.bin)})
        try:
            os.write(fd, answers.encode() + b'\x04')
            output = bytearray()
            deadline = time.monotonic() + 90
            while True:
                if not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
                    self.fail('guide timed out')
                try:
                    block = os.read(fd, 4096)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    break
                if not block:
                    break
                output.extend(block)
            _, status = os.waitpid(pid, 0)
            pid = 0
            text = output.decode()
            self.assertEqual(os.waitstatus_to_exitcode(status), expected, text)
            self.history = self.calls.read_text().splitlines() if self.calls.exists() else []
            return text
        finally:
            os.close(fd)
            if pid:
                os.killpg(pid, signal.SIGKILL)
                os.waitpid(pid, 0)

    def test_bare_setup_and_default_stop(self):
        text = self.invoke('?\n1\nhelp\n\n\n', args=())
        self.assertIn('PostgreSQL writer', text)
        self.assertIn('private root-owned directory', text)
        self.assertIn('Stopped before activation', text)
        self.assertEqual(self.history, ['status --json', 'prepare central /root/central.toml'])

    def test_companion_explicit_install(self):
        text = self.invoke('companion\n\n?\ninstall\n')
        self.assertIn('netbranch up', text)
        self.assertEqual(self.history, ['status --companion --json', 'prepare join /root/local-peer.toml',
                                        'install /root/local-peer.toml --companion', 'status --companion --json'])

    def test_reviewed_release_requires_install(self):
        release = '/netbranch-build/releases/d07191af-37d9-482b-8535-27b19f94b020'
        answers = f'central\n\nrelease\n?\n/tmp/release\n{release}/..\n{release}\n'
        text = self.invoke(answers + '\n')
        self.assertEqual(text.count('Expected /netbranch-build/releases/<uuid>'), 2)
        self.assertEqual(self.history, ['status --json', 'prepare central /root/central.toml'])
        self.invoke(answers + 'install\n')
        self.assertEqual(self.history[-2:], [f'install /root/central.toml {release}', 'status --json'])
        self.invoke(f'companion\n\nrelease\n{release}\ninstall\n')
        self.assertEqual(self.history[-2:], [f'install /root/local-peer.toml {release} --companion',
                                             'status --companion --json'])

    def test_invalid_path_and_wrong_confirmation(self):
        text = self.invoke('bad\njoin\nrelative.toml\n/root/../x.toml\n/root/bad;cmd.toml\n/root/site.toml\nyes\n')
        self.assertEqual(text.count('Use a canonical absolute .toml path.'), 3)
        self.assertEqual(self.history, ['status --json', 'prepare join /root/site.toml'])

    def test_resume_uses_original_files(self):
        self.states.write_text('commissioning-interrupted\nservices-active\n')
        self.invoke('central\n\nrelease\n')
        self.assertEqual(self.history, ['status --json'])
        self.invoke('central\n\ninstall\n')
        self.assertEqual(self.history, ['status --json'])
        self.invoke('central\n/root/original.toml\nresume\n')
        self.assertEqual(self.history, ['status --json', 'resume-install /root/original.toml', 'status --json'])

    def test_installed_or_unhealthy(self):
        self.states.write_text('services-active\n')
        text = self.invoke('2\n')
        self.assertIn('Services active', text)
        self.assertIn('Active units 1/1', text)
        self.assertNotIn('"units"', text)
        self.assertEqual(self.history, ['status --json'])
        self.states.write_text('service-stopped\n')
        text = self.invoke('central\n', expected=1)
        self.assertIn('Active units 1/2', text)
        self.assertIn('Check netbranch-mesh', text)
        self.assertEqual(self.history, ['status --json'])
        self.states.write_text('no-source-receipt\nservice-stopped\n')
        self.invoke('central\n\ninstall\n', expected=1)
        self.assertEqual(self.history[-2:], ['install /root/central.toml', 'status --json'])

    def test_invalid_status_stops_before_preparation(self):
        self.states.write_text('invalid state\n')
        self.assertIn('Invalid status response', self.invoke('join\n\ninstall\n', expected=1))
        self.assertEqual(self.history, ['status --json'])

    def test_missing_installer(self):
        for mode, answer in [('build', 'build '), ('offline', 'build --offline')]:
            self.program.unlink()
            self.invoke('status\nhelp\nq\n')
            self.assertEqual(self.history, [])
            self.invoke(f'4\n{mode}\n')
            self.assertEqual(self.history, [answer, 'status --json'])

    def test_stop_on_failed_step(self):
        failed = self.home / 'fail-prepare'
        failed.touch()
        self.invoke('central\n\ninstall\n', expected=7)
        self.assertEqual(self.history[-1], 'prepare central /root/central.toml')
        failed.unlink()
        (self.home / 'fail-install').touch()
        self.invoke('central\n\ninstall\n', expected=8)
        self.assertEqual(self.history[-1], 'install /root/central.toml')

    def test_quit_eof_and_noninteractive_usage(self):
        for answers, code in [('quit\n', 0), ('', 2)]:
            self.invoke(answers, expected=code)
            self.assertFalse(self.history)
        # Selecting a task first inspects the receipt. Quitting at the
        # path prompt must not prepare a recipe or change services.
        for answers, code in [('join\nq\n', 0), ('central\n', 2)]:
            self.invoke(answers, expected=code)
            self.assertEqual(self.history, ['status --json'])
        self.invoke('', args=('guide', 'extra'), expected=2)
        self.assertFalse(self.history)
        for args, expected in [((), 0), (('guide',), 2)]:
            result = subprocess.run(['./setup', *args], cwd=self.home, stdin=subprocess.DEVNULL,
                                    capture_output=True, env={'PATH': str(self.bin)})
            self.assertEqual(result.returncode, expected)


if __name__ == '__main__':
    unittest.main()
