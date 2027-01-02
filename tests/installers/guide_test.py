# guide_test.py|tests/installers/guide_test.py|rev 1.3.0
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


def confirmed(*values):
    return ''.join((value + '\n') * 2 for value in values)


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
        (self.native.parent / 'browser_entry.py').write_text("""
import sys
from pathlib import Path
Path('calls').write_text('entry ' + ' '.join(sys.argv[1:]))
print('Entry helper')
sys.exit(11 if Path('fail-entry').exists() else 0)
""")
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
        if [[ -e inconsistent ]]; then units='{"netbranch-mesh":false}'; fi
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

    def test_help_before_and_after_build(self):
        full = self.invoke('', args=('--help',))
        self.assertIn('Native help', full)
        self.assertEqual(self.history, ['--help'])
        self.program.unlink()
        text = self.invoke('', args=('--help',))
        self.assertFalse(self.history)
        for hint in ('SETUP_RUNBOOK.md', './setup guide', './setup build --offline',
                     'sudo ./setup stage RECIPE', 'prepare central /root/central.toml',
                     'prepare join /root/join.toml', 'install RECIPE [RELEASE]', 'status [--companion]',
                     './setup entry --help', 'entry install', 'entry open', 'entry status', 'entry close'):
            self.assertIn(hint, text)
        self.assertIn('./setup build', self.invoke('', args=('status',), expected=1))
        self.assertFalse(self.history)

    def test_gateway_commands_do_not_need_native_build(self):
        self.program.unlink()
        for args, code in [(('entry', '--help'), 0), (('entry',), 2)]:
            text = self.invoke('', args=args, expected=code)
            self.assertFalse(self.history)
            for hint in ('/etc/nb-auth/entry.toml', '9443', 'WAVE sign-in', 'separate Ubuntu gateway'):
                self.assertIn(hint, text)
        for action, progress in [('install', 'Unbound'), ('open', './setup entry close'),
                                 ('status', 'temporary public entry'), ('close', 'saved address')]:
            text = self.invoke('', args=('entry', action))
            self.assertIn(progress, text)
            self.assertIn('Entry helper', text)
            self.assertEqual(self.history, ['entry ' + action])
        (self.home / 'fail-entry').touch()
        self.invoke('', args=('entry', 'open'), expected=11)
        self.assertEqual(self.history, ['entry open'])

    def test_progress_and_next_steps(self):
        text = self.invoke('central\n\ninstall\n')
        steps = [text.index(f'Step {i} of 4') for i in range(1, 5)]
        self.assertEqual(sorted(steps), steps)
        self.assertIn('WAVE link (WAV1)', text)
        self.assertIn('SETUP_RUNBOOK.md', text)
        self.assertIn('Managed HTTPS still builds Caddy locally', text)
        self.assertIn('View inventory only', text)
        text = self.invoke('companion\n\n\n')
        self.assertIn('one-use invitation (NBI1)', text)
        self.assertIn('This agent has its own receipt.', text)
        self.assertNotIn('Managed HTTPS still builds Caddy locally', text)
        self.assertIn('sudo ./setup install /root/local-peer.toml --companion', text)
        self.assertNotIn('Step 3 of 4', text)
        self.assertEqual(self.history, ['status --companion --json', 'prepare join /root/local-peer.toml'])

    def test_bare_setup_and_default_stop(self):
        text = self.invoke('?\n1\nhelp\n\n\n', args=())
        self.assertIn('PostgreSQL writer', text)
        self.assertIn('private root-owned directory', text)
        self.assertIn('Stopped before activation', text)
        self.assertEqual(self.history, ['status --json', 'prepare central /root/central.toml'])

    def test_companion_explicit_install(self):
        text = self.invoke('companion\n\n?\ninstall\n')
        self.assertIn('netbranch up', text)
        self.assertIn('sudo ./setup status --companion', text)
        self.assertIn('netbranch status --json', text)
        self.assertEqual(self.history, ['status --companion --json', 'prepare join /root/local-peer.toml',
                                        'install /root/local-peer.toml --companion', 'status --companion --json'])

    def test_reviewed_release_requires_install(self):
        release = '/netbranch-build/releases/d07191af-37d9-482b-8535-27b19f94b020'
        answers = 'central\n\nrelease\n?\n' + confirmed('/tmp/release', release + '/..', release)
        text = self.invoke(answers + '\n')
        self.assertEqual(text.count('Expected /netbranch-build/releases/<uuid>'), 2)
        self.assertIn(f'sudo ./setup install /root/central.toml {release}', text)
        self.assertIn('missing Go and GCC', text)
        self.assertIn(f'{release}/metadata/manifest.json', text)
        self.assertEqual(self.history, ['status --json', 'prepare central /root/central.toml'])
        self.invoke(answers + 'install\n')
        self.assertEqual(self.history[-2:], [f'install /root/central.toml {release}', 'status --json'])
        self.invoke('companion\n\nrelease\n' + confirmed(release) + 'install\n')
        self.assertEqual(self.history[-2:], [f'install /root/local-peer.toml {release} --companion',
                                             'status --companion --json'])

    def test_invalid_path_and_wrong_confirmation(self):
        paths = confirmed('relative.toml', '/root/../x.toml', '/root/bad;cmd.toml', '/root/site.toml')
        text = self.invoke('bad\njoin\n' + paths + 'yes\n')
        self.assertEqual(text.count('Use a canonical absolute .toml path.'), 3)
        self.assertEqual(self.history, ['status --json', 'prepare join /root/site.toml'])

    def test_reject_mismatched_paths_and_allow_quit_at_repeat(self):
        text = self.invoke('join\n/root/one.toml\n/root/two.toml\n' + confirmed('/root/three.toml') + '\n')
        self.assertIn('Entries differ', text)
        self.assertEqual(self.history, ['status --json', 'prepare join /root/three.toml'])
        self.invoke('join\n/root/one.toml\nq\n')
        self.assertEqual(self.history, ['status --json'])

    def test_resume_uses_original_files(self):
        self.states.write_text('commissioning-interrupted\nservices-active\n')
        self.invoke('central\n\nrelease\n')
        self.assertEqual(self.history, ['status --json'])
        self.invoke('central\n\ninstall\n')
        self.assertEqual(self.history, ['status --json'])
        self.invoke('central\n' + confirmed('/root/original.toml') + 'resume\n')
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
        self.states.write_text('services-active\n')
        (self.home / 'inconsistent').touch()
        self.assertIn('Invalid status response', self.invoke('status\n', expected=1))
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
