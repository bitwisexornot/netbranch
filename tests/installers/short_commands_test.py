# short_commands_test.py|tests/installers/short_commands_test.py|rev 1.1.0
"""Exercise native short commands on a disposable Ubuntu guest without activating services."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib
import unittest

REPO = Path(__file__).resolve().parents[2]
INSTALL = REPO / 'installers/native/netbranch-install/netbranch-install'
EXAMPLES = REPO / 'examples/installers'


@unittest.skipUnless(os.geteuid() == 0, 'run as root on a disposable guest')
class ShortCommands(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir='/root')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.config = self.root / 'recipe.toml'
        self.program = INSTALL
        self.calls = self.root / 'calls'

    def recipe(self, text):
        self.config.write_text(text)
        self.config.chmod(0o600)

    def central(self):
        link = self.root / 'wave.link'
        link.write_bytes((EXAMPLES / link.name).read_bytes())
        link.chmod(0o600)
        self.recipe('role = "central"\npublic_url = "https://connect.example.org"\n'
                    f'pairing_file = "{link}"\ndns_enabled = false\nhttps_mode = "existing"\n'
                    'mesh_password = "fixture-password"\n')

    def execute(self, *args, code=0):
        result = subprocess.run([self.program, *args], stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, timeout=120)
        self.assertNotIn('AAECAwQF', result.stdout + result.stderr)
        self.assertNotIn('fixture-password', result.stdout + result.stderr)
        self.assertEqual(result.returncode, code, result.stderr)
        return result.stdout

    def assert_guidance(self, path):
        lines = path.read_text().splitlines()
        for i, line in enumerate(lines):
            if '=' in line and not line.startswith(('#', '[')):
                self.assertGreater(i, 0)
                self.assertRegex(lines[i-1], r'^# (Required|Optional|Automatic)\b', line.split('=')[0])

    def test_input_guidance(self):
        for name in ('central', 'join', 'server', 'site-request', 'migration', 'private-entry/entry'):
            with self.subTest(name=name):
                self.assert_guidance(EXAMPLES / (name + '.toml'))

    def test_prepare_existing_central_and_render(self):
        self.central()
        plan = json.loads(self.execute('prepare', self.config, '--non-interactive', '--json'))
        self.assertEqual((plan['state'], plan['role'], plan['issuer']),
                         ('planned', 'central', 'https://login.example.org'))
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o600)
        self.assertEqual(tomllib.loads(self.config.read_text())['issuer'], plan['issuer'])
        self.assert_guidance(self.config)
        preview = self.root / 'preview'
        self.execute('render', self.config, preview)
        self.assertTrue((preview / 'etc/netbranch/central.toml').is_file())
        self.execute('render', self.config, preview, code=2)

    def test_prepare_partial_endpoint_and_read_only_plan(self):
        self.recipe('coordinator = "https://connect.example.org"\nendpoint = "192.0.2.10:51820"\n')
        plan = json.loads(self.execute('prepare', 'join', self.config, '--json'))
        self.assertEqual((plan['state'], plan['role']), ('planned', 'join'))
        self.assert_guidance(self.config)
        original = self.config.read_bytes()
        self.assertEqual(tomllib.loads(original.decode())['role'], 'join')
        for args in [('plan', self.config), ('plan', '--config', self.config, '--non-interactive')]:
            result = json.loads(self.execute(*args, '--json'))
            for key in ('state', 'role', 'coordinator', 'packages', 'programs'):
                self.assertEqual(result[key], plan[key])
        self.assertEqual(self.config.read_bytes(), original)

    def record_helpers(self):
        # Isolate dispatch checks from real account, package and service changes.
        self.program = self.root / 'bin' / INSTALL.name
        self.program.parent.mkdir()
        shutil.copy2(INSTALL, self.program)
        recorder = self.root / 'source.py'
        recorder.write_text("""import json, sys
from pathlib import Path
base = Path(__file__).parent
with (base / 'calls').open('a') as calls:
    print(json.dumps(sys.argv[1:]), file=calls)
if (base / ('fail-' + sys.argv[1])).exists():
    sys.exit(7)
if '--output' in sys.argv:
    Path(sys.argv[sys.argv.index('--output') + 1]).mkdir()
print(json.dumps({'action': sys.argv[1]}))
""")
        for name in ('dns.py', 'release.py'):
            shutil.copy2(recorder, self.root / name)

    def history(self):
        entries = [json.loads(line) for line in self.calls.read_text().splitlines()]
        self.calls.unlink()
        return entries

    def test_grouped_dispatch_and_release_reuse(self):
        self.record_helpers()
        self.central()
        self.execute('install', self.config)
        entries = self.history()
        self.assertEqual([a[0] for a in entries], ['render', 'plan', 'central'])
        self.assertEqual(len({args[args.index('--config') + 1] for args in entries}), 1)
        self.assertTrue(all('--non-interactive' in args for args in entries))
        self.recipe('role = "join"\ncoordinator = "https://connect.example.org"\n')
        release = '/netbranch-build/releases/fixture'
        self.assertEqual(json.loads(self.execute('install', self.config, release, '--companion',
                                                 '--json')), {'action': 'join'})
        entries = self.history()
        self.assertEqual([a[0] for a in entries], ['render', 'plan', 'join'])
        self.assertIn('--companion', entries[-1])
        self.assertEqual(entries[-1][entries[-1].index('--release') + 1], release)
        self.execute('status', '--companion')
        self.assertEqual(self.history(), [['source-status', '--companion']])

    def test_stop_on_failure_before_publish_or_deploy(self):
        self.record_helpers()
        self.central()
        original = self.config.read_bytes()
        for phase, expected in [('render', ['render']), ('plan', ['render', 'plan'])]:
            failure = self.root / ('fail-' + phase)
            failure.touch()
            for action in ('prepare', 'install'):
                self.assertEqual(self.execute(action, self.config, '--json', code=7), '')
                self.assertEqual([a[0] for a in self.history()], expected)
                self.assertEqual(self.config.read_bytes(), original)
                self.assertFalse(list(self.root.glob('.recipe.inputs-*')))
            failure.unlink()

    def test_reject_ambiguous_or_unsafe_input_before_helpers(self):
        self.record_helpers()
        self.central()
        for args in [('prepare', 'join', self.config), ('install', self.config, '--companion'),
                     ('install', self.config, '--role', 'join'), ('install', self.config, 'relative'),
                     ('install', self.config, '/release', '/extra'), ('install', self.config, '--json', '--json'),
                     ('render', self.config), ('plan', self.config, '--config', self.config),
                     ('status', self.config), ('migrate', self.config)]:
            with self.subTest(args=args):
                self.execute(*args, code=2)
        self.recipe('coordinator = "https://connect.example.org"\n')
        self.execute('install', self.config, code=2)
        self.recipe('role = "join"\ncoordinator = "https://connect.example.org"\n')
        self.config.chmod(0o644)
        self.execute('install', self.config, code=2)
        self.assertFalse(self.calls.exists())

    def test_site_and_lifecycle_shortcuts(self):
        self.record_helpers()
        self.recipe('role = "central"\nsite = 0\npg_password = "fixture-password"\n')
        request = self.root / 'site.toml'
        self.execute('reserve-site', self.config, request)
        self.assertEqual(self.history()[0][3:], ['--request', str(request), '--non-interactive'])
        self.execute('export-hosts', self.config, '42', self.root / 'hosts.tsv')
        self.assertEqual(self.history()[0][3:], ['--site', '42', '--output', str(self.root / 'hosts.tsv')])
        self.execute('enroll-central', self.config, self.root)
        self.assertEqual(self.history()[0][3:], ['--handoff', str(self.root)])
        self.execute('upgrade', '/release')
        self.assertEqual(self.history(), [['upgrade', '--release', '/release']])


if __name__ == '__main__':
    unittest.main()
