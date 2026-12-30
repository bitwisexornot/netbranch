# coordinator_profile_test.py|tests/installers/coordinator_profile_test.py|rev 4.0.0
"""Check a freshly built coordinator against generated v6 config in a disposable Ubuntu guest."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'installers/native'))
import source


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--binary', type=Path, required=True)
    args = cli.parse_args()
    if not __debug__ or not args.binary.is_absolute():
        cli.error('supply a guest-local binary with an absolute path')
    with tempfile.TemporaryDirectory() as directory:
        etc = Path(directory)
        source.signing_key(etc)
        secret = etc / 'secrets/mesh'
        examples = REPO / 'examples/installers'
        token = (examples / 'wave.link').read_text()
        source.write(secret / 'wave.link', token, 0o400)
        cfg = etc / 'central.toml'
        rendered = (examples / 'generated/central.toml').read_text().replace('/etc/netbranch/secrets/mesh', str(secret))
        source.write(cfg, rendered, 0o640)

        def run(action):
            r = subprocess.run([args.binary, action, '--config', cfg], capture_output=True, text=True, timeout=20)
            assert token.strip() not in r.stdout + r.stderr
            assert 'PRIVATE KEY' not in r.stdout + r.stderr
            return r

        valid = run('inspect-v6')
        assert valid.returncode == 0 and 'deployment unavailable' in valid.stdout
        for action in ('check-v6', 'serve-v6'):
            invalid = run(action)
            assert invalid.returncode != 0 and 'deployment blocked' in invalid.stderr
        cfg.write_text(rendered.replace('127.0.0.1:33080', '0.0.0.0:33080'))
        assert run('inspect-v6').returncode != 0
        print('PASS real Management v6 inspect, blocked deployment, unsafe public bind refused')


if __name__ == '__main__':
    main()
