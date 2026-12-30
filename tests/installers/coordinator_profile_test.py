# coordinator_profile_test.py|tests/installers/coordinator_profile_test.py|rev 4.0.0
"""Check a freshly built coordinator against generated v6 config in a disposable Ubuntu guest."""
import argparse
import base64
import secrets
import tomllib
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
        assert valid.returncode == 0 and 'v6 profile valid' in valid.stdout
        # A public profile alone must never start a listener.
        for action in ('check-v6', 'serve-v6'):
            invalid = run(action)
            assert invalid.returncode != 0 and 'invalid protected' in invalid.stderr
        profile = tomllib.loads(rendered)
        profile.update(database_file=str(secret / 'database.toml'),
                       wrapping_key_file=str(secret / 'wrapping.key'),
                       management_key_file=str(secret / 'management.key'),
                       issuer_ca_file=str(etc / 'ca.crt'))
        subprocess.run(['openssl', 'req', '-x509', '-nodes', '-newkey', 'ec',
                        '-pkeyopt', 'ec_paramgen_curve:P-256', '-days', '1', '-subj', '/CN=fixture',
                        '-keyout', etc / 'ca.key', '-out', etc / 'ca.crt'], check=True)
        (etc / 'ca.crt').chmod(0o644)
        for name in ('wrapping.key', 'management.key'):
            source.write(secret / name, base64.b64encode(secrets.token_bytes(32)).decode() + '\n', 0o400)
        db = dict(schema=1, host='writer.example.org', hostaddr='127.0.0.1', port=55517,
                  database='netbranch_mesh', user='netbranch_mesh', password=secrets.token_urlsafe(24),
                  ca_file=str(etc / 'ca.crt'))
        source.write(secret / 'database.toml', source.toml(db), 0o400)
        cfg.write_text(source.toml(profile))
        checked = run('check-v6')
        assert checked.returncode == 0, checked.stderr
        duplicate = dict(profile, wrapping_key_file=profile['management_key_file'])
        cfg.write_text(source.toml(duplicate))
        assert run('check-v6').returncode != 0
        cfg.write_text(rendered.replace('127.0.0.1:33080', '0.0.0.0:33080'))
        assert run('inspect-v6').returncode != 0
        print('PASS Management v6 inspection and complete preflight, missing inputs, reused key and public bind refused')


if __name__ == '__main__':
    main()
