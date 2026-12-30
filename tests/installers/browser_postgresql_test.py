# browser_postgresql_test.py|tests/installers/browser_postgresql_test.py|rev 4.0.0
"""Run the tagged browser tests against a disposable PostgreSQL 17 guest cluster."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dns_postgresql_test import run_cluster


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bindir', type=Path, default=Path('/usr/lib/postgresql/17/bin'))
    parser.add_argument('--binary', type=Path, required=True)
    args = parser.parse_args()
    if not os.geteuid() or not args.bindir.is_absolute() or not args.binary.is_absolute():
        parser.error('use an unprivileged user and absolute paths')
    os.umask(0o077)

    def test(tmp, port, password):
        fixture = tmp / 'browser-dsn'
        fixture.write_text(f'host=127.0.0.1 dbname=postgres user=nbqa port={port} '
                           f'sslmode=verify-full sslrootcert={tmp}/db.crt password={password}')
        subprocess.run([args.binary, '-test.v', '-browser-test-dsn', fixture], check=True)

    with tempfile.TemporaryDirectory(prefix='nb-browser-', dir='/tmp') as tmp:
        run_cluster(args.bindir, Path(tmp), exercise=test)


if __name__ == '__main__':
    main()
