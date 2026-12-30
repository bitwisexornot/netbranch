#!/usr/bin/python3 -IB
# toolchain_test.py|tests/installers/toolchain_test.py|rev 4.0.0
"""Verify an offline toolchain in isolated temporary storage on a disposable Ubuntu guest."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'installers/native'))
import source


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError('expected invalid input to be refused')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    args = parser.parse_args()
    if not __debug__ or os.geteuid() or not args.archive.is_absolute():
        parser.error('use a disposable guest as root with an absolute archive path')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='nb-go-check-', dir='/tmp') as tmp:
        base = Path(tmp)
        destination = base / 'go'
        assert source.go_cache_path(dict(source_cache=str(base/'proxy'))) == base/'toolchain'/source.GO_TAR
        damaged = base / 'bad.tar.gz'
        damaged.write_bytes(b'not an approved toolchain')
        reject(source.stage_go, destination, damaged)
        assert not destination.exists()
        link = base / 'untrusted.tar.gz'
        link.symlink_to(args.archive)
        reject(source.stage_go, destination, link)
        assert not destination.exists()
        damaged.chmod(0o755)
        reject(source.check_amd64, damaged)
        print('PASS rejects wrong digest, archive symlink and non-ELF input', flush=True)
        source.stage_go(destination, args.archive)
        go = destination / 'bin/go'
        original = go.stat()
        assert original.st_uid == 0 and original.st_mode & 0o777 == 0o755
        result = subprocess.check_output([go, 'env', 'GOVERSION', 'GOHOSTOS', 'GOHOSTARCH'],
                                         text=True, cwd=base, env={'HOME': tmp, 'PATH': '/usr/bin:/bin',
                                         'GOWORK': 'off', 'GOPATH': str(base / 'cache'), 'GOTOOLCHAIN': 'local', 'GOPROXY': 'off'})
        assert result.splitlines() == ['go1.26.12', 'linux', 'amd64']
        print('PASS offline Go SHA-256, ownership, version and host ABI', *result.splitlines(), flush=True)
        reject(source.stage_go, destination, args.archive)
        assert go.stat().st_ino == original.st_ino
        print('PASS preserves existing compiler', flush=True)


if __name__ == '__main__':
    main()
