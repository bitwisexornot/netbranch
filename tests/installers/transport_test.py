#!/usr/bin/python3 -IB
# transport_test.py|tests/installers/transport_test.py|rev 4.0.0
"""Exercise real transport daemons only in a disposable, isolated systemd guest."""
import argparse
import hashlib
import http.client
import os
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import time
import tomllib

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'installers/native'))
import source

EXAMPLES = REPO / 'examples/installers'
SERVICES = ('netbranch-signal', 'netbranch-relay')


def command(*args):
    print('+', *args, flush=True)
    subprocess.run(args, check=True, timeout=90)


def local_http(port, path):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
    try:
        conn.request('GET', path)
        response = conn.getresponse()
        response.read()
        return response.status == 200
    finally:
        conn.close()


def ready():
    for _ in range(60):
        try:
            if (local_http(33090, '/metrics') and local_http(33091, '/metrics')
                    and local_http(33092, '/ready')):
                break
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.5)
    else:
        raise RuntimeError('local transport readiness timeout')
    with socket.create_connection(('127.0.0.1', 33074), timeout=4):
        pass
    with socket.create_connection(('127.0.0.1', 33075), timeout=4):
        pass
    # RFC 8489 Binding Request with no optional attributes on the local STUN socket.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(4)
        transaction = secrets.token_bytes(12)
        udp.sendto(struct.pack('!HHI12s', 1, 0, 0x2112A442, transaction), ('127.0.0.1', 3478))
        reply, peer = udp.recvfrom(1024)
        assert peer == ('127.0.0.1', 3478)
        assert struct.unpack('!HHI12s', reply[:20]) == (0x0101, len(reply) - 20, 0x2112A442, transaction)
    print('PASS Signal and Relay listeners, HTTP metrics, Relay /ready and IPv4 STUN response', flush=True)


def exercise(tmp, bindir, preflight_only):
    source.BUILD = tmp
    tmp.chmod(0o755)
    (tmp / 'work').mkdir(mode=0o755)
    (tmp / 'work').chmod(0o755)
    release = tmp / 'release'
    binaries = release / 'rootfs' / source.LIB.relative_to('/')
    binaries.mkdir(parents=True, mode=0o755)
    for path in release.rglob('*'):
        path.chmod(0o755)
    release.chmod(0o755)
    for name in [*SERVICES, 'netbranch-mesh', 'netbranch-mesh-agent']:
        program = bindir / name
        assert program.is_file() and not program.is_symlink()
        data = program.read_bytes()
        print(hashlib.sha256(data).hexdigest(), name, flush=True)
        source.write(binaries / name, data, 0o755)
        if source.ACCOUNTS[name] != 'root':
            source.ensure_account(source.ACCOUNTS[name])
    for role in ('join', 'central'):
        root = tmp / role
        root.mkdir(mode=0o700)
        raw = tomllib.loads((EXAMPLES / (role + '.toml')).read_text())
        if role == 'central':
            link = tmp / 'wave.link'
            source.write(link, (EXAMPLES / 'wave.link').read_bytes())
            cert = tmp / 'test-ca.crt'
            subprocess.run(['openssl', 'req', '-x509', '-nodes', '-newkey', 'ec',
                            '-pkeyopt', 'ec_paramgen_curve:P-256', '-days', '1', '-subj', '/CN=fixture',
                            '-keyout', tmp / 'test-ca.key', '-out', cert], check=True)
            cert.chmod(0o644)
            raw.update(pairing_file=str(link), pg_ca=str(cert), mesh_password=secrets.token_urlsafe(24))
        else:
            raw.update(endpoint='10.77.0.12:51820', label='qa')
        cfg, token = source.inputs(raw, role, False)
        source.render(root, cfg, token)
        source.own_configs(root, role)
        source.check_runtime(release, root, role)
        print('PASS', role, 'v6 staged binary accepts generated protected inputs', flush=True)
    if preflight_only:
        return
    source.trusted_dir(source.UNITS)
    units = [name + '.service' for name in SERVICES]
    targets = [(binaries / name, source.LIB / name, 0o755) for name in SERVICES]
    for unit in units:
        state = subprocess.check_output(['systemctl', 'show', '-p', 'LoadState', '--value', unit], text=True)
        assert state.strip() == 'not-found', 'require a fresh guest'
        targets.append((tmp / 'central' / source.UNITS.relative_to('/') / unit, source.UNITS / unit, 0o644))
    assert all(not os.path.lexists(dest) for _, dest, _ in targets)
    managed = []
    activated = False
    try:
        for original, dest, mode in targets:
            if dest.parent == source.LIB:
                # The guest overlay is small. Move staged binaries into the
                # same filesystem without copying the complete binary again.
                os.link(original, dest)
                managed.append(dest)
                original.unlink()
            else:
                source.write(dest, original.read_bytes(), mode)
                managed.append(dest)
        command('systemctl', 'daemon-reload')
        command('systemd-analyze', 'verify', *[source.UNITS / unit for unit in units])
        activated = True
        for action in ('start', 'restart'):
            command('systemctl', action, *units)
            ready()
            for unit in units:
                command('systemctl', 'is-active', '--quiet', unit)
                restarts = subprocess.check_output(['systemctl', 'show', '-p', 'NRestarts', '--value', unit], text=True)
                assert int(restarts) == 0, unit
            print('PASS', action, 'both transport units, zero automatic restarts', flush=True)
    except BaseException:
        for unit in units:
            subprocess.run(['journalctl', '--no-pager', '-n', '30', '-u', unit], check=False)
        raise
    finally:
        if activated:
            command('systemctl', 'stop', *units)
        for item in reversed(managed):
            item.unlink()
        command('systemctl', 'daemon-reload')
    print('PASS stopped and removed the temporary units and binaries', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bindir', type=Path, required=True)
    parser.add_argument('--preflight-only', action='store_true',
                        help='check real staged v6 binaries without installing or starting transport units')
    args = parser.parse_args()
    if os.geteuid() or not __debug__ or not Path('/run/paired-lab').is_file() or not args.bindir.is_absolute():
        parser.error('requires a disposable paired QEMU guest, root and absolute binary directory')
    os.umask(0o077)
    source.trusted_dir(source.LIB)
    with tempfile.TemporaryDirectory(prefix='nb-transport-', dir=source.LIB) as tmp:
        exercise(Path(tmp), args.bindir, args.preflight_only)


if __name__ == '__main__':
    main()
