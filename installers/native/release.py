# release.py|installers/native/release.py|rev 6.0.1
"""Reversible binary-only replacement of a staged, matching v6 source release."""
import argparse
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import source

ROOT = Path('/')
RELEASES = source.BUILD / 'releases'
RECEIPT = source.RECEIPT
HISTORY = RECEIPT.parent / 'previous.json'
JOURNAL = RECEIPT.parent / 'transition.json'
LOCK = Path('/run/netbranch-install.lock')
LIB = source.LIB.relative_to('/')
UNITS = source.UNITS.relative_to('/')
DOCS = Path('usr/local/share/doc/netbranch')
check = source.check


def uuid4(value):
    check(isinstance(value, str) and str(uuid.UUID(value, version=4)) == value, 'invalid installation or release ID')
    return value


def trusted(path):
    for parent in reversed(path.parents):
        if parent != ROOT and ROOT not in parent.parents:
            continue
        info = parent.lstat()
        check(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
              f'untrusted directory {parent}')


def regular(path, *, private=False):
    trusted(path)
    info = path.lstat()
    check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not info.st_mode & 0o022,
          f'unsafe file {path}')
    if private:
        check(info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o600, f'expected private root file {path}')
    return info


def read_json(path, private=True):
    info = regular(path, private=private)
    check(info.st_uid == 0 and info.st_size < 1024 * 1024, 'invalid metadata owner or size')
    def unique(pairs):
        values = dict(pairs)
        check(len(values) == len(pairs), 'duplicate metadata field')
        return values
    obj = json.loads(path.read_bytes(), object_pairs_hook=unique)
    check(isinstance(obj, dict), 'invalid release metadata')
    return obj


def sync_parent(path):
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(path, obj):
    trusted(path)
    if os.path.lexists(path):
        regular(path, private=True)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode='w') as f:
            temp = Path(f.name)
            json.dump(obj, f, indent=2)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
        sync_parent(path)
    finally:
        if temp:
            temp.unlink(missing_ok=True)


# Revalidate ownership and inode metadata every time. Hash each unchanged
# inode only once within one locked operation, even on software-emulated guests.
digests = {}


def inspect_file(path, name):
    info = regular(path)
    identity = (info.st_dev, info.st_ino, info.st_ctime_ns, info.st_mtime_ns, info.st_size)
    digest = digests.get(identity)
    if digest is None:
        with path.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        digests[identity] = digest
    return dict(path=name, uid=info.st_uid, gid=info.st_gid, mode=oct(stat.S_IMODE(info.st_mode)), sha256=digest)


def programs(role):
    check(role in source.PROGRAMS, 'unknown installation role')
    return {str(LIB / name) for name in source.PROGRAMS[role]}


def entries(rows):
    check(isinstance(rows, list) and rows, 'empty file inventory')
    result = {}
    for row in rows:
        check(set(row) == {'path', 'uid', 'gid', 'mode', 'sha256'}, 'invalid file metadata')
        name = row['path']
        check(isinstance(name, str) and name and str(Path(name)) == name and not Path(name).is_absolute()
              and '..' not in Path(name).parts and name not in result, 'unsafe or repeated inventory path')
        check(type(row['uid']) is int and type(row['gid']) is int and re.fullmatch('[0-9a-f]{64}', row['sha256']),
              'invalid inventory digest or ownership')
        result[name] = row
    return result


def release(path, role):
    """Only /netbranch-build/releases/<uuid>/rootfs and the exact manifest are accepted."""
    check(path.parent == RELEASES, 'supply an absolute staged release directory under /netbranch-build/releases')
    uuid4(path.name)
    data = read_json(path / 'metadata/manifest.json', private=False)
    check(data['schema'] == 1 and data['role'] == role and data['os'] == 'ubuntu-26.04'
          and data['architecture'] == 'x86_64' and re.fullmatch('[0-9a-f]{40}([0-9a-f]{24})?', data['revision']),
          'incompatible release')
    semver(data)
    files = entries(data['files'])
    required = programs(role)
    docs = {str(DOCS / name) for name in ('LICENSE', 'management/LICENSE',
                                         'services/transport/signal/LICENSE', 'services/transport/relay/LICENSE')}
    check(required <= files.keys() <= required | docs, 'release must contain only matching programs and notices')
    root = path / 'rootfs'
    trusted(root / 'placeholder')
    observed = set()
    for entry in root.rglob('*'):
        info = entry.lstat()
        check(info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022, 'unsafe release ownership')
        if stat.S_ISDIR(info.st_mode):
            continue
        name = str(entry.relative_to(root))
        check(name in files and inspect_file(entry, name) == files[name], 'staged inventory differs from manifest')
        check(files[name]['mode'] == ('0o755' if name in required else '0o644'), 'unexpected release file mode')
        observed.add(name)
    check(observed == files.keys(), 'incomplete staged release')
    return data


def validate(receipt):
    check(set(receipt) == {'schema','role','installation_id','revision','release','state','files'}
          and receipt['schema'] == 1 and receipt['state'] == 'services-active', 'requires a completed source deployment')
    uuid4(receipt['installation_id'])
    role = receipt['role']
    names = programs(role)
    base = release(RELEASES / uuid4(receipt['release']), role)
    files = entries(receipt['files'])
    check(base['revision'] == receipt['revision'] and all(files.get(row['path']) == row for row in base['files']),
          'installed receipt differs from its original release')
    required = names | {str(UNITS / (p + '.service')) for p in source.PROGRAMS[role]}
    if role == 'central':
        required |= {'etc/netbranch/' + x for x in ['central.toml','signal.toml','relay.toml','secrets/mesh/wave.link',
            'secrets/mesh/transport.pem','secrets/mesh/wrapping.key','secrets/mesh/management.key','secrets/mesh/database.toml']}
    else:
        required.add('etc/netbranch/agent.toml')
    check(required <= files.keys(), 'incomplete installation receipt')
    return files


def verify_live(receipt, alternate=None):
    files = validate(receipt)
    role = receipt['role']
    other = validate(alternate) if alternate else {}
    if alternate:
        check(alternate['role'] == role and alternate['installation_id'] == receipt['installation_id']
              and other.keys() == files.keys(), 'unrelated rollback receipt')
    for name, row in files.items():
        if alternate and name not in programs(role):
            check(other[name] == row, 'rollback cannot change private inputs, units or notices')
        live = inspect_file(ROOT / name, name)
        check(live == row or alternate and live == other[name], f'installed file drift at {name}')
    profile = ROOT / 'etc/netbranch' / ('central.toml' if role == 'central' else 'agent.toml')
    cfg = tomllib.loads(profile.read_text())
    check(cfg['installation_id'] == receipt['installation_id'], 'installation identity mismatch')
    if role == 'join':
        check(cfg['state_dir'] == '/var/lib/netbranch/agent', 'unknown agent state location')
        if cfg['role'] == 'machine':
            check('etc/netbranch/secrets/agent/build.invite' in files, 'missing protected enrollment record')


def semver(data):
    # Manifests from the first 6.0.0 source installers predate the version field.
    value = data.get('version', '6.0.0')
    check(isinstance(value, str) and re.fullmatch(r'6\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', value),
          'unsupported NetBranch release, use a separate installation for a different protocol')
    return tuple(int(n) for n in value.split('.'))


def check_forward(current, candidate):
    old = release(RELEASES / uuid4(current['release']), current['role'])
    check(semver(candidate) >= semver(old), 'refusing a downgrade, use the recorded rollback')


def human(receipt):
    return receipt['role']=='join' and tomllib.loads((ROOT/'etc/netbranch/agent.toml').read_text())['role']=='human'


def check_console():
    location = ROOT / 'run/netbranch-v6/agent.sock'
    owner = location.lstat()
    if not stat.S_ISSOCK(owner.st_mode) or owner.st_uid != 0:
        raise OSError('local console socket unavailable')
    # Report daemon readiness separately from a user having signed in.
    import socket
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(3)
        sock.connect(str(location))


def admit(receipt, alternate=None):
    # Binary replacement and recovery use one adjacent temporary file at a time.
    # Do not stop a healthy service without room to restore the largest file.
    sizes = [(RELEASES / item['release'] / 'rootfs' / name).stat().st_size
             for item in (receipt, alternate) if item for name in programs(item['role'])]
    source.disk_budget([(ROOT / LIB, max(sizes)), (RECEIPT.parent, 2*1024**2)])


def repair(receipt):
    """Restore missing or damaged release executables without changing enrollments."""
    files = validate(receipt)
    role = receipt['role']
    names = programs(role)
    needed = []
    for name, row in files.items():
        path = ROOT / name
        if name in names:
            trusted(path)
            if os.path.lexists(path):
                st = regular(path)
                check(st.st_uid == st.st_gid == 0, 'unexpected live executable owner')
                if inspect_file(path,name)==row:
                    continue
            needed.append(name)
        else:
            check(inspect_file(path,name)==row, f'preserve configuration drift at {name}')
    staged=RELEASES/receipt['release']
    admit(receipt)
    source.check_runtime(staged,ROOT,role)
    before=device_identity(receipt)
    units=[p+'.service' for p in source.PROGRAMS[role]]
    if needed:
        command('systemctl','stop',*reversed(units))
        # No other release or mutable state is touched. A failed replacement
        # can always resume from the same verified receipt.
        for name in needed:
            replace_binary(staged/'rootfs'/name, ROOT/name, files[name], missing_ok=True)
    verify_live(receipt)
    command('systemctl','start',*units)
    healthy(receipt,before if needed else None)
    return receipt


def target_receipt(current, path):
    data = release(path, current['role'])
    check_forward(current, data)
    staged = entries(data['files'])
    names = programs(current['role'])
    original = entries(release(RELEASES / current['release'], current['role'])['files'])
    check(original.keys() == staged.keys() and all(staged[n] == original[n] for n in staged.keys() - names),
          'binary-only replacement cannot add or change license files')
    check(any(staged[n] != original[n] for n in names), 'no program has changed')
    return dict(current, release=path.name, revision=data['revision'],
                files=[staged.get(row['path'], row) for row in current['files']])


def device_identity(receipt):
    if receipt['role'] != 'join' or human(receipt):
        return None
    state = read_json(ROOT / 'var/lib/netbranch/agent/device.json')
    check(state['Installation'] == receipt['installation_id'] and state['Network'] and state['Join']
          and state['Serial'] > 0, 'agent must be enrolled and active before upgrade')
    stable = ['Installation','Origin','Role','Label','Endpoint','Operation','Network','Join','Secret','Management','Address']
    fingerprint = hashlib.sha256(json.dumps([state[key] for key in stable]).encode()).hexdigest()
    return fingerprint, state['Serial']


def command(*args):
    subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   timeout=90, check=True)


def healthy(receipt, before):
    role = receipt['role']
    units = [p + '.service' for p in source.PROGRAMS[role]]
    # Only a replacement of an enrolled machine supplies a previous identity.
    # A fresh serial requires a round trip, even when systemd is already ready.
    deadline = time.monotonic() + (240 if before is not None else 90)
    delay = 1
    waiting = 'service readiness'
    while time.monotonic() < deadline:
        try:
            if before is not None:
                # Avoid repeatedly starting systemctl and the Go CLI while
                # the agent is still waiting for its first post-restart map.
                waiting = 'a fresh coordinator serial'
                current = device_identity(receipt)
                check(current[0] == before[0], 'private device identity changed')
                if current[1] <= before[1]:
                    raise BlockingIOError('awaiting post-restart map')
            waiting = 'active systemd units'
            for unit in units:
                command('systemctl', 'is-active', '--quiet', unit)
            if human(receipt):
                waiting = 'the local console socket'
                check_console()
            elif role == 'join':
                waiting = 'an active enrolled interface'
                command(str(source.LIB / 'netbranch-mesh-agent'), '-action', 'status-v6',
                        '-config', '/etc/netbranch/agent.toml')
                after = device_identity(receipt)
                check(not before or after[0] == before[0], 'private device identity changed')
                if before and after[1] <= before[1]:
                    waiting = 'a fresh coordinator serial'
                    raise BlockingIOError('awaiting post-restart map')
            else:
                for port, route in [(33080, '/readyz'), (33090, '/metrics'), (33091, '/metrics'), (33092, '/ready')]:
                    waiting = f'local readiness on port {port}'
                    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
                    try:
                        conn.request('GET', route)
                        if conn.getresponse().status != 200:
                            raise OSError('service not ready')
                    finally:
                        conn.close()
            return
        except (subprocess.SubprocessError, OSError, http.client.HTTPException):
            remaining = deadline - time.monotonic()
            if remaining > 0:
                time.sleep(min(delay, remaining))
                if before is not None:
                    delay = min(5, delay * 2)
    raise ValueError('readiness deadline exceeded waiting for ' + waiting)


def replace_binary(src, dest, row, *, missing_ok=False):
    if not missing_ok or os.path.lexists(dest):
        regular(dest)
    else:
        trusted(dest)
    check(inspect_file(src, row['path']) == row, 'staged binary changed')
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as f:
            tmp = Path(f.name)
            with src.open('rb') as reader:
                shutil.copyfileobj(reader, f)
            f.flush()
            os.fchmod(f.fileno(), 0o755)
            os.fsync(f.fileno())
        check(inspect_file(tmp, row['path']) == row, 'binary copy failed verification')
        os.replace(tmp, dest)
        sync_parent(dest)
    finally:
        if tmp:
            tmp.unlink(missing_ok=True)


def switch(receipt, alternate):
    verify_live(receipt, alternate)
    role = receipt['role']
    before = device_identity(receipt)
    units = [p + '.service' for p in source.PROGRAMS[role]]
    command('systemctl', 'stop', *reversed(units))
    rows = entries(receipt['files'])
    for name in sorted(programs(role)):
        replace_binary(RELEASES / receipt['release'] / 'rootfs' / name, ROOT / name, rows[name])
    verify_live(receipt)
    command('systemctl', 'start', *units)
    healthy(receipt, before)
    verify_live(receipt)


def transaction(action, target):
    digests.clear()
    current = read_json(RECEIPT)
    if os.path.lexists(JOURNAL):
        check(action == 'rollback', 'an interrupted transition requires rollback first')
        state = read_json(JOURNAL)
        old, new = state['old'], state['new']
        check(current == old or current == new, 'active receipt differs from transition')
        switch(old, new)
        publish(RECEIPT, old)
        JOURNAL.unlink()
        sync_parent(JOURNAL)
        return old
    if action == 'repair':
        return repair(current)
    verify_live(current)
    if action == 'upgrade':
        next_receipt = target_receipt(current, target)
    else:
        history = read_json(HISTORY)
        check(history['new'] == current, 'no rollback for the current release')
        next_receipt = history['old']
        verify_live(current, next_receipt)
    role = current['role']
    admit(current,next_receipt)
    if action == 'upgrade':
        healthy(current, None)
    source.check_runtime(RELEASES / next_receipt['release'], ROOT, role)
    state = dict(old=current, new=next_receipt)
    publish(JOURNAL, state)
    try:
        switch(next_receipt, current)
        if action == 'upgrade':
            publish(HISTORY, state)
        publish(RECEIPT, next_receipt)
    except BaseException:
        try:
            switch(current, next_receipt)
            publish(RECEIPT, current)
        except BaseException as exc:
            raise ValueError('recovery incomplete, preserve the transition and rerun rollback') from exc
        JOURNAL.unlink()
        sync_parent(JOURNAL)
        raise
    JOURNAL.unlink()
    sync_parent(JOURNAL)
    return next_receipt


def select_companion():
    global RECEIPT, JOURNAL, HISTORY
    source.select_companion()
    RECEIPT = source.RECEIPT
    JOURNAL = RECEIPT.parent / 'transition.json'
    HISTORY = RECEIPT.parent / 'previous.json'


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('action', choices=['upgrade','rollback','repair'])
    cli.add_argument('--release', type=source.absolute)
    cli.add_argument('--companion', action='store_true')
    cli.add_argument('--json', action='store_true')
    args = cli.parse_args()
    check((args.action == 'upgrade') == bool(args.release), 'only upgrade requires --release /netbranch-build/releases/<id>')
    check(os.geteuid()==0 and platform.freedesktop_os_release().get('VERSION_ID')=='26.04'
          and platform.freedesktop_os_release()['ID']=='ubuntu' and platform.machine()=='x86_64','requires Ubuntu 26.04 amd64 and sudo')
    os.umask(0o077)
    os.environ['PATH']='/usr/sbin:/usr/bin:/sbin:/bin'
    with os.fdopen(os.open(LOCK,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600),'r+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if args.companion:
            select_companion()
        check(not os.path.lexists(source.progress_path()), 'resume-install must finish before a release transition')
        receipt=transaction(args.action,args.release)
    report={k:receipt[k] for k in ('state','role','revision','release')}
    print(json.dumps(report) if args.json else '\n'.join(f'{key}: {value}' for key,value in report.items()))


if __name__=='__main__':
    try:
        main()
    except (ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError) as exc:
        print('release operation failed:',str(exc) if type(exc) is ValueError else type(exc).__name__,file=sys.stderr)
        sys.exit(1)
