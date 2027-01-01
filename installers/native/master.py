# master.py|installers/native/master.py|rev 1.2.0
"""Project one host's private TOML onto the existing NetBranch v6 installer contracts."""
import argparse
import base64
import binascii
import fcntl
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys
import tempfile
import tomllib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import browser_entry
import dns
import source
from source import absolute, check

NATIVE = HERE / 'netbranch-install/netbranch-install'
ROOTS = source.ETC / 'roots'
LIMIT = 65535
PEM_LIMIT = 2 << 20
CADDY_LIMIT = 256 << 20


def parents(path, *, allow_missing=False):
    for folder in reversed(path.parents):
        if allow_missing and not os.path.lexists(folder):
            break
        info = folder.lstat()
        check(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
              'Use real, root-controlled directories without group or other writes')


def read(path, *, limit=LIMIT, private=True):
    parents(path)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        check(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
              and not info.st_mode & 0o7022 and 0 < info.st_size <= limit,
              'Use a regular, single-link, root-owned input with safe mode and size')
        if private:
            check(stat.S_IMODE(info.st_mode) in (0o400, 0o600), 'Use 0400 or 0600 for private inputs')
        data = stream.read(limit + 1)
        check(len(data) == info.st_size, 'Input changed during read')
        return data


def certificates(path):
    data = read(path, limit=PEM_LIMIT, private=False)
    # These outputs are world-readable. Never accept mixed key/certificate PEMs.
    check(re.fullmatch(rb'(?:\s*-----BEGIN CERTIFICATE-----[a-zA-Z0-9+/=\s]+'
                       rb'-----END CERTIFICATE-----\s*)+', data), 'Expected only PEM certificates')
    ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=data.decode('ascii'))
    return data


def table(data, label, keys):
    check(type(data) is dict and data.keys() <= set(keys), f'Unknown field or invalid table in {label}')
    return data


def enrollment(fields, kind, generated, outputs):
    key = 'pairing' if kind == 'central' else 'invitation'
    file_key = key + '_file'
    inline = fields.pop(key, '')
    path = fields.get(file_key, '')
    check(type(inline) is str and type(path) is str and not (inline and path),
          f'Provide one of {key} or {file_key} as text')
    if not (inline or path):
        return ''
    token = inline or read(absolute(path)).decode()
    _, token = source.parse_token(token, 'WAV1' if kind == 'central' else 'NBI1')
    check(not token.endswith('.' + source.EXAMPLE_SECRET), 'Replace example enrollment material')
    if inline:
        dest = generated / ('wave.link' if kind == 'central' else 'build.invite')
        outputs[dest] = ((token + '\n').encode(), 0o600)
        fields[file_key] = str(dest)
    return token


def writer(cfg):
    check(re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}', cfg['pg_host']),
          'Set pg_host to the writer TLS hostname')
    if cfg['pg_hostaddr']:
        address = ipaddress.IPv4Address(cfg['pg_hostaddr'])
        check(not address.is_unspecified and not address.is_multicast, 'Use a writer unicast address')
    for key in ('mesh_database', 'mesh_user', 'mesh_owner'):
        if cfg[key]:
            check(re.fullmatch('[a-zA-Z_][a-zA-Z0-9_-]{0,62}', cfg[key]), f'Invalid {key}')
    if cfg['dns_enabled']:
        check(cfg['pg_user'] not in (cfg['mesh_user'], cfg['mesh_owner']),
              'Use a separate restricted login for PowerDNS')
    if cfg['https_mode'] == 'auto':
        check(all(cfg[k] != source.EXAMPLES[k] for k in ('email', 'zerossl_eab_kid', 'zerossl_eab_hmac')),
              'Replace example ZeroSSL contact and credentials')
    if cfg['site'] == 1:
        seed = absolute(cfg['ha_seed_directory'])
        for name in ('wrapping.key', 'management.key', 'transport.pem'):
            raw = read(seed / name)
            check(stat.S_IMODE(seed.stat().st_mode) == 0o700 and stat.S_IMODE((seed / name).stat().st_mode) == 0o400,
                  'Use a 0700 seed directory and 0400 HA inputs')
            if name != 'transport.pem':
                check(len(base64.b64decode(raw.strip(), validate=True)) == 32, 'Invalid HA key size')
            else:
                public = subprocess.run(['/usr/bin/openssl', 'pkey', '-pubout', '-outform', 'DER',
                                         '-passin', 'pass:'], input=raw, capture_output=True, timeout=10, check=True)
                check(len(public.stdout) == 44 and public.stdout[:-32] == bytes.fromhex('302a300506032b6570032100'),
                      'Expected shared Ed25519 key')


def recipe(master, kind, generated, outputs):
    central = kind == 'central'
    role = 'central' if central else 'join'
    options = (set(source.CENTRAL) - {'public_url', 'network', 'pg_ca', 'issuer_ca_file'} | {'pairing'}
               if central else set(source.JOIN) - {'coordinator', 'ca_file'} | {'invitation'})
    fields = dict(table(master.get(kind, {}), kind, options))
    if central:
        check(fields.get('pg_host'), 'Set central.pg_host to the PostgreSQL writer')
    fields.update(table(master.get('build', {}), 'build', set(source.COMMON) - {'schema'}))
    fields['public_url' if central else 'coordinator'] = master.get('coordinator', '')
    token = enrollment(fields, kind, generated, outputs)
    roots = {'writer': 'pg_ca', 'issuer': 'issuer_ca_file'} if central else {'coordinator': 'ca_file'}
    for name, key in roots.items():
        if name in master.get('trust', {}):
            destination = ROOTS / (name + '.crt')
            outputs[destination] = (certificates(absolute(master['trust'][name])), 0o644)
            fields[key] = str(destination)
    cfg, _ = source.inputs(fields, role, False, complete=True, enrollment=token)
    if central:
        writer(cfg)
    body = source.recipe(cfg).encode()
    expected = dict(cfg)
    if not central and not token:
        expected.pop('invitation_file')  # The attended template omits the unused path.
    check(len(body) <= LIMIT and tomllib.loads(body.decode()) == expected,
          'Generated recipe is too large or could not preserve its settings')
    outputs[generated / (kind + '.toml')] = (body, 0o600)
    return cfg


def site_request(site, cfg, generated, outputs):
    check(cfg['dns_enabled'], 'Site reservations require central DNS')
    data = dict(table(site, 'site', {'label', 'interface', 'output', 'requested_site', 'expected_hosts', 'hosts'}))
    check(data.get('label') and data.get('interface'), 'Provide site.label and site.interface')
    number = data.pop('requested_site', None)
    dns.check_requested_site(number, cfg['dns_site_count'])
    hosts = data.pop('expected_hosts', None)
    if hosts is not None:
        check(number is not None and type(hosts) is dict, 'Set requested_site for site.expected_hosts')
        hosts = dict(hosts)
        for name, last in dns.INFRA.items():
            hosts.setdefault(name, f'172.16.{number}.{last}')
    path = generated / 'site-request.toml'
    extra = data.pop('hosts', None)
    body, folder, _ = dns.request_body(path, data, number, hosts, extra)
    parents(folder, allow_missing=True)
    check(folder not in generated.parents, 'Keep the handoff separate from the master')
    outputs[path] = (body.encode(), 0o600)


def entry(master, outputs):
    settings = table(master.get('entry'), 'entry', {'private', 'public', 'files'})
    body = ('# entry.toml|/etc/nb-auth/entry.toml|rev 1.0.0\n'
            '# Registered coordinator HTTPS origin used as the redirect target.\n'
            + source.toml({'site_manager': master.get('coordinator', '')}))
    for kind in ('private', 'public'):
        if kind == 'public' and kind not in settings:
            continue
        values = table(settings.get(kind), 'entry.' + kind, {'hostname', 'ip', 'interface', 'port'})
        check(all(type(v) in (str, int) for v in values.values()), 'Invalid entry settings')
        body += f'\n[{kind}]\n' + source.toml(values)
    cfg = browser_entry.parse(body.encode())
    files = settings.get('files', {})
    required = {'ca', 'private_cert', 'private_key'}
    if 'public' in cfg:
        required.update(('public_cert', 'public_key'))
    table(files, 'entry.files', required | {'caddy', 'caddy_sha256'})
    check(required <= files.keys(), 'Provide the CA and a certificate/key pair per entry listener')
    base = browser_entry.ETC
    ca = absolute(files['ca'])
    outputs[base / 'ca.crt'] = (certificates(ca), 0o644)
    for kind, prefix in (('private', 'nb-auth'), ('public', 'public')):
        if kind not in cfg:
            continue
        cert = absolute(files[kind + '_cert'])
        key = absolute(files[kind + '_key'])
        outputs[base / (prefix + '.crt')] = (certificates(cert), 0o644)
        outputs[base / (prefix + '.key')] = (read(key), 0o600)
        # Check the match without accepting interactive key passwords.
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key, password=b'')
        subprocess.run(['/usr/bin/openssl', 'verify', '-purpose', 'sslserver', '-CAfile', ca,
                        '-untrusted', cert, '-verify_hostname', cfg[kind]['hostname'], cert],
                       check=True, capture_output=True, timeout=10)
    if 'caddy' in files or 'caddy_sha256' in files:
        check('caddy' in files and 'caddy_sha256' in files, 'Provide both Caddy binary and digest')
        binary = read(absolute(files['caddy']), limit=CADDY_LIMIT, private=False)
        source.check_amd64(absolute(files['caddy']))
        check(hashlib.sha256(binary).hexdigest() == files['caddy_sha256'], 'Caddy SHA-256 mismatch')
        outputs[browser_entry.BIN] = (binary, 0o755)
    else:
        parents(browser_entry.BIN)
        source.check_amd64(browser_entry.BIN)
    outputs[base / 'entry.toml'] = (body.encode(), 0o600)


def project(master, generated):
    check(type(master.get('schema')) is int and master['schema'] == 1, 'Expected master schema = 1')
    role = master.get('role')
    check(role in ('central', 'join', 'entry'), 'Choose role central, join or entry')
    fields = {'schema', 'role', 'coordinator', role}
    if role != 'entry':
        fields.update(('build', 'trust'))
    if role == 'central':
        fields.update(('companion', 'site'))
    table(master, 'host master', fields)
    outputs = {}
    if role == 'entry':
        check(isinstance(master.get('coordinator'), str), 'Set coordinator to the registered origin')
        entry(master, outputs)
    else:
        trust = {'writer', 'issuer'} if role == 'central' else set()
        if role == 'join' or 'companion' in master:
            trust.add('coordinator')
        table(master.get('trust', {}), 'trust', trust)
        cfg = recipe(master, role, generated, outputs)
        if 'companion' in master:
            recipe(master, 'companion', generated, outputs)
        if 'site' in master:
            site_request(master['site'], cfg, generated, outputs)
    return outputs


def validate_layout(master, path, outputs, generated):
    """Keep input ownership independent of generated files, retries and site handoffs."""
    inputs = {path}
    for name, keys in (('central', ('pairing_file', 'ha_seed_directory', 'caddy_source_zip')),
                       ('join', ('invitation_file',)), ('companion', ('invitation_file',)),
                       ('build', ('go_bin', 'source_cache')), ('trust', ('writer', 'issuer', 'coordinator'))):
        section = master.get(name, {})
        inputs.update(absolute(section[k]) for k in keys if section.get(k))
    files = master.get('entry', {}).get('files', {})
    inputs.update(absolute(v) for k, v in files.items() if k != 'caddy_sha256')
    for item in inputs:
        check(item not in outputs and generated not in item.parents and item != generated
              and not any(out in item.parents or item in out.parents for out in outputs),
              'Keep source files, the master and generated destinations separate')
    request = outputs.get(generated / 'site-request.toml')
    handoff = None
    if request:
        handoff = absolute(tomllib.loads(request[0].decode())['output'])
        check(handoff != source.REPO and source.REPO not in handoff.parents and
              all(handoff != item and handoff not in item.parents and item not in handoff.parents
                  for item in inputs | outputs.keys()), 'Use a separate site handoff outside the checkout')
        check(generated not in handoff.parents or handoff.parent == generated,
              'Keep any local handoff directly below generated/')
        if os.path.lexists(handoff):
            info = handoff.lstat()
            check(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700,
                  'Use a root-owned 0700 handoff')
    if os.path.lexists(generated):
        info = generated.lstat()
        check(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700,
              'Expected a real, root-owned 0700 generated directory')
        check(all(child in outputs or child == handoff for child in generated.iterdir()),
              'Stale or unrelated generated inputs. Review the original files and use a clean master directory')


def preflight(outputs, generated):
    pending = {}
    for path, (body, mode) in outputs.items():
        parents(path, allow_missing=True)
        if path.parent != generated:
            for folder in (source.ETC, ROOTS, browser_entry.ETC, browser_entry.BIN.parent):
                if folder in path.parents and os.path.lexists(folder):
                    check(folder.lstat().st_mode & 0o001,
                          'Runtime service accounts need traversal access to installed files')
        if not os.path.lexists(path):
            pending[path] = body, mode
            continue
        info = path.lstat()
        check(info.st_gid == 0 and info.st_size == len(body) and stat.S_IMODE(info.st_mode) == mode
              and read(path, limit=len(body), private=False) == body,
              f'Existing output differs in owner, permissions or content at {path}')
    return pending


def publish(pending, generated):
    # Root-only inputs and no-clobber links allow an interrupted run to be
    # replayed. A caught failure rolls back only the files this call linked.
    created = []
    try:
        for path, (body, mode) in pending.items():
            source.trusted_dir(path.parent, 0o700 if path.parent == generated else 0o755)
            with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
                tmp.write(body)
                tmp.flush()
                os.fchown(tmp.fileno(), 0, 0)
                os.fchmod(tmp.fileno(), mode)
                os.fsync(tmp.fileno())
                os.link(tmp.name, path)
                created.append(path)
            source.sync_dir(path.parent)
    except BaseException:
        for path in reversed(created):
            path.unlink(missing_ok=True)
        raise


def main():
    parser = argparse.ArgumentParser(prog='./setup', description=__doc__)
    parser.add_argument('action', choices=['check-master', 'expand', 'verify-master', 'install-master'])
    parser.add_argument('master')
    parser.add_argument('release', nargs='?')
    args = parser.parse_args()
    os.umask(0o077)
    check(os.geteuid() == 0, 'Use sudo with a private host master')
    path = absolute(args.master)
    check(path.suffix == '.toml' and not any(root in path.parents for root in
          (source.REPO, source.ETC, source.BUILD, source.RECEIPT.parent, browser_entry.ETC)),
          'Store a private TOML outside the source checkout and deployment directories')
    parents(path)
    check(stat.S_IMODE(path.parent.stat().st_mode) == 0o700, 'Use a root-owned 0700 master directory')
    generated = path.parent / 'generated'
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        master = tomllib.loads(read(path).decode())
        outputs = project(master, generated)
        validate_layout(master, path, outputs, generated)
        pending = preflight(outputs, generated)
        role = master['role']
        install = args.action == 'install-master'
        if args.release is not None:
            check(install and role != 'entry', 'Only central and join installation accept a release path')
            release = absolute(args.release)
            check(release.parent == source.BUILD / 'releases', 'Use /netbranch-build/releases/<uuid>')
            source.integration('release').uuid4(release.name)
        if install and role != 'entry':
            check(os.access(NATIVE, os.X_OK), 'Run ./setup build as an ordinary user first')
        if args.action == 'verify-master':
            check(not pending, 'Missing projected input(s). Run check-master and review before expansion')
        elif args.action != 'check-master':
            publish(pending, generated)
        for dest, (_, mode) in outputs.items():
            print(f'root:root {mode:04o} {dest}', flush=True)
        if install:
            if role == 'entry':
                os.execv(sys.executable, [sys.executable, '-IB', HERE / 'browser_entry.py', 'install'])
            extra = [args.release] if args.release else []
            os.execv(NATIVE, [NATIVE, 'install', generated / (role + '.toml'), *extra, '--non-interactive'])


if __name__ == '__main__':
    try:
        main()
    except (UnicodeError, tomllib.TOMLDecodeError, binascii.Error, ipaddress.AddressValueError,
            TypeError, KeyError, OverflowError, RecursionError):
        sys.exit('Invalid master TOML, address, enrollment encoding or HA seed')
    except (OSError, subprocess.SubprocessError):
        sys.exit('Check root-owned inputs, output directories, certificates, keys and available disk space')
    except ValueError as exc:
        sys.exit(f'Master configuration stopped. {exc}')
