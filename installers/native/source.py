# source.py|installers/native/source.py|rev 6.3.0
"""Root-owned source installation and independently testable configuration renderer."""
import argparse
import base64
import binascii
import fcntl
import grp
import hashlib
import importlib.util
import json
import ipaddress
import os
from pathlib import Path
import platform
import pwd
import re
import socket
import shutil
import stat
import subprocess
import sys
import tempfile
import termios
import tomllib
from urllib.parse import urlsplit
import uuid

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
BUILD = Path('/netbranch-build')
RECEIPT = Path('/var/lib/netbranch/install/receipt.json')
LIB = Path('/usr/local/libexec/netbranch')
UNITS = Path('/usr/local/lib/systemd/system')
ETC = Path('/etc/netbranch')
LEGACY_PROFILES = {
    'coordinator': 'mesh/coordinator/runtime.toml',
    'reader': 'mesh/readers/readers.toml',
    **{name: f'{name}.toml' for name in ('station-agent', 'human-client', 'machine-client')},
    **{name: f'roles/{name}.toml' for name in ('mobile-client', 'device-manager', 'fleet-updater')},
}
LEGACY_NOTICE = ('Existing v5 profile. Keep the legacy installation isolated and use '
                 'migrate --plan with a separate inventory before provisioning a clean host.')
PUBLIC_DOMAIN = 'wavenet.zone'
LAN_DOMAIN = 'wave.lan'
COMMON = dict(schema=1, public_domain=PUBLIC_DOMAIN, dependencies='apt', go_bin='/usr/local/go/bin/go', source_cache='')
CENTRAL = dict(public_url='', issuer='', site=0, email='', pairing_file='',
               network='100.64.0.0/10', all_to_all=True, https_mode='auto',
               zerossl_eab_kid='', zerossl_eab_hmac='', caddy_source_zip='', dns_enabled=True,
               pg_host='pg-writer.internal', pg_port=5432, pg_database='netbranch_dns',
               pg_user='netbranch_dns', pg_password='', pg_ca='/etc/ssl/certs/ca-certificates.crt',
               dns_site_count=255,
               mesh_database='netbranch_mesh', mesh_user='netbranch_mesh', mesh_password='', mesh_owner='', mesh_owner_password='', pg_hostaddr='', issuer_ca_file='', ha_seed_directory='')
JOIN = dict(coordinator='', invitation_file='', endpoint='', label='', ca_file='', gateway_site=-1)
# Published examples are deliberately inert. Interactive runs ask for real site settings.
EXAMPLES = dict(public_url='https://connect.example.org', issuer='https://login.example.org',
                coordinator='https://connect.example.org', email='ops@example.org',
                zerossl_eab_kid='example-eab-id', zerossl_eab_hmac='A' * 43, pg_host='pg-writer.internal')
EXAMPLE_SECRET = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8'
PROGRAMS = {
    'central': {'netbranch-mesh': './management/tools/mesh',
                'netbranch-signal': './services/transport/signal',
                'netbranch-relay': './services/transport/relay'},
    'join': {'netbranch-mesh-agent': './client/cmd/mesh-agent'},
}
ACCOUNTS = {'netbranch-mesh-agent': 'root', 'netbranch-mesh': 'netbranch-mesh',
            'netbranch-signal': 'netbranch-signal', 'netbranch-relay': 'netbranch-relay'}
UNIT_ARGS = {'netbranch-mesh': 'serve-v6 --config /etc/netbranch/central.toml',
             'netbranch-mesh-agent': '-action run-v6 -config /etc/netbranch/agent.toml'}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def absolute(s):
    check(type(s) is str and re.fullmatch(r'/[A-Za-z0-9_.+/-]+', s)
          and str(Path(s)) == s and not s.startswith('//') and '..' not in Path(s).parts,
          'expected a canonical absolute file path')
    return Path(s)


def origin(s):
    check(isinstance(s, str) and s.isascii() and re.fullmatch(
        r'https://[a-z0-9.-]+', s), 'use https://fully.qualified.name without a port or path')
    url = urlsplit(s)
    host = url.hostname
    check(host and len(host) <= 253 and '.' in host and all(re.fullmatch(
        r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in host.split('.'))
        and re.fullmatch('[a-z]{2,63}', host.split('.')[-1])
        and host.split('.')[-1] not in ('lan', 'local', 'localhost', 'invalid', 'test'),
          'use a public DNS name')
    return s


def default_coordinator(domain):
    # Validate the apex even when the caller supplies a separate registered origin.
    check(type(domain) is str, 'expected public_domain to be a DNS name')
    origin('https://' + domain)
    return origin('https://connect.' + domain)


def read_file(path):
    # A privileged run may read files supplied by its invoking user or root only.
    ids = {os.geteuid(), int(os.environ.get('SUDO_UID', os.geteuid()))}
    for folder in path.parents:
        st = folder.lstat()
        check(stat.S_ISDIR(st.st_mode) and st.st_uid in ids | {0}
              and (not st.st_mode & 0o022 or st.st_mode & stat.S_ISVTX),
              f'unsafe input parent {folder}')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(fd)
        check(stat.S_ISREG(st.st_mode) and st.st_uid in ids and st.st_nlink == 1
              and stat.S_IMODE(st.st_mode) in (0o400, 0o600) and st.st_size < 65536,
              f'use a regular 0400 or 0600 input under 64 KiB: {path}')
        return f.read(65536).decode('utf-8')


def b64(s):
    return base64.urlsafe_b64encode(s).decode('ascii').rstrip('=')


def parse_token(value, prefix):
    value = value.removesuffix('\n')
    check(re.fullmatch(prefix + r'\.[A-Za-z0-9_-]{1,380}\.[A-Za-z0-9_-]{43}', value),
          f'invalid {prefix} enrollment file')
    _, address, secret = value.split('.')
    def decode(x):
        raw = base64.urlsafe_b64decode(x + '=' * (-len(x) % 4))
        check(b64(raw) == x, 'noncanonical enrollment encoding')
        return raw
    check(len(decode(secret)) == 32, 'invalid enrollment secret length')
    return origin(decode(address).decode('ascii')), value


def prompt(label, default='', *, secret=False):
    """Compare original terminal entries before any stripping or conversion."""
    suffix = f' [{default}]' if default != '' and not secret else ''
    fd = os.open('/dev/tty', os.O_RDWR | os.O_CLOEXEC | os.O_NOCTTY | os.O_NOFOLLOW)
    try:
        original = termios.tcgetattr(fd)
        visible = original.copy()
        visible[3] |= termios.ECHO | termios.ICANON

        def line(question):
            termios.tcsetattr(fd, termios.TCSANOW, visible)
            try:
                os.write(fd, question.encode())
                data = os.read(fd, 4096)
            finally:
                termios.tcsetattr(fd, termios.TCSANOW, original)
            check(data.endswith(b'\n') and len(data) < 4096, 'input ended or was too long')
            return data[:-1].decode()

        if secret:
            os.write(fd, b'Visible input. Stop terminal recording before pasting.\n')
        while True:
            first = line(label + suffix + ': ')
            if not first:
                return str(default)
            if first == line('Repeat the same value: '):
                return first if secret else first.strip()
            os.write(fd, b'Entries differ. Enter both values again.\n')
    finally:
        os.close(fd)


def guide(raw, cfg, central):
    for key, sample in EXAMPLES.items():
        if key in raw and cfg[key] == sample:
            cfg[key] = ''

    coordinator = default_coordinator(cfg['public_domain'])

    def ask(key, label):
        if key in raw and cfg[key] != '':
            return
        default = cfg[key]
        if isinstance(default, bool):
            answer = prompt(label, 'yes' if default else 'no').lower()
            check(answer in ('yes', 'y', 'no', 'n'), f'answer yes or no for {key}')
            cfg[key] = answer in ('y', 'yes')
        elif isinstance(default, int):
            answer = prompt(label, default)
            check(answer.isdecimal() or (key == 'gateway_site' and answer == '-1'), f'enter a number for {key}')
            cfg[key] = int(answer)
        else:
            cfg[key] = prompt(label, default)

    if central:
        if 'public_url' not in raw or not cfg['public_url']:
            cfg['public_url'] = prompt('Public coordinator HTTPS origin', coordinator)
        ask('site', 'Central site number, 0 for A or 1 for B')
        ask('all_to_all', 'Permit communication among all enrolled peers?')
        ask('https_mode', 'HTTPS owner, auto for Caddy or existing for your proxy')
        if cfg['https_mode'] == 'auto':
            ask('email', 'ZeroSSL ACME contact email')
            ask('zerossl_eab_kid', 'ZeroSSL EAB key ID')
            if not cfg['zerossl_eab_hmac']:
                cfg['zerossl_eab_hmac'] = prompt('ZeroSSL EAB HMAC key', secret=True)
            if 'caddy_source_zip' not in raw:
                ask('caddy_source_zip', 'Absolute Caddy source ZIP path, blank for default cache or download')
        ask('dns_enabled', 'Configure authoritative PowerDNS on this central host?')
        if cfg['dns_enabled']:
            ask('dns_site_count', 'Number of LAN sites including the two central hosts')
            ask('pg_host', 'Shared writable PostgreSQL endpoint on the database certificate')
            ask('pg_port', 'PostgreSQL TCP port')
            ask('pg_database', 'Dedicated PowerDNS database')
            ask('pg_user', 'Database role for PowerDNS')
            ask('pg_ca', 'Absolute path to the PostgreSQL CA bundle')
            if not cfg['pg_password']:
                cfg['pg_password'] = prompt('PowerDNS PostgreSQL password', secret=True)
        else:
            ask('pg_host', 'PostgreSQL writer name on the certificate')
            ask('pg_port', 'PostgreSQL TCP port')
            ask('pg_ca', 'Absolute path to the PostgreSQL CA bundle')
        ask('mesh_database', 'Coordinator database')
        ask('mesh_user', 'Coordinator runtime login')
        if not cfg['mesh_password']:
            cfg['mesh_password'] = prompt('Coordinator runtime password', secret=True)
        if 'mesh_owner' not in raw:
            ask('mesh_owner', 'Migration login, blank if the schema is current')
        if cfg['mesh_owner'] and not cfg['mesh_owner_password']:
            cfg['mesh_owner_password'] = prompt('Migration login password', secret=True)
        if 'pg_hostaddr' not in raw:
            ask('pg_hostaddr', 'Writer IPv4, blank for DNS')
        if 'issuer_ca_file' not in raw:
            ask('issuer_ca_file', 'Issuer CA file, blank for system trust')
        if cfg['site'] == 1:
            ask('ha_seed_directory', "Private directory with A's shared mesh keys")
    else:
        for key, label in [('endpoint', 'Local IPv4:UDP port, blank for automatic selection'),
                           ('label', 'Device label, blank for hostname'),
                           ('ca_file', 'Coordinator CA file, blank for system trust')]:
            if key not in raw:
                ask(key, label)
        if not cfg['coordinator'] and not cfg['invitation_file']:
            answer = prompt(f'Coordinator HTTPS origin, type default for {coordinator}, blank for a server invitation')
            cfg['coordinator'] = coordinator if answer == 'default' else answer
        if cfg['invitation_file'] or not cfg['coordinator']:
            ask('gateway_site', 'Gateway site number, -1 for ordinary server or 0 through 254 with a site invitation')
    if not cfg['source_cache']:
        ask('dependencies', 'System prerequisites, apt or offline')
    ask('go_bin', 'Absolute path to Go 1.26.10 or 1.26.12')
    if 'source_cache' not in raw or (cfg['dependencies'] == 'offline' and not cfg['source_cache']):
        ask('source_cache', 'Local Go file proxy directory, blank for online APT builds')


def ensure_no_legacy_profiles():
    # Merely finding an installed profile is sufficient. Never dereference
    # package-owned links, credentials or the legacy control-plane stores.
    check(not ETC.is_symlink(), LEGACY_NOTICE)
    for relative in LEGACY_PROFILES.values():
        path = ETC
        for item in Path(relative).parts:
            path /= item
            try:
                info = path.lstat()
            except FileNotFoundError:
                break
            check(stat.S_ISDIR(info.st_mode), LEGACY_NOTICE)
        else:
            raise ValueError(LEGACY_NOTICE)


def inputs(raw, role, interactive, *, complete=False):
    check(raw.get('contract') != 'netbranch-5.0' and raw.get('schema_version') != 5 and
          raw.get('role') not in (*LEGACY_PROFILES, 'station-csr'), LEGACY_NOTICE)
    check(role in ('central', 'join') and raw.get('role', role) == role, 'expected role central or join')
    central = role == 'central'
    cfg = dict(COMMON, role=role, **(CENTRAL if central else JOIN))
    for key, value in raw.items():
        check(key in cfg and type(value) == type(cfg[key]), f'unknown or incorrectly typed setting {key}')
        cfg[key] = value
    coordinator = default_coordinator(cfg['public_domain'])
    if interactive:
        guide(raw, cfg, central)
    elif central and 'public_url' not in raw:
        cfg['public_url'] = coordinator
    elif not central and 'coordinator' not in raw and not cfg['invitation_file']:
        cfg['coordinator'] = coordinator
    check(cfg['schema'] == 1 and cfg['dependencies'] in ('apt', 'offline'), 'invalid schema or dependencies')
    if cfg['source_cache']:
        absolute(cfg['source_cache'])
        cfg['dependencies'] = 'offline'

    missing = []
    if not cfg['go_bin']:
        missing.append('go_bin')
    if complete and cfg['dependencies'] == 'offline' and not cfg['source_cache']:
        missing.append('source_cache')
    if central:
        required = ['public_url']
        if cfg['https_mode'] == 'auto':
            required.extend(['email', 'zerossl_eab_kid', 'zerossl_eab_hmac'])
        if complete:
            required.extend(['pg_host','pg_ca','mesh_database','mesh_user','mesh_password'])
            if cfg['site'] == 1:
                required.append('ha_seed_directory')
        check(bool(cfg['mesh_owner']) == bool(cfg['mesh_owner_password']), 'provide both migration settings together')
        check(cfg['mesh_user'] != cfg['mesh_owner'], 'use a restricted runtime login')
        check(not cfg['dns_enabled'] or cfg['mesh_database'] != cfg['pg_database'], 'use a separate coordinator database')
        if cfg['pg_hostaddr']:
            ipaddress.IPv4Address(cfg['pg_hostaddr'])
        if cfg['issuer_ca_file']:
            absolute(cfg['issuer_ca_file'])
        if cfg['ha_seed_directory']:
            check(cfg['site'] == 1, 'only site B imports shared identity')
            absolute(cfg['ha_seed_directory'])
        if cfg['dns_enabled'] and complete:
            required.extend(['pg_host', 'pg_database', 'pg_user', 'pg_ca', 'pg_password'])
        missing.extend(key for key in required if not cfg[key])

    token_name = 'pairing_file' if central else 'invitation_file'
    prefix = 'WAV1' if central else 'NBI1'
    value = ''
    path = absolute(cfg[token_name]) if cfg[token_name] else None
    if path and os.path.lexists(path):
        value = read_file(path)
    if interactive and value.removesuffix('\n').endswith('.' + EXAMPLE_SECRET):
        value = ''
        cfg[token_name] = ''
    if interactive and not value and (central or path or not cfg['coordinator']):
        value = prompt(f'Paste {prefix} enrollment string', secret=True)
    if not value and (central or path or not cfg['coordinator']):
        missing.append(token_name if central or path else 'coordinator or invitation_file')
    check(not missing, 'missing required inputs: ' + ', '.join(missing))
    absolute(cfg['go_bin'])
    target = 'issuer' if central else 'coordinator'
    if value:
        addr, value = parse_token(value, prefix)
        check(not cfg[target] or cfg[target] == addr, 'enrollment origin mismatch')
        cfg[target] = addr
    if central:
        origin(cfg['public_url'])
        check(cfg['issuer'] != cfg['public_url'], 'use separate site and issuer origins')
        check(cfg['site'] in (0, 1) and 2 <= cfg['dns_site_count'] <= 255, 'invalid central site count')
        check(cfg['https_mode'] in ('auto', 'existing'), 'unknown HTTPS mode')
        if cfg['https_mode'] == 'auto':
            check(re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', cfg['email']), 'ACME email required')
        check(cfg['network'] == '100.64.0.0/10', 'expected overlay 100.64.0.0/10')
        check(1 <= cfg['pg_port'] <= 65535, 'invalid database port')
        absolute(cfg['pg_ca'])
        if cfg['caddy_source_zip']:
            absolute(cfg['caddy_source_zip'])
        # Exercise the same renderers before package changes or account creation.
        integration('edge').render(cfg)
        if cfg['dns_enabled']:
            integration('dns').config(cfg)
    else:
        origin(cfg['coordinator'])
        check(cfg['gateway_site'] == -1 or (value and 0 <= cfg['gateway_site'] <= 254),
              'gateway_site requires a site invitation and a number between 0 and 254, or -1 to disable')
        if cfg['ca_file']:
            absolute(cfg['ca_file'])
        if cfg['endpoint']:
            validate_endpoint(cfg['endpoint'])
        if cfg['label']:
            check(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', cfg['label']), 'invalid device label')
    return cfg, value


def integration(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def toml(fields):
    return ''.join(f'{key} = {json.dumps(value, ensure_ascii=False)}\n' for key, value in fields.items())


def runtime_toml(name, settings):
    notes = {
        'database_file': 'Protected PostgreSQL connection profile.',
        'wrapping_key_file': 'Shared credential encryption key. Preserve on upgrade.',
        'management_key_file': 'Shared management identity. Preserve on upgrade.',
        'issuer_ca_file': 'Trust roots for the issuer HTTPS endpoint.',
        'host': 'Writer certificate name.',
        'hostaddr': 'Optional IPv4 destination. Never changes the verified certificate name.',
        'port': 'Writer TCP port.',
        'database': 'Private coordinator database.',
        'user': 'Dedicated PostgreSQL login.',
        'password': 'Database login secret.',
        'ca_file': 'PEM trust roots for this connection.',
        'gateway_site': 'Explicitly publish the matching WAVE site LAN. Requires its dedicated machine invitation and .254/24.',
        'endpoint': 'Local direct WireGuard endpoint, IPv4 and UDP port.',
        'label': 'Device name displayed to the approving user.',
        'schema': 'Version of this generated runtime profile.',
        'public_url': 'Public entry point. Relay uses the secure WebSocket path.',
        'issuer': 'Authorization origin decoded from the approved pairing.',
        'site': 'Central LAN number. Site 0 is A and site 1 is B.',
        'network': 'IPv4 peer pool, independent of branch LAN exports.',
        'all_to_all': 'Allow direct traffic between enrolled peers by default.',
        'https_mode': 'Exactly one owner for the public HTTPS site.',
        'email': 'ACME account contact when HTTPS is managed locally.',
        'installation_id': 'Generated local installation UUID. Preserve across restarts.',
        'web_listen': 'IPv4 loopback endpoint for the browser interface.',
        'grpc_listen': 'IPv4 loopback RPC endpoint behind the public proxy.',
        'pairing_file': 'Private one-use authorization input for registration.',
        'transport_key_file': 'Locally generated private signing key for transport authentication.',
        'public_key': 'Management verifier key. The signing key remains private.',
        'websocket_listen': 'Local destination for the public /relay route.',
        'stun_listen': 'IPv4 UDP listener outside the HTTPS proxy.',
        'coordinator': 'Exact public HTTPS origin for the coordinator.',
        'role': 'Human uses browser sign-in. Machine consumes a one-use invitation.',
        'state_dir': 'Persistent private endpoint state managed by systemd.',
        'invitation_file': 'Private NBI1 input for the initial machine enrollment.',
    }
    location = {'database': '/etc/netbranch/secrets/mesh/database.toml',
                'owner': 'transaction/owner.toml'}.get(name, f'/etc/netbranch/{name}.toml')
    lines = [f'# {name}.toml|{location}|rev 4.0.0']
    for key, value in settings.items():
        lines.extend(('# ' + notes[key], toml({key: value}).rstrip()))
    return '\n'.join(lines) + '\n'


def write(path, data, mode=0o600):
    path.parent.mkdir(exist_ok=True, parents=True)
    stream = path.open('xb')
    try:
        with stream:
            stream.write(data.encode() if isinstance(data, str) else data)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def recipe(cfg, token_path=None):
    # Keep one source of field comments for both the unattended and guided paths.
    fields = dict(cfg)
    if token_path is not None:
        fields['pairing_file' if cfg['role'] == 'central' else 'invitation_file'] = str(token_path)
    example = REPO / 'examples/installers' / ('central.toml' if cfg['role'] == 'central' else
                                           'server.toml' if fields['invitation_file'] else 'join.toml')
    lines = ['# installer.toml|generated/installer.toml|rev 4.2.0']
    for line in example.read_text().splitlines()[1:]:
        if line.startswith('#') or '=' not in line:
            lines.append(line)
            continue
        key = line.split('=', 1)[0].strip()
        comment = line.partition('#')[2]
        lines.append(toml({key: fields.pop(key)}).strip() + ('  #' + comment if comment else ''))
    for key, value in fields.items():
        if value != '':
            note = {'coordinator': 'Automatic. Check the registered origin decoded from the invitation.',
                    'caddy_source_zip': 'Optional. Use an absolute path to the verified Caddy ZIP.'}
            lines.extend(('# ' + note[key], toml({key: value}).strip()))
    return '\n'.join(lines) + '\n'


def comments(previous, generated):
    """Keep operator notes while refreshing the canonical field explanations."""
    if not previous:
        return generated
    known = {line.strip() for line in generated.splitlines() if line.strip().startswith('#')}
    notes = []
    for line in previous.splitlines():
        stripped = line.strip()
        if stripped.startswith('#'):
            if stripped not in known and '|rev ' not in stripped:
                notes.append(stripped)
            continue
        if '=' not in line:
            continue
        for marker in re.finditer('#', line):
            # Ignore '#' inside a quoted TOML value.
            try:
                entry = tomllib.loads(line[:marker.start()])
            except tomllib.TOMLDecodeError:
                continue
            if len(entry) == 1:
                key = next(iter(entry))
                note = line[marker.start():].strip()
                if note not in generated:
                    notes.append(f'# {key} {note}')
                break
    if not notes:
        return generated
    return generated + '\n' + '\n'.join(dict.fromkeys(notes)) + '\n'


def configure(path, previous, cfg, token):
    """Publish one complete recipe. No host installation or remote enrollment."""
    trusted_dir(path.parent, 0o700)
    check(path.suffix == '.toml', 'select a .toml settings file')
    key = 'pairing_file' if cfg['role'] == 'central' else 'invitation_file'
    name = 'wave.link' if cfg['role'] == 'central' else 'build.invite'
    owned = temporary = None
    committed = False
    try:
        # Exercise the same role-specific parsers as deployment before replacing
        # a previous recipe. All generated credentials here are disposable.
        with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
            render(Path(tmp), cfg, token)
        token_path = None
        if token:
            original = absolute(cfg[key]) if cfg[key] else None
            if original and original.exists() and original.stat().st_uid == 0:
                check(original != path and read_file(original).removesuffix('\n') == token,
                      'enrollment file changed while configuring')
                token_path = original
            else:
                owned = Path(tempfile.mkdtemp(prefix='.' + path.stem + '.inputs-', dir=path.parent))
                os.chown(owned, 0, 0)
                token_path = owned / name
                write(token_path, token + '\n')
                os.chown(token_path, 0, 0)
        text = comments(previous, recipe(cfg, token_path))
        check(len(text.encode()) < 65536, 'generated recipe exceeds the input size limit')
        # Check that the new recipe can be consumed without another prompt.
        inputs(tomllib.loads(text), cfg['role'], False, complete=True)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            os.fchown(stream.fileno(), 0, 0)
            os.fchmod(stream.fileno(), 0o600)
            stream.write(text.encode())
            stream.flush()
            os.fsync(stream.fileno())
        if previous is None:
            os.link(temporary, path)
        else:
            check(read_file(path) == previous, 'configuration changed during prompts, retry')
            os.replace(temporary, path)
        committed = True
        return dict(state='configured', role=cfg['role'], config=str(path),
                    coordinator=cfg.get('public_url', cfg.get('coordinator')), issuer=cfg.get('issuer'))
    finally:
        if temporary:
            temporary.unlink(missing_ok=True)
        if owned and not committed:
            shutil.rmtree(owned)


def signing_key(etc, seed=None):
    # This is the PKCS#8 form expected by shared/peerauth.LoadSigningKeyFile.
    private = (read_file(seed / 'transport.pem').encode() if seed else
               subprocess.check_output(['openssl', 'genpkey', '-algorithm', 'ed25519']))
    der = subprocess.check_output(['openssl', 'pkey', '-pubout', '-outform', 'DER'], input=private)
    # RFC 8410 section 10.1. Only accept the canonical Ed25519 SubjectPublicKeyInfo.
    check(len(der) == 44 and der[:-32] == bytes.fromhex('302a300506032b6570032100'),
          'invalid Ed25519 public key')
    write(etc / 'secrets/mesh/transport.pem', private, 0o400)
    return base64.b64encode(der[-32:]).decode('ascii')


def transport_args(etc, service):
    profile = tomllib.loads((etc / (service + '.toml')).read_text())
    host = urlsplit(profile['public_url']).hostname
    trust = (f" --peer-auth-required --peer-auth-public-keys={profile['public_key']}"
             f" --peer-auth-hostnames={host}")
    if service == 'signal':
        port = profile['grpc_listen'].rsplit(':', 1)[1]
        return f"run --port={port} --metrics-port=33090 --log-file=console" + trust
    stun_port = profile['stun_listen'].rsplit(':', 1)[1]
    return (f"--listen-address={profile['websocket_listen']} --exposed-address=rels://{host}:443"
            f" --enable-stun --stun-ipv4-only --stun-ports={stun_port} --health-listen-address=127.0.0.1:33092"
            " --metrics-port=33091 --metrics-listen-host=127.0.0.1" + trust)


CLI = '''#!/bin/sh
# netbranch|/usr/local/bin/netbranch|rev 6.0.0
case "$1" in
    up|down|status|doctor|logout) exec /usr/local/libexec/netbranch/netbranch-mesh-agent "$@" ;;
    *) echo "Usage: netbranch up|status [--json]|down|logout|doctor" >&2; exit 2 ;;
esac
'''


def unit(binary, etc):
    user = ACCOUNTS[binary]
    role = 'agent' if binary == 'netbranch-mesh-agent' else binary.removeprefix('netbranch-')
    args = UNIT_ARGS[binary] if binary in UNIT_ARGS else transport_args(etc, role)
    console = (role == 'agent' and tomllib.loads((etc / 'agent.toml').read_text())['role'] == 'human')
    login = 'After=systemd-logind.service dbus.service\nWants=systemd-logind.service dbus.service' if console else ''
    cleanup = (f'ExecStopPost=-{LIB}/{binary} -action withdraw-v6 -config /etc/netbranch/agent.toml'
               if role == 'agent' else '')
    return f"""# {binary}.service|/usr/local/lib/systemd/system/{binary}.service|rev 4.0.0
[Unit]
Description=NetBranch {role}
After=network-online.target
Wants=network-online.target
{login}

[Service]
Type=exec
User={user}
Group={user}
ExecStart={LIB}/{binary} {args}
{cleanup}
StateDirectory=netbranch/{role}
StateDirectoryMode=0700
Restart=on-failure
RestartSec=10
NoNewPrivileges=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK
UMask=0077

[Install]
WantedBy=multi-user.target
"""


def validate_endpoint(endpoint):
    addr, sep, port = endpoint.partition(':')
    ip = ipaddress.IPv4Address(addr)
    check(sep and port.isascii() and port.isdecimal() and 0 < int(port) <= 65535 and
          str(int(port)) == port and not (ip.is_loopback or ip.is_multicast or ip.is_unspecified or
          ip.is_link_local or ip in ipaddress.ip_network('100.64.0.0/10')),
          'use an IPv4 address outside the overlay and an explicit UDP port')
    return endpoint


def local_endpoint():
    # Routing lookup only. No DNS request or packet leaves the host.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(('192.0.2.1', 9))
        except OSError as exc:
            raise ValueError('No default IPv4 route. Set endpoint to the reachable local IPv4:UDP port.') from exc
        return validate_endpoint(s.getsockname()[0] + ':51820')


def mesh_database(cfg, owner=False):
    return dict(schema=1, host=cfg['pg_host'], hostaddr=cfg['pg_hostaddr'], port=cfg['pg_port'],
                database=cfg['mesh_database'], user=cfg['mesh_owner' if owner else 'mesh_user'],
                password=cfg['mesh_owner_password' if owner else 'mesh_password'], ca_file=cfg['pg_ca'])


def migrate(cfg, binary, transaction):
    if cfg.get('mesh_owner'):
        with tempfile.TemporaryDirectory(dir=transaction) as tmp:
            path = Path(tmp) / 'owner.toml'
            write(path, runtime_toml('owner', mesh_database(cfg, True)))
            subprocess.run([binary, 'migrate-v6', '--config', path], check=True, timeout=180)


def render(root, cfg, token, *, installation=None):
    """Only write into a newly created, private root. Never contact a remote service."""
    etc = root / 'etc/netbranch'
    central = cfg['role'] == 'central'
    if central:
        runtime = {key: cfg[key] for key in ('schema', 'public_url', 'issuer', 'site', 'network',
                                             'all_to_all', 'https_mode', 'email')}
        runtime.update(installation_id=installation or str(uuid.uuid4()),
                       web_listen='127.0.0.1:33080', grpc_listen='127.0.0.1:33073',
                       pairing_file='/etc/netbranch/secrets/mesh/wave.link',
                       transport_key_file='/etc/netbranch/secrets/mesh/transport.pem')
        seed = absolute(cfg['ha_seed_directory']) if cfg['ha_seed_directory'] else None
        public_key = signing_key(etc, seed)
        runtime.update(database_file='/etc/netbranch/secrets/mesh/database.toml',
                       wrapping_key_file='/etc/netbranch/secrets/mesh/wrapping.key',
                       management_key_file='/etc/netbranch/secrets/mesh/management.key',
                       issuer_ca_file=cfg['issuer_ca_file'])
        for name in ('wrapping.key', 'management.key'):
            encoded = read_file(seed / name) if seed else base64.b64encode(os.urandom(32)).decode() + '\n'
            write(etc / 'secrets/mesh' / name, encoded, 0o400)
        write(etc / 'secrets/mesh/database.toml', runtime_toml('database', mesh_database(cfg)), 0o400)
        write(etc / 'central.toml', runtime_toml('central', runtime), 0o640)
        write(etc / 'secrets/mesh/wave.link', token + '\n', 0o400)
        write(etc / 'signal.toml', runtime_toml('signal', dict(schema=1, public_url=cfg['public_url'],
                                               grpc_listen='127.0.0.1:33074', public_key=public_key)), 0o640)
        write(etc / 'relay.toml', runtime_toml('relay', dict(schema=1, websocket_listen='127.0.0.1:33075',
                                              public_url='wss://' + cfg['public_url'][8:] + '/relay',
                                              stun_listen='0.0.0.0:3478', public_key=public_key)), 0o640)
        with tempfile.TemporaryDirectory(dir=root.parent) as tmp:
            source = Path(tmp) / 'installer.toml'
            write(source, toml(cfg))
            for tool in ('edge', 'dns'):
                if tool == 'dns' and not cfg['dns_enabled']:
                    continue
                subprocess.run([sys.executable, '-IB', HERE / (tool + '.py'), 'render',
                                '--config', source, '--root', root], check=True)
        if cfg['https_mode'] == 'existing':
            (root / 'etc/caddy/netbranch.Caddyfile').rename(etc / 'proxy.Caddyfile')
    else:
        runtime = dict(schema=1, coordinator=cfg['coordinator'], role='machine' if token else 'human',
                       installation_id=installation or str(uuid.uuid4()), state_dir='/var/lib/netbranch/agent')
        runtime.update(endpoint=cfg['endpoint'] or local_endpoint(), ca_file=cfg['ca_file'],
                       label=cfg['label'] or socket.gethostname().lower().split('.')[0])
        if token:
            if cfg['gateway_site'] >= 0:
                runtime['gateway_site'] = cfg['gateway_site']
            runtime['invitation_file'] = '/etc/netbranch/secrets/agent/build.invite'
            write(etc / 'secrets/agent/build.invite', token + '\n')
        write(etc / 'agent.toml', runtime_toml('agent', runtime))
        if not token:
            write(root / 'usr/local/bin/netbranch', CLI, 0o755)
    for binary in PROGRAMS[cfg['role']]:
        write(root / UNITS.relative_to('/') / (binary + '.service'), unit(binary, etc), 0o644)
    integration('firewall').stage(root, cfg, write)
    return runtime['installation_id']


def preview(root, cfg, token):
    render(root, cfg, token)
    link = ('mesh/wave.link' if cfg['role'] == 'central' else 'agent/build.invite')
    token_path = root / 'etc/netbranch/secrets' / link if token else None
    write(root / 'installer.toml', recipe(cfg, token_path))


# Bootstrapping the C++ installer and building the selected source revision
# need different packages from starting the Linux endpoint or DNS service.
BUILD_PACKAGES = ('build-essential', 'git', 'pkg-config', 'ca-certificates', 'curl', 'coreutils',
                  'tar', 'gzip', 'openssl', 'libssl-dev', 'passwd', 'python3', 'systemd')
APT = ('apt-get', '-o', 'Acquire::ForceIPv4=true')


def packages(cfg):
    runtime = ['iproute2', 'nftables']
    if cfg['role'] == 'join':
        # APT omits Recommends. Unbound's default validator needs the root trust anchor.
        runtime += ['wireguard-tools', 'kmod', 'dns-root-data', 'unbound']
        if not cfg.get('invitation_file'):
            runtime += ['libpam-systemd', 'dbus', 'systemd']
    elif cfg['https_mode'] == 'auto':
        runtime.append('wget')
    dns = ['pdns-server', 'pdns-backend-pgsql', 'postgresql-client'] if cfg.get('dns_enabled') else []
    return dict(build=list(BUILD_PACKAGES), runtime=runtime, powerdns=dns)


def missing_packages(names):
    if not shutil.which('dpkg-query'):
        return list(names)
    result = subprocess.run(['dpkg-query', '-W', '-f=${Package} ${db:Status-Status}\n', *names],
                            text=True, capture_output=True, timeout=30)
    installed = {line.split()[0] for line in result.stdout.splitlines() if line.endswith(' installed')}
    return [name for name in names if name not in installed]


def provision_packages(cfg, names):
    missing = missing_packages(names)
    if not missing:
        return
    check(cfg['dependencies'] == 'apt', 'missing offline Ubuntu packages: ' + ', '.join(missing))
    subprocess.run([*APT, 'update'], check=True)
    subprocess.run([*APT, 'install', '--no-install-recommends', '--no-remove', '-y', *missing], check=True)
    check(not missing_packages(names), 'Ubuntu package installation incomplete')


def plan(cfg):
    central = cfg['role'] == 'central'
    fw = integration('firewall')
    required = packages(cfg)
    ports = list(fw.BACKENDS) if central else []
    if cfg.get('https_mode') == 'auto':
        ports.extend([80, 443])
    if cfg.get('dns_enabled'):
        ports.append(53)
    conflicts = []
    for port in ports:
        with socket.socket() as sock:
            try:
                sock.bind(('127.0.0.1' if port >= 33000 else '0.0.0.0', port))
            except OSError:
                conflicts.append(port)
    missing = []
    for tool in (cfg['go_bin'], 'git', 'tar', 'gcc', 'openssl', 'systemctl'):
        if not shutil.which(tool):
            missing.append(tool)
    if cfg['source_cache'] and not Path(cfg['source_cache']).is_dir():
        missing.append(cfg['source_cache'])
    return dict(state='planned', role=cfg['role'], build_root=str(BUILD),
                programs=list(PROGRAMS[cfg['role']]), dependencies=cfg['dependencies'],
                coordinator=cfg.get('public_url', cfg.get('coordinator')), issuer=cfg.get('issuer'),
                installation_present=RECEIPT.exists() if os.geteuid() == 0 else 'unchecked',
                build_free_bytes=shutil.disk_usage(BUILD if BUILD.is_dir() else '/').free,
                go_archive=str(go_cache_path(cfg) or (GO_URL if cfg['dependencies'] == 'apt' else 'offline')),
                caddy_archive=str(caddy_archive(cfg)) if cfg.get('https_mode') == 'auto' else None,
                packages=required, missing_packages=missing_packages(required['build'] + required['runtime']),
                firewall=('ip ' + fw.NAME if central else 'no central listeners'),
                dns_destination=(f"172.16.{cfg['site']}.254" if cfg.get('dns_enabled') else None),
                missing=missing, tcp_ports=ports, udp_ports=([3478] + ([53] if cfg['dns_enabled'] else [])) if central else [],
                tcp_unavailable_or_privileged=conflicts)


def ensure_account(user):
    try:
        account = pwd.getpwnam(user)
    except KeyError:
        subprocess.run(['useradd', '--system', '--user-group', '--home-dir', '/nonexistent',
                        '--shell', '/usr/sbin/nologin', '--no-create-home', user], check=True)
        account = pwd.getpwnam(user)
    check(account.pw_uid > 0 and account.pw_gid == grp.getgrnam(user).gr_gid
          and account.pw_shell in ('/usr/sbin/nologin', '/sbin/nologin', '/bin/false'),
          f'unexpected account {user}')
    return account


def trusted_dir(path, mode=0o755):
    if path == Path('/'):
        return
    trusted_dir(path.parent)
    try:
        path.mkdir(mode=mode)
    except FileExistsError:
        pass
    else:
        path.chmod(mode)
    info = path.lstat()
    check(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
          f'untrusted installation directory {path}')


def git(*args):
    # The root installer inspects the operator's checkout. A normal git status
    # may refresh its index under root's umask and lock out the owner.
    return subprocess.check_output(['git', '--no-optional-locks', '-c', f'safe.directory={REPO}', '-C', REPO, *args],
                                   text=True).strip()


GO_ROOT = Path('/usr/local/go')
GO_TAR = 'go1.26.12.linux-amd64.tar.gz'
GO_SHA256 = '625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f'
GO_URL = 'https://go.dev/dl/' + GO_TAR


def go_cache_path(cfg):
    if cfg['source_cache']:
        return absolute(cfg['source_cache']).parent / 'toolchain' / GO_TAR
    return None


def check_amd64(path):
    # Validate the Linux/amd64 object header before attempting execution.
    st = path.lstat()
    check(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_mode & 0o111 and not st.st_mode & 0o6022,
          f'expected a protected root-owned executable at {path}')
    with path.open('rb') as binary:
        header = binary.read(20)
    check(len(header) == 20 and header[:7] == b'\x7fELF\x02\x01\x01' and header[7] in (0, 3)
          and header[16:18] in (b'\x02\x00', b'\x03\x00') and header[18:] == b'\x3e\x00',
          f'expected a Linux x86-64 executable at {path}')


def stage_go(destination, archive):
    """Publish the exact official tree once. The caller supplies a trusted parent."""
    check(not os.path.lexists(destination), f'preserving existing {destination}, choose a separate go_bin')
    with tempfile.TemporaryDirectory(prefix='.nb-go-', dir=destination.parent) as tmp:
        folder = Path(tmp)
        candidate = folder / GO_TAR
        if archive is None:
            subprocess.run(['/usr/bin/curl', '--disable', '--ipv4', '--proto', '=https', '--proto-redir', '=https',
                            '--fail', '--silent', '--show-error', '--location', '--retry', '2',
                            '--max-time', '600', '--output', candidate, GO_URL], check=True)
        else:
            check(archive.is_file() and archive.resolve() == archive, f'missing or unsafe offline archive {archive}')
            with os.fdopen(os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as source:
                info = os.fstat(source.fileno())
                check(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 100 * 1024 * 1024,
                      'expected a regular Go source toolchain archive')
                with candidate.open('xb') as output:
                    shutil.copyfileobj(source, output, 1024 * 1024)
        with candidate.open('rb') as stream:
            check(hashlib.file_digest(stream, 'sha256').hexdigest() == GO_SHA256,
                  'incorrect SHA-256 for the official Go toolchain')
        # The verified archive contains only regular files and directories below go/.
        subprocess.run(['/usr/bin/tar', '--extract', '--gzip', '--no-same-owner', '--no-same-permissions',
                        '--file', candidate, '--directory', folder], check=True, umask=0o022,
                       env={'PATH': '/usr/bin:/bin'})
        tree = folder / 'go'
        check((tree / 'VERSION').read_text().splitlines()[0] == 'go1.26.12' and
              (tree / 'LICENSE').is_file() and (tree / 'src/runtime/proc.go').is_file(),
              'incomplete Go distribution')
        check_amd64(tree / 'bin/go')
        check_amd64(tree / 'pkg/tool/linux_amd64/compile')
        # Never replace even an empty directory or a concurrently installed toolchain.
        subprocess.run(['/usr/bin/mv', '--no-clobber', '--no-target-directory', '--', tree, destination],
                       check=True)
        check(not tree.exists(), 'another installation created the Go directory')


def provision_go(cfg):
    compiler = absolute(cfg['go_bin'])
    if not os.path.lexists(compiler):
        check(compiler == GO_ROOT / 'bin/go', 'custom go_bin does not exist, automatic provisioning uses /usr/local/go')
        trusted_dir(GO_ROOT.parent)
        archive = go_cache_path(cfg)
        check(archive is not None or cfg['dependencies'] == 'apt', 'offline installation needs source_cache')
        stage_go(GO_ROOT, archive)
    # Explicit distro symlinks are allowed if both the link and target are trusted.
    check(compiler.lstat().st_uid == 0, 'expected root ownership of go_bin')
    resolved = compiler.resolve(strict=True)
    for folder in set(compiler.parents) | set(resolved.parents):
        st = folder.lstat()
        check(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
              f'untrusted compiler path component {folder}')
    check_amd64(resolved)
    cfg['go_bin'] = str(resolved)


def compile_sources(cfg, revision, root, builder):
    """Copy the exact Git tree and run all compiler processes as nb-build."""
    trusted_dir(BUILD / 'work')
    with tempfile.TemporaryDirectory(dir=BUILD / 'work') as tmp:
        work = Path(tmp)
        for sub in ('src', 'out', 'cache'):
            path = work / sub
            path.mkdir(mode=0o700)
            os.chown(path, builder.pw_uid, builder.pw_gid)
        os.chown(work, builder.pw_uid, builder.pw_gid)
        compile_env = dict(PATH='/usr/local/bin:/usr/bin:/bin', HOME=tmp,
                           GOMODCACHE=str(work / 'cache'), GOCACHE=str(work / 'gocache'),
                           GOTOOLCHAIN='local', GOWORK='off', CGO_ENABLED='1',
                           CGO_CFLAGS='-O2 -g0', CGO_CXXFLAGS='-O2 -g0', CGO_LDFLAGS='-O2 -g0')
        if cfg['dependencies'] == 'offline':
            compile_env['GOPROXY'] = (Path(cfg['source_cache']).as_uri()
                                      if cfg['source_cache'] else 'off')
            # Never contact the public sum database in an isolated build.
            # Enforce the original go.sum below, including module replacements.
            compile_env['GOSUMDB'] = 'off'
        proc = dict(user=builder.pw_uid, group=builder.pw_gid, extra_groups=[],
                    cwd=work / 'src', env=compile_env)
        with subprocess.Popen(['git', '-c', f'safe.directory={REPO}', '-C', REPO,
                               'archive', '--format=tar', revision], stdout=subprocess.PIPE) as archive:
            subprocess.run(['tar', '-xf', '-'], stdin=archive.stdout, check=True, **proc)
            check(archive.wait() == 0, 'git archive failed')
        go = cfg['go_bin']
        tools = subprocess.check_output([go, 'env', 'GOVERSION', 'GOHOSTOS', 'GOHOSTARCH'], text=True, **proc).splitlines()
        check(len(tools) == 3 and tools[1:] == ['linux', 'amd64'], 'Go must target Linux amd64')
        version = tools[0]
        check(version in ('go1.26.10', 'go1.26.12'), 'use pinned Go 1.26.10 or 1.26.12')
        selected = PROGRAMS[cfg['role']]
        locked = {name: (REPO / name).read_bytes() for name in ('go.mod', 'go.sum')}
        expression = ('{{with .Module}}{{if not .Main}}{{with .Replace}}'
                      '{{.Path}} {{.Version}} {{.Sum}}{{else}}{{.Path}} {{.Version}} {{.Sum}}'
                      '{{end}}{{end}}{{end}}')
        rows = subprocess.check_output([go, 'list', '-deps', '-mod=readonly', '-buildvcs=false', '-p', '4',
                                        '-f', expression, *selected.values()], **proc)
        modules = set(rows.splitlines()) - {b''}
        check(modules and modules <= set(locked['go.sum'].splitlines()),
              'module absent from the reviewed go.sum, refusing to build')
        for binary, package in selected.items():
            target = work / 'out' / binary
            subprocess.run([go, 'build', '-p', '4', '-mod=readonly', '-trimpath', '-buildvcs=false',
                            '-o', target, package], check=True, **proc)
            check(target.resolve() == target and target.is_file() and target.stat().st_nlink == 1,
                  'invalid build output')
            write(root / LIB.relative_to('/') / binary, target.read_bytes(), 0o755)
        subprocess.run([go, 'mod', 'verify'], check=True, **proc)
        check(all((work / 'src' / name).read_bytes() == original for name, original in locked.items()),
              'source dependency locks changed during the build')
        for license_file in ['LICENSE', 'management/LICENSE', 'services/transport/signal/LICENSE',
                             'services/transport/relay/LICENSE']:
            if cfg['role'] == 'central' or license_file == 'LICENSE':
                write(root / 'usr/local/share/doc/netbranch' / license_file,
                      (REPO / license_file).read_bytes(), 0o644)
        return version


def own_configs(root, role):
    if role == 'central':
        etc = root / 'etc/netbranch'
        for service in ('mesh', 'signal', 'relay'):
            account = pwd.getpwnam('netbranch-' + service)
            cfg = etc / ('central.toml' if service == 'mesh' else service + '.toml')
            os.chown(cfg, 0, account.pw_gid)
        mesh = pwd.getpwnam('netbranch-mesh')
        os.chown(etc / 'secrets/mesh', 0, mesh.pw_gid)
        (etc / 'secrets/mesh').chmod(0o750)
        for name in ('wave.link', 'transport.pem', 'wrapping.key', 'management.key', 'database.toml'):
            os.chown(etc / 'secrets/mesh' / name, mesh.pw_uid, mesh.pw_gid)
        # Traversal only. Secret file read access is restricted to the owning role.
        (etc / 'secrets').chmod(0o711)
        etc.chmod(0o755)


def inventory(root):
    rows = []
    for item in sorted(root.rglob('*')):
        st = item.lstat()
        if stat.S_ISDIR(st.st_mode):
            continue
        check(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, 'unsafe staged file')
        rows.append(dict(path=str(item.relative_to(root)), uid=st.st_uid, gid=st.st_gid,
                         mode=oct(stat.S_IMODE(st.st_mode)), sha256=hashlib.sha256(item.read_bytes()).hexdigest()))
    return rows


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def matches(path, row):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != row['uid'] or st.st_gid != row['gid'] or oct(stat.S_IMODE(st.st_mode)) != row['mode']:
        return False
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest() == row['sha256']


def save_receipt(receipt, *, new=False):
    # A crash before promotion retains the last complete state.
    trusted_dir(RECEIPT.parent, 0o700)
    with tempfile.NamedTemporaryFile(dir=RECEIPT.parent) as stream:
        stream.write((json.dumps(receipt, indent=2) + '\n').encode())
        stream.flush()
        os.fsync(stream.fileno())
        if new:
            os.link(stream.name, RECEIPT)
        else:
            os.link(stream.name, stream.name + '.new')
            os.replace(stream.name + '.new', RECEIPT)
    sync_dir(RECEIPT.parent)


def disk_budget(requests):
    # Reserve once per filesystem even when /var and /usr are separate mounts.
    totals = {}
    for path, size in requests:
        while not path.exists() and path != path.parent:
            path = path.parent
        info = path.stat()
        dev = info.st_dev
        needed = totals.get(dev, 0) + size
        totals[dev] = needed
        check(shutil.disk_usage(path).free >= needed + 16 * 1024**2,
              f'insufficient free space on {path} (need {needed} bytes and a 16 MiB reserve)')


def version():
    value = (REPO / 'VERSION').read_text().strip()
    check(re.fullmatch(r'6\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)', value),
          'incompatible NetBranch source series')
    return value


def source_locks():
    return {name: hashlib.sha256((REPO / name).read_bytes()).hexdigest()
            for name in ('go.mod', 'go.sum', 'installers/native/sources.lock.json')}


def manifest(role, revision, compiler, files):
    return dict(schema=1, revision=revision, tree=git('rev-parse', revision + '^{tree}'),
                os='ubuntu-26.04', architecture='x86_64', compiler=compiler, role=role,
                version=version(), dependencies=source_locks(), files=files)


def companion_target(primary):
    """An explicitly selected local agent has its own lifecycle and no central authority."""
    central = json.loads(read_file(primary))
    check(central.get('schema') == 1 and central.get('role') == 'central' and
          central.get('state') == 'services-active', 'install the central role first')
    for journal in ('commissioning.json', 'transition.json'):
        check(not os.path.lexists(primary.parent / journal), 'recover the central installation first')
    return primary.parent / 'agent' / 'receipt.json'


def select_companion():
    global RECEIPT
    RECEIPT = companion_target(RECEIPT)


def shared_notice(role, dest, item):
    # Both releases retain their own notices. Only the primary owns the shared live copy.
    if role != 'join' or RECEIPT.parent.name != 'agent' or not dest.is_relative_to('/usr/local/share/doc/netbranch'):
        return False
    check(matches(dest, item), f'companion notice differs from central installation at {dest}')
    return True


def deploy(release, tx, role, installation, revision, *, resume=False, prepare=None):
    # Do not silently reinterpret site configurations or replace unrelated files.
    choices = [(release / 'rootfs', item) for item in inventory(release / 'rootfs')]
    for item in inventory(tx):
        name = item['path']
        if (name.startswith(('etc/netbranch/', 'usr/local/lib/systemd/system/netbranch-'))
                or name in ('usr/local/bin/netbranch', 'usr/local/libexec/netbranch/netbranch-firewall.py',
                            'usr/local/lib/systemd/system/pdns.service.d/95-netbranch-firewall.conf')):
            choices.append((tx, item))
    disk_budget([(Path('/') / i['path'], (b / i['path']).stat().st_size) for b, i in choices])
    for base, item in choices:
        dest = Path('/') / item['path']
        if shared_notice(role, dest, item):
            continue
        if resume and os.path.lexists(dest):
            check(matches(dest, item), f'interrupted installation differs at {dest}')
            continue
        if 'secrets' in dest.parts and not resume:
            check(not os.path.lexists(dest.parent), f'credential directory exists at {dest.parent}')
        check(not os.path.lexists(dest), f'existing file {dest}, inspect the installation first')
    if prepare is not None:
        prepare()
    saved = []
    try:
        for base, item in choices:
            dest = Path('/') / item['path']
            if shared_notice(role, dest, item):
                continue
            if resume and os.path.lexists(dest):
                check(matches(dest, item), f'interrupted installation differs at {dest}')
                continue
            if 'secrets' in dest.parts:
                trusted_dir(dest.parent.parent, 0o711)
                trusted_dir(dest.parent, 0o700)
            else:
                trusted_dir(dest.parent)
            if dest.parent.name == 'mesh' and 'secrets' in dest.parts:
                os.chown(dest.parent, 0, item['gid'])
                dest.parent.chmod(0o750)
            with tempfile.NamedTemporaryFile(dir=dest.parent) as stream:
                with (base / item['path']).open('rb') as src:
                    shutil.copyfileobj(src, stream)
                stream.flush()
                os.fchown(stream.fileno(), item['uid'], item['gid'])
                os.fchmod(stream.fileno(), int(item['mode'], 8))
                os.fsync(stream.fileno())
                os.link(stream.name, dest)
                saved.append(dest)
            sync_dir(dest.parent)
            check(matches(dest, item), 'copy verification failed')
        receipt = dict(schema=1, role=role, installation_id=installation, revision=revision,
                       release=release.name, state='installed-inactive', files=[item for _, item in choices])
        save_receipt(receipt, new=True)
    except BaseException:
        for path in reversed(saved):
            path.unlink(missing_ok=True)
        raise
    return receipt


def check_runtime(release, root, role):
    # Validation must be local and side-effect free. A v5 binary rejects this
    # action before any live file, registration, DNS or service is touched.
    central = role == 'central'
    program = 'netbranch-mesh' if central else 'netbranch-mesh-agent'
    account = pwd.getpwnam(ACCOUNTS[program])
    binary = release / 'rootfs' / LIB.relative_to('/') / program
    profile = 'central.toml' if central else 'agent.toml'
    cfg = tomllib.loads((root / ETC.relative_to('/') / profile).read_text())
    with tempfile.TemporaryDirectory(dir=BUILD / 'work', prefix='preflight-') as tmp:
        # Give the selected runtime a read-only view of the prepared inputs.
        # Never let the check resolve paths against an existing installation.
        folder = Path(tmp)
        os.chown(folder, 0, account.pw_gid)
        folder.chmod(0o710)
        for key in ('pairing_file', 'invitation_file', 'transport_key_file', 'database_file',
                    'wrapping_key_file', 'management_key_file'):
            if key in cfg:
                path = absolute(cfg[key])
                target = folder / path.name
                write(target, (root / path.relative_to('/')).read_bytes(), 0o400)
                os.chown(target, account.pw_uid, account.pw_gid)
                cfg[key] = str(target)
        if 'state_dir' in cfg:
            cfg['state_dir'] = str(folder / 'state')
        candidate = folder / profile
        write(candidate, toml(cfg), 0o640)
        os.chown(candidate, 0, account.pw_gid)
        args = ['check-v6', '--config'] if central else ['-action', 'check-v6', '-config']
        probe = folder / program
        write(probe, binary.read_bytes(), 0o550)
        os.chown(probe, 0, account.pw_gid)
        proc = subprocess.run([probe, *args, candidate], cwd=folder, user=account.pw_uid,
                              group=account.pw_gid, extra_groups=[], timeout=30,
                              env={'PATH': '/usr/bin:/bin'}, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        check(proc.returncode == 0, f'{program} rejected check-v6. No deployment performed. Use stage.')


def caddy_archive(cfg):
    if cfg['caddy_source_zip']:
        return absolute(cfg['caddy_source_zip'])
    source = REPO / 'third_party/caddy'
    name = tomllib.loads((source / 'source.toml').read_text())['archive']
    if cfg['source_cache']:
        bundled = absolute(cfg['source_cache']).parent / 'sources' / name
        if os.path.lexists(bundled):
            return bundled
    return source / name


def verify_caddy_cache(cfg):
    if cfg.get('https_mode') != 'auto':
        return
    archive = caddy_archive(cfg)
    if os.path.lexists(archive):
        check(archive.is_file() and archive.resolve() == archive, 'use a regular Caddy source ZIP')
        subprocess.run([sys.executable, '-IB', HERE / 'edge.py', 'verify', '--archive', archive], check=True)
    elif cfg['dependencies'] == 'offline' or cfg['caddy_source_zip']:
        raise ValueError(f'provide the selected Caddy archive at {archive}')


def activate(role, cfg, transaction):
    subprocess.run(['systemctl', 'daemon-reload'], check=True)
    if role == 'central':
        with tempfile.TemporaryDirectory(dir=transaction) as folder:
            settings = Path(folder) / 'installer.toml'
            write(settings, recipe(cfg))
            for helper in ('dns', 'edge'):
                if helper == 'dns' and not cfg['dns_enabled']:
                    continue
                if helper == 'edge' and cfg['https_mode'] == 'existing':
                    continue
                command = [sys.executable, '-IB', HERE / (helper + '.py'), 'install', '--config', settings]
                if helper == 'edge':
                    command.extend(['--archive', caddy_archive(cfg)])
                subprocess.run(command, check=True)
    units = [binary + '.service' for binary in PROGRAMS[role]]
    try:
        subprocess.run(['systemctl', 'start', *units], check=True)
        for name in units:
            subprocess.run(['systemctl', 'is-active', '--quiet', name], check=True)
        subprocess.run(['systemctl', 'enable', *units], check=True)
    except BaseException:
        subprocess.run(['systemctl', 'stop', *reversed(units)], check=False)
        subprocess.run(['systemctl', 'disable', *units], check=False)
        raise


def rollout_digest(cfg, token):
    # Local, root-only comparison. Never disclose settings or the digest in logs.
    # Persist the effective origins. A new derivation hint must leave the old resume digest intact.
    settings = {k:v for k,v in cfg.items() if k not in ('pairing_file','invitation_file','public_domain')}
    return hashlib.sha256(json.dumps([settings, token], sort_keys=True).encode()).hexdigest()


def progress_path():
    return RECEIPT.parent / 'commissioning.json'


def finish_install(cfg, tx, receipt):
    role = receipt['role']
    helper = integration('release')
    candidate = dict(receipt, state='services-active')
    helper.verify_live(candidate)
    try:
        if role == 'central':
            fw = integration('firewall')
            if fw.healthy():
                activate(role, cfg, tx)
            else:
                fw.activate(cfg, lambda: activate(role, cfg, tx))
        else:
            activate(role, cfg, tx)
        helper.healthy(candidate, None)
    except BaseException:
        save_receipt(dict(receipt, state='activation-failed'))
        raise
    save_receipt(candidate)
    # Recovery no longer needs to retain any copies of personal enrollment
    # inputs. Keep only immutable source releases for verified rollback.
    shutil.rmtree(tx)
    progress_path().unlink()
    sync_dir(RECEIPT.parent)
    return {k: candidate[k] for k in ('state', 'role', 'installation_id', 'revision', 'release')}


def resume_install(cfg, token):
    helper = integration('release')
    state = helper.read_json(progress_path())
    check(state['schema'] == 1 and state['role'] == cfg['role'] and
          state['digest'] == rollout_digest(cfg, token), 'repair requires the original approved settings and enrollment inputs')
    tx = BUILD / 'transactions' / helper.uuid4(state['transaction'])
    release = BUILD / 'releases' / helper.uuid4(state['release'])
    verified = helper.release(release, state['role'])
    check(verified['revision'] == state['revision'], 'repair release changed')
    if os.path.lexists(RECEIPT):
        receipt = helper.read_json(RECEIPT)
        check(all(receipt[k] == state[k] for k in ('revision','installation_id','release','role')) and
              receipt['state'] in ('installed-inactive','activation-failed','services-active'), 'repair receipt mismatch')
        helper.verify_live(dict(receipt, state='services-active'))
        if receipt['state'] == 'services-active':
            helper.healthy(receipt, None)
            if tx.exists():
                shutil.rmtree(tx)
            progress_path().unlink()
            sync_dir(RECEIPT.parent)
            return {k: receipt[k] for k in ('state','role','installation_id','revision','release')}
    else:
        root = tx / 'rootfs'
        helper.trusted(root / 'placeholder')
        check(inventory(root) == state['configuration'], 'recovery configuration has changed')
        receipt = deploy(release, root, state['role'], helper.uuid4(state['installation_id']), state['revision'], resume=True)
    return finish_install(cfg, tx, receipt)


def checked_stage(path, role, revision):
    data = integration('release').release(path, role)
    check(data['revision'] == revision and data.get('tree') == git('rev-parse', revision + '^{tree}')
          and data.get('dependencies') == source_locks() and data.get('version') == version()
          and data.get('compiler') in ('go1.26.10', 'go1.26.12'),
          'staged source, compiler or dependency inputs do not match the current checkout')
    return data


def install_sources(cfg, token, stage_only, staged=None, repair=False, migrate_only=False):
    ensure_no_legacy_profiles()
    release = platform.freedesktop_os_release()
    check(release['ID'] == 'ubuntu' and release['VERSION_ID'] == '26.04'
          and platform.machine() == 'x86_64', 'source deployment currently requires Ubuntu 26.04 amd64')
    check(Path('/run/systemd/system').is_dir(), 'systemd is required')
    role = cfg['role']
    if repair:
        check(not stage_only and not staged and not migrate_only, 'repair selects the saved transaction')
        return resume_install(cfg, token)
    check(not os.path.lexists(progress_path()), 'interrupted deployment, use resume-install with the original recipe')
    if not stage_only and not migrate_only:
        check(not os.path.lexists(RECEIPT), 'already installed, inspect source-status')
        check(not token.endswith('.' + EXAMPLE_SECRET), 'replace the example enrollment input')
        if cfg.get('https_mode') == 'auto':
            check(all(cfg[key] != EXAMPLES[key] for key in ('email', 'zerossl_eab_kid', 'zerossl_eab_hmac')),
                  'replace the example ZeroSSL contact and EAB credentials')
        if cfg.get('dns_enabled'):
            check(cfg['pg_password'], 'provide the shared writer password for DNS activation')
            if cfg['dependencies'] == 'offline':
                integration('dns').verify_packages()
    revision = git('rev-parse', '--verify', 'HEAD')
    check(not git('status', '--porcelain', '--untracked-files=normal'), 'use a clean verified Git checkout')
    if staged:
        data=checked_stage(staged,role,revision)
    if migrate_only:
        check(role=='central' and staged and cfg.get('mesh_owner'), 'schema upgrade requires a central source release and migration owner')
        owner = integration('release')
        receipt=owner.read_json(RECEIPT)
        owner.verify_live(receipt)
        check(receipt['role']=='central', 'use a central installation')
        live=tomllib.loads((ETC/'secrets/mesh/database.toml').read_text())
        check(live == mesh_database(cfg), 'use the approved central database')
        owner.check_forward(receipt, data)
        migrate(cfg, staged/'rootfs'/LIB.relative_to('/')/'netbranch-mesh', RECEIPT.parent)
        return dict(state='schema-current', revision=revision)
    verify_caddy_cache(cfg)
    # Bound the expensive Go work before creating accounts or altering services.
    if not staged:
        disk_budget([(BUILD, (1700 if role == 'central' else 1150) * 1024**2)])
    if not staged or cfg.get('https_mode')=='auto':
        if cfg['dependencies'] == 'apt':
            provision_packages(cfg, packages(cfg)['build'])
        provision_go(cfg)
        builder = ensure_account('nb-build')
    for binary in PROGRAMS[role]:
        if ACCOUNTS[binary] != 'root':
            ensure_account(ACCOUNTS[binary])
    txid = str(uuid.uuid4())
    release_dir = staged or (BUILD / 'releases' / txid)
    tx = BUILD / 'transactions' / txid
    check((staged or not os.path.lexists(release_dir)) and not os.path.lexists(tx), 'transaction ID collision')
    trusted_dir(BUILD / 'work')
    if not staged:
        trusted_dir(release_dir / 'rootfs')
    trusted_dir(tx, 0o700)
    trusted_dir(tx / 'rootfs')
    root = tx / 'rootfs'
    try:
        if not staged:
            compiler = compile_sources(cfg, revision, release_dir / 'rootfs', builder)
            for path in (release_dir / 'rootfs').rglob('*'):
                if path.is_dir():
                    path.chmod(0o755)
            files = inventory(release_dir / 'rootfs')
            data = manifest(role, revision, compiler, files)
            write(release_dir / 'metadata/manifest.json', json.dumps(data, indent=2)+'\n', 0o644)
            (release_dir / 'metadata').chmod(0o755)
        if stage_only:
            shutil.rmtree(tx)
            return dict(state='staged', release=str(release_dir), revision=revision, version=data['version'])
        deployment = render(root, cfg, token)
        own_configs(root, role)
        check_runtime(release_dir, root, role)
        provision_packages(cfg, packages(cfg)['runtime'])
        if role == 'central':
            fw = integration('firewall')
            fw.preflight((root / fw.RULES.relative_to('/')).read_text())
            fw.check_services(cfg)
        migrate(cfg, release_dir / 'rootfs' / LIB.relative_to('/') / 'netbranch-mesh', tx)
        def prepare():
            trusted_dir(RECEIPT.parent, 0o700)
            record=dict(schema=1, revision=revision, role=role, release=release_dir.name, transaction=txid,
                        installation_id=deployment, configuration=inventory(root), digest=rollout_digest(cfg,token))
            integration('release').publish(progress_path(),record)
        receipt = deploy(release_dir, root, role, deployment, revision, prepare=prepare)
    except BaseException:
        if not os.path.lexists(progress_path()):
            shutil.rmtree(tx, ignore_errors=True)
            if not staged:
                shutil.rmtree(release_dir, ignore_errors=True)
        raise
    return finish_install(cfg, tx, receipt)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['configure-source', 'plan', 'render', 'stage', 'central', 'join', 'source-status','resume-install','migrate-coordinator'])
    parser.add_argument('--config', type=absolute)
    parser.add_argument('--release', type=absolute)
    parser.add_argument('--companion', action='store_true')
    parser.add_argument('--role', choices=['central', 'join'], help='role for a partial recipe or guided configuration')
    parser.add_argument('--output', type=absolute)
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--non-interactive', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
    check((args.action == 'render') == bool(args.output), 'render alone requires --output /absolute/new-root')
    check(not args.release or args.action in ('central','join','migrate-coordinator'), 'use --release with central, join or migrate-coordinator')
    check(args.action != 'migrate-coordinator' or args.release, 'supply the matching --release')
    configuring = args.action == 'configure-source'
    check(not args.role or args.action in ('configure-source', 'render', 'plan', 'stage'),
          'use --role with configure-source, render, plan or stage')
    if configuring:
        check(os.geteuid() == 0, 'configure-source requires sudo')
        check(args.role and args.config, 'configure-source requires --role and --config /absolute/file.toml')
    check(not args.companion or args.action in ('source-status','join','resume-install'), 'invalid companion action')
    if args.action == 'source-status':
        check(os.geteuid() == 0, 'use sudo')
        if args.companion:
            select_companion()
        if os.path.lexists(progress_path()):
            result = dict(state='commissioning-interrupted', units={}, recovery='resume-install')
        elif not os.path.lexists(RECEIPT):
            result = dict(state='no-source-receipt', units={})
        else:
            receipt = json.loads(read_file(RECEIPT))
            units = {name: subprocess.run(['systemctl', 'is-active', '--quiet', name + '.service']).returncode == 0
                     for name in PROGRAMS[receipt['role']]}
            if receipt['role'] == 'central' and any(f['path'] == 'etc/netbranch/firewall.nft' for f in receipt['files']):
                fw = integration('firewall')
                units[fw.SERVICE] = fw.healthy()
            state = receipt['state']
            if state == 'services-active' and not all(units.values()):
                state = 'service-stopped'
            result = dict(state=state, revision=receipt['revision'], units=units)
    else:
        interactive = not args.non_interactive and sys.stdin.isatty()
        previous = None
        if args.config and (os.path.lexists(args.config) or not (interactive or configuring)):
            previous = read_file(args.config)
        raw = tomllib.loads(previous or '')
        role = args.action if args.action in ('central', 'join') else args.role or raw.get('role')
        if not role and interactive:
            role = prompt('Select role, central or join')
        cfg, token = inputs(raw, role, interactive,
                            complete=args.action in ('configure-source', 'central', 'join'))
        if configuring:
            result = configure(args.config, previous, cfg, token)
        elif args.action == 'plan':
            result = plan(cfg)
        elif args.action == 'render':
            check(args.output.resolve() == args.output, 'use a real directory path')
            args.output.mkdir(mode=0o700)
            try:
                preview(args.output, cfg, token)
            except BaseException:
                shutil.rmtree(args.output)
                raise
            result = dict(state='rendered', output=str(args.output))
        else:
            check(os.geteuid() == 0, 'install packages and create service accounts with sudo')
            with os.fdopen(os.open('/run/netbranch-install.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), 'r+b') as lock:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                if args.companion:
                    check(cfg['role'] == 'join', 'only an agent can be a companion')
                    select_companion()
                result = install_sources(cfg, token, args.action == 'stage', args.release,
                                          args.action=='resume-install',args.action=='migrate-coordinator')
    print(json.dumps(result) if args.json else '\n'.join(f'{k}: {v}' for k, v in result.items()))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, KeyError, OSError, EOFError, subprocess.SubprocessError) as exc:
        if isinstance(exc, subprocess.TimeoutExpired):
            print('Runtime validation timed out. No deployment performed.', file=sys.stderr)
            sys.exit(5)
        if isinstance(exc, subprocess.CalledProcessError):
            print(f'Stopped at {Path(exc.cmd[0]).name}, exit {exc.returncode}. Check source-status before retrying.', file=sys.stderr)
            sys.exit(5)
        if isinstance(exc, (UnicodeError, binascii.Error, tomllib.TOMLDecodeError)):
            exc = 'invalid input encoding or TOML'
        print(f'Installation stopped: {exc}', file=sys.stderr)
        sys.exit(2)
