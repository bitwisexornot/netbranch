# edge.py|installers/native/edge.py|rev 4.1.0
"""Render the central proxy or build and activate the pinned Caddy distribution."""
import argparse
import base64
import stat
import hashlib
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

SOURCE = Path(__file__).resolve().parents[2] / 'third_party/caddy'
LOCK = tomllib.loads((SOURCE / 'source.toml').read_text())
CONFIG = 'etc/caddy/netbranch.Caddyfile'
UNIT = 'etc/systemd/system/netbranch-caddy.service'
BINARY = '/usr/local/libexec/netbranch/caddy'
UNIT_DATA = """# netbranch-caddy.service|/etc/systemd/system/netbranch-caddy.service|rev 4.0.0
[Unit]
Description=NetBranch HTTPS and ZeroSSL certificate renewal
After=network-online.target
Wants=network-online.target

[Service]
User=netbranch-caddy
Group=netbranch-caddy
ExecStart=/usr/local/libexec/netbranch/caddy run --adapter caddyfile --config /etc/caddy/netbranch.Caddyfile
Restart=on-failure
RestartSec=10
StateDirectory=netbranch-caddy
StateDirectoryMode=0700
WorkingDirectory=/var/lib/netbranch-caddy
UMask=0077
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
PrivateTmp=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK

[Install]
WantedBy=multi-user.target
"""


def acme_mac(value):
    """Accept a ZeroSSL MAC exactly as copied and format it for Caddy."""
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_+/-]{16,512}={0,2}', value):
        raise ValueError('paste the MAC key from the ZeroSSL ACME credentials page')
    text = value.rstrip('=').replace('+', '-').replace('/', '_')
    if len(text) % 4 == 1 or ('=' in value and len(value) % 4):
        raise ValueError('invalid ZeroSSL MAC key length')
    binary = base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))
    result = base64.urlsafe_b64encode(binary).decode().rstrip('=')
    if result != text:
        raise ValueError('invalid ZeroSSL MAC key')
    return result


def render(cfg):
    host = urlsplit(cfg['public_url']).hostname or ''
    label = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    if not re.fullmatch(label + r'(?:\.' + label + ')+', host) or len(host) > 253 or cfg['public_url'] != 'https://' + host:
        raise ValueError('public_url must be a canonical HTTPS origin without a path or port')
    if host.rsplit('.', 1)[1].isdigit() or host.rsplit('.', 1)[1] in ('lan', 'invalid', 'local', 'localhost', 'test'):
        raise ValueError('public_url requires a DNS name')
    routes = """    bind 0.0.0.0
    reverse_proxy /netbranch.v6.Management/* h2c://127.0.0.1:33073
    reverse_proxy /signalexchange.SignalExchange/* h2c://127.0.0.1:33074
    reverse_proxy /relay 127.0.0.1:33075
    reverse_proxy 127.0.0.1:33080
"""
    header = '# netbranch.Caddyfile|/etc/caddy/netbranch.Caddyfile|rev 4.0.0\n'
    if cfg.get('https_mode') == 'existing':
        return header + host + ' {\n' + routes + '}\n'
    if cfg.get('https_mode', 'auto') != 'auto':
        raise ValueError('unknown HTTPS mode')
    email = cfg.get('email', '')
    if not re.fullmatch(r'[a-zA-Z0-9_.+-]+@[A-Za-z0-9.-]+\.[a-zA-Z]{2,}', email):
        raise ValueError('provide an ACME contact email')
    kid, secret = (cfg.get(k, '') for k in ('zerossl_eab_kid', 'zerossl_eab_hmac'))
    if not isinstance(kid, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,256}', kid):
        raise ValueError('paste the ZeroSSL EAB key ID')
    secret = acme_mac(secret)
    eab = f'            eab {kid} {secret}\n'
    return header + '{\n    admin off\n    default_bind 0.0.0.0\n    servers {\n        protocols h1 h2\n    }\n}\n' + host + ' {\n' + (
        '    tls {\n        issuer acme {\n            dir https://acme.zerossl.com/v2/DV90\n'
        f'            email {email}\n' + eab + '        }\n    }\n') + routes + '}\n'


def verify(path):
    if hashlib.sha256(path.read_bytes()).hexdigest() != LOCK['sha256']:
        raise ValueError('Caddy ZIP differs from the pinned source')
    with zipfile.ZipFile(path) as archive:
        if archive.comment.decode() != LOCK['commit'] or archive.testzip():
            raise ValueError('invalid source archive')


def stage(root, cfg):
    files = {CONFIG: render(cfg)}
    if cfg.get('https_mode', 'auto') == 'auto':
        files[UNIT] = UNIT_DATA
    for name, data in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open('x') as out:
            os.fchmod(out.fileno(), 0o640 if name == CONFIG else 0o644)
            out.write(data)


def run(*args, **kw):
    subprocess.run(args, check=True, **kw)


def install(cfg, archive):
    if os.geteuid() or cfg.get('https_mode', 'auto') != 'auto':
        raise ValueError('installation requires sudo and automatic HTTPS mode')
    render(cfg)
    if cfg['zerossl_eab_kid'] == 'example-eab-id' or acme_mac(cfg['zerossl_eab_hmac']) == 'A' * 43:
        raise ValueError('replace the example ZeroSSL credentials before activation')
    host = urlsplit(cfg['public_url']).hostname
    if any(host == x or host.endswith('.' + x) for x in ('example.org', 'example.net', 'example.com')):
        raise ValueError('replace the example DNS name before activation')
    account = 'netbranch-caddy'
    try:
        uid = pwd.getpwnam(account)
    except KeyError:
        run('useradd', '--system', '--user-group', '--home-dir', '/var/lib/netbranch-caddy',
            '--shell', '/usr/sbin/nologin', account)
        uid = pwd.getpwnam(account)
    if uid.pw_uid == 0 or uid.pw_dir != '/var/lib/netbranch-caddy':
        raise ValueError('existing Caddy account does not match')
    with tempfile.TemporaryDirectory(prefix='netbranch-edge-') as tmp:
        root = Path(tmp)
        stage(root, cfg)
        src = root / LOCK['archive']
        archive = archive or (Path(cfg['caddy_source_zip']) if cfg.get('caddy_source_zip') else SOURCE / LOCK['archive'])
        if archive.is_file():
            shutil.copyfile(archive, src)
        elif cfg.get('dependencies') == 'offline':
            raise ValueError('provide Caddy ZIP with --archive for offline installation')
        else:
            if not shutil.which('wget'):
                run('apt-get', '-o', 'Acquire::ForceIPv4=true', 'update')
                run('apt-get', '-o', 'Acquire::ForceIPv4=true', 'install', '--no-remove', '--no-install-recommends', '-y', 'wget', 'ca-certificates')
            run('wget', '-4', '--https-only', '-O', src, LOCK['url'])
        verify(src)
        project = root / ('caddy-' + LOCK['version'])
        with zipfile.ZipFile(src) as z:
            z.extractall(root)
        # Build as the source installer's isolated compiler account.
        builder = pwd.getpwnam('nb-build')
        if not builder.pw_uid:
            raise ValueError('invalid compiler account')
        root.chmod(0o711)
        run('chown', '-R', 'nb-build', project)
        go = cfg.get('go_bin') or shutil.which('go')
        if not go:
            raise ValueError('Go toolchain is required')
        env = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': str(project), 'GOTOOLCHAIN': 'local'}
        if cfg.get('source_cache'):
            env['GOPROXY'] = Path(cfg['source_cache']).as_uri()
        elif cfg.get('dependencies') == 'offline':
            env['GOPROXY'] = 'off'
        if cfg.get('dependencies') == 'offline':
            env['GOSUMDB'] = 'off'  # Only the pinned project lock and file proxy are available.
        locks = {p: p.read_bytes() for p in (project / 'go.sum', project / 'go.mod')}
        for args in (['build', '-mod=readonly', '-trimpath', '-p', '4', '-o', 'caddy', './cmd/caddy'], ['mod', 'verify']):
            run(go, *args, user=builder.pw_uid, group=builder.pw_gid, extra_groups=[], cwd=project, env=env)
        if any(path.read_bytes() != data for path, data in locks.items()):
            raise ValueError('Caddy module inputs differ from the verified source')
        target = Path(BINARY)
        # A restrictive installer umask must never hide a root-owned ancestor
        # from the unprivileged proxy. Preserve existing shared directories.
        for parent in (target.parent.parent, target.parent, Path('/etc/caddy')):
            if not parent.exists():
                run('install', '-d', '-m', '0755', parent)
            if parent.is_symlink() or not parent.is_dir():
                raise ValueError('invalid proxy installation directory')
            run('/usr/bin/test', '-x', parent, user=uid.pw_uid, group=uid.pw_gid, extra_groups=[])
        run('install', '-m', '0755', project / 'caddy', str(target) + '.new')
        run('install', '-D', '-m', '0644', project / 'LICENSE', '/usr/local/share/doc/netbranch/caddy/LICENSE')
        run('install', '-d', '-o', account, '-g', account, '-m', '0700', uid.pw_dir)
        run('chown', 'root:' + account, root / CONFIG)
        (root / 'etc').chmod(0o755)
        (root / 'etc/caddy').chmod(0o755)
        run(str(target) + '.new', 'validate', '--adapter', 'caddyfile', '--config', root / CONFIG,
            user=uid.pw_uid, group=uid.pw_gid, extra_groups=[], env={'HOME': uid.pw_dir})
        os.replace(str(target) + '.new', target)
        run('install', '-D', '-g', account, '-m', '0640', root / CONFIG, '/' + CONFIG)
        run('install', '-D', '-m', '0644', root / UNIT, '/' + UNIT)
        run('systemctl', 'daemon-reload')
        run('systemctl', 'enable', 'netbranch-caddy')
        run('systemctl', 'restart', 'netbranch-caddy')
        run('systemctl', 'is-active', '--quiet', 'netbranch-caddy')


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['render', 'install', 'verify'])
    parser.add_argument('--config', type=Path)
    parser.add_argument('--archive', type=Path)
    parser.add_argument('--root', type=Path)
    a = parser.parse_args()
    if a.action == 'verify':
        verify(a.archive or SOURCE / LOCK['archive'])
        return
    if not a.config or not a.config.is_absolute() or a.config.resolve(strict=True) != a.config:
        parser.error('provide the canonical absolute path to installer TOML')
    with os.fdopen(os.open(a.config, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as src:
        info = os.fstat(src.fileno())
        if not (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) in (0o400, 0o600) and info.st_size <= 65536):
            parser.error('expected a private owner-only installer TOML')
        cfg = tomllib.load(src)
    # The normal installer passes a resolved origin. Direct edge rendering may
    # receive the original recipe before its optional fields were expanded.
    if 'public_url' not in cfg:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from source import PUBLIC_DOMAIN, default_coordinator
        cfg['public_url'] = default_coordinator(cfg.get('public_domain', PUBLIC_DOMAIN))
    if a.action == 'render':
        if not a.root or not a.root.is_absolute() or a.root == Path('/'):
            parser.error('select an absolute staging root')
        stage(a.root, cfg)
    else:
        install(cfg, a.archive)


if __name__ == '__main__':
    main()
