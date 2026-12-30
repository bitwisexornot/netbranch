# edge.py|installers/native/edge.py|rev 4.0.0
"""Render the central proxy or build and activate the pinned Caddy distribution."""
import argparse
import hashlib
import os
import pwd
import re
import shutil
import subprocess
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
ExecReload=/usr/local/libexec/netbranch/caddy reload --adapter caddyfile --config /etc/caddy/netbranch.Caddyfile --address 127.0.0.1:2029
Restart=on-failure
RestartSec=10
StateDirectory=netbranch-caddy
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


def render(cfg):
    host = urlsplit(cfg['public_url']).hostname or ''
    label = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    if not re.fullmatch(label + r'(?:\.' + label + ')+', host) or len(host) > 253 or cfg['public_url'] != 'https://' + host:
        raise ValueError('public_url must be a canonical HTTPS origin without a path or port')
    if host.rsplit('.', 1)[1].isdigit():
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
    if (kid or secret) and not all(re.fullmatch(r'[A-Za-z0-9_-]+', x) for x in (kid, secret)):
        raise ValueError('EAB requires both key ID and unpadded base64url MAC key')
    eab = f'            eab {kid} {secret}\n' if kid else ''
    return header + '{\n    admin 127.0.0.1:2029\n}\n' + host + ' {\n' + (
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
        archive = archive or SOURCE / LOCK['archive']
        if archive.is_file():
            shutil.copyfile(archive, src)
        elif cfg.get('dependencies') == 'offline':
            raise ValueError('provide Caddy ZIP with --archive for offline installation')
        else:
            if not shutil.which('wget'):
                run('apt-get', 'update')
                run('apt-get', 'install', '-y', 'wget', 'ca-certificates')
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
        for args in (['build', '-mod=readonly', '-trimpath', '-p', '4', '-o', 'caddy', './cmd/caddy'], ['mod', 'verify']):
            run(go, *args, user=builder.pw_uid, group=builder.pw_gid, extra_groups=[], cwd=project, env=env)
        target = Path(BINARY)
        target.parent.mkdir(parents=True, exist_ok=True)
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
    cfg = tomllib.loads(a.config.read_text())
    if a.action == 'render':
        if not a.root or not a.root.is_absolute() or a.root == Path('/'):
            parser.error('select an absolute staging root')
        stage(a.root, cfg)
    else:
        install(cfg, a.archive)


if __name__ == '__main__':
    main()
