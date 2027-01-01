# browser_entry.py|installers/native/browser_entry.py|rev 1.1.0
"""An optional LAN shortcut and a temporary, operator-controlled public shortcut."""
import argparse
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time
import tomllib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from source import LAN_DOMAIN, PUBLIC_DOMAIN, check, default_coordinator, origin

ETC = Path('/etc/nb-auth')
BIN = Path('/usr/local/libexec/nb-auth-caddy')
RUN = Path('/run/nb-auth-entry')
DNS = Path('/etc/unbound/unbound.conf.d/nb-auth.conf')
LAN_UNIT = Path('/etc/systemd/system/nb-auth.service')
PUBLIC_UNIT = Path('/run/systemd/system/nb-auth-public.service')
SNAPSHOT = RUN / 'active.toml'
PRIVATE = [ipaddress.ip_network(s) for s in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]


def parse(raw):
    cfg = tomllib.loads(raw.decode())
    domain = cfg.pop('public_domain', PUBLIC_DOMAIN)
    cfg.setdefault('site_manager', default_coordinator(domain))
    check(set(cfg) in ({'site_manager', 'private'}, {'site_manager', 'private', 'public'}),
          'Expected site_manager, [private] and optional [public]')
    origin(cfg['site_manager'])
    lan = cfg['private']
    check(type(lan) is dict, 'Expected [private] settings')
    lan.setdefault('hostname', 'nb-auth.' + LAN_DOMAIN)
    check(set(lan) == {'hostname', 'ip'}, 'Check [private] keys')
    check(isinstance(lan['hostname'], str) and re.fullmatch(
        r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?[.](?:' + re.escape(LAN_DOMAIN) + r'|lan)', lan['hostname']),
          'Use a single host label under wave.lan or the existing .lan shortcut')
    check(type(lan['ip']) is str and any(ipaddress.IPv4Address(lan['ip']) in block for block in PRIVATE)
          and lan['ip'].split('.')[-1] not in ('0', '255'), 'Use a private gateway IPv4 address on a /24')
    if 'public' in cfg:
        pub = cfg['public']
        check(type(pub) is dict, 'Expected [public] settings')
        pub.setdefault('hostname', 'access.' + domain)
        pub.setdefault('port', 9443)
        check(set(pub) == {'hostname', 'ip', 'interface', 'port'}, 'Check [public] keys')
        check(type(pub['hostname']) is str and origin('https://' + pub['hostname']) != cfg['site_manager'],
              'Use a separate public entry hostname')
        check(type(pub['port']) is int and 1024 <= pub['port'] <= 65535, 'Use TCP port 1024 through 65535')
        check(type(pub['ip']) is str, 'Expected a public IPv4 address')
        addr = ipaddress.IPv4Address(pub['ip'])
        check(pub['ip'] != lan['ip'] and not (addr.is_multicast or addr.is_unspecified or addr.is_loopback
              or addr.is_reserved or addr.is_link_local) and not str(addr).startswith('0.'),
              'Use a distinct unicast ingress IPv4 address')
        check(isinstance(pub['interface'], str) and pub['interface'] != 'lo' and
              re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}', pub['interface']), 'Invalid ingress interface')
    return cfg


def render(cfg, public):
    name = 'public' if public else 'nb-auth'
    entry = cfg['public' if public else 'private']
    suffix = ':' + str(entry['port']) if public else ''
    scope = '' if public else "        remote_ip " + str(ipaddress.ip_network(entry['ip'] + '/24', strict=False)) + "\n"
    service = 'nb-auth-public' if public else 'nb-auth'
    return f'''# Caddyfile|{service}|rev 1.0.0
{{
    admin off
    auto_https off
    servers {{
        protocols h1 h2
    }}
}}
https://{entry['hostname']}{suffix} {{
    bind {entry['ip']}
    tls {ETC}/{name}.crt /run/credentials/{service}.service/{name}.key
    header {{
        Cache-Control "no-store"
        Referrer-Policy "no-referrer"
        X-Content-Type-Options "nosniff"
    }}
    @entry {{
{scope}        method GET HEAD
        expression `{{http.request.uri}} == "/"`
    }}
    redir @entry {cfg['site_manager']}/ 303
    respond 404
}}
'''


def unit(public):
    service = 'nb-auth-public' if public else 'nb-auth'
    name = 'public' if public else 'nb-auth'
    conf = (RUN if public else ETC) / 'Caddyfile'
    options = f'--config {conf} --adapter caddyfile'
    return f'''# {service}.service|systemd|rev 1.0.0
[Unit]
Description=NetBranch Site Manager entry link ({name})
Wants=network-online.target
After=network-online.target

[Service]
Type=exec
DynamicUser=yes
RuntimeDirectory={service}
WorkingDirectory=/run/{service}
LoadCredential={name}.key:{ETC}/{name}.key
CapabilityBoundingSet={' ' if public else 'CAP_NET_BIND_SERVICE'}
AmbientCapabilities={' ' if public else 'CAP_NET_BIND_SERVICE'}
ExecStartPre={BIN} validate {options}
ExecStart={BIN} run {options}
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
UMask=0077
''' + ('' if public else 'Restart=on-failure\nRestartSec=5\n\n[Install]\nWantedBy=multi-user.target\n')


def run(*args):
    exe = shutil.which(args[0], path='/usr/sbin:/usr/bin:/sbin:/bin')
    check(exe, 'Missing system tool ' + args[0])
    return subprocess.run([exe, *args[1:]], check=True, capture_output=True, text=True, timeout=60).stdout.strip()


def trusted(path, private=False):
    info = path.lstat()
    check(info.st_uid == 0 and stat.S_ISREG(info.st_mode) and not info.st_mode & (0o077 if private else 0o022),
          f'Check file ownership and permissions for {path}')


def read(path, private=False):
    trusted(path, private)
    return path.read_bytes()


def create(path, content, mode=0o644):
    with path.open('x') as out:
        out.write(content)
        os.fchmod(out.fileno(), mode)


def credentials(cfg, public):
    name = 'public' if public else 'nb-auth'
    address = cfg['public' if public else 'private']
    cert = ETC / (name + '.crt')
    trusted(cert)
    trusted(ETC / (name + '.key'), True)
    trusted(ETC / 'ca.crt')
    trusted(BIN)
    run('openssl', 'verify', '-purpose', 'sslserver', '-CAfile', ETC / 'ca.crt',
        '-untrusted', cert, '-verify_hostname', address['hostname'], cert)
    links = json.loads(run('ip', '-j', '-4', 'address', 'show'))
    check(any((not public or link['ifname'] == address['interface']) and item['local'] == address['ip']
              for link in links for item in link['addr_info']), 'Address not assigned to the selected host or interface')


def running(path, address):
    pid = run('systemctl', 'show', path.name, '-p', 'MainPID', '--value')
    port = address.get('port', 443)
    listeners = run('ss', '-4Hlntp', f'sport = :{port}')
    return pid.isdigit() and pid != '0' and any(
        f"{address['ip']}:{port}" in line.split() and f'pid={pid},' in line for line in listeners.splitlines())


def start(path, address):
    run('systemctl', 'daemon-reload')
    run('systemctl', 'start', path.name)
    for _ in range(30):
        if running(path, address):
            return
        time.sleep(0.3)
    raise RuntimeError('Listener did not start. Inspect journalctl -u ' + path.name)


def unused(path):
    check(not path.exists() and not path.is_symlink(), f'Existing path {path}. Check entry status first.')


def lan_zone(lan):
    return (f'# nb-auth.conf|unbound|rev 1.0.0\nserver:\n    local-zone: "{lan["hostname"]}." static\n'
            f'    local-data: "{lan["hostname"]}. 60 IN A {lan["ip"]}"\n')


def private_status(cfg):
    lan = cfg['private']
    if not LAN_UNIT.exists():
        return 'not installed'
    check(read(LAN_UNIT).decode() == unit(False) and read(DNS).decode() == lan_zone(lan)
          and read(ETC / 'Caddyfile').decode() == render(cfg, False),
          'Private entry settings changed. Compare the installed Caddyfile, DNS record and approved origin.')
    if not running(LAN_UNIT, lan):
        return 'inactive'
    check(run('systemctl', 'is-enabled', LAN_UNIT.name) == 'enabled', 'Check boot activation for nb-auth.service')
    return 'https://' + lan['hostname'] + '/'


def install(cfg):
    lan = cfg['private']
    credentials(cfg, False)
    conf = ETC / 'Caddyfile'
    run('systemctl', 'is-active', 'unbound')
    run('unbound-checkconf')
    zone = lan_zone(lan)
    if LAN_UNIT.exists():
        check(private_status(cfg).startswith('https://'), 'Inspect nb-auth.service before retrying.')
        print('Private entry already active. No changes made.')
        return
    for path in (LAN_UNIT, DNS, conf):
        unused(path)
    check(run('systemctl', 'show', LAN_UNIT.name, '-p', 'LoadState', '--value') == 'not-found',
          'A private entry service already exists')
    try:
        create(conf, render(cfg, False))
        create(LAN_UNIT, unit(False))
        start(LAN_UNIT, lan)
        create(DNS, zone)
        run('unbound-checkconf')
        run('systemctl', 'reload', 'unbound')
        run('systemctl', 'enable', LAN_UNIT.name)
    except BaseException:
        try:
            if DNS.exists():
                DNS.unlink()
                run('systemctl', 'reload', 'unbound')
        finally:
            if LAN_UNIT.exists():
                run('systemctl', 'disable', '--now', LAN_UNIT.name)
                LAN_UNIT.unlink()
            conf.unlink(missing_ok=True)
            run('systemctl', 'daemon-reload')
        raise
    print('Private entry https://' + lan['hostname'] + '/')


def public_args(cfg):
    check('public' in cfg, 'Add [public] to entry.toml before opening')
    p = cfg['public']
    return p['ip'], p['port'], p['interface']


def close_public():
    import entry_firewall as fw
    if not SNAPSHOT.exists():
        unused(PUBLIC_UNIT)
        print('Public entry closed')
        return
    cfg = parse(read(SNAPSHOT, True))
    args = public_args(cfg)
    # Stop even if inventory fails. Never delete a modified or foreign rule set.
    try:
        if fw.status(*args) != 'absent':
            fw.ensure_closed(*args)
    finally:
        if PUBLIC_UNIT.exists():
            check(read(PUBLIC_UNIT).decode() == unit(True), 'Check the public unit ownership')
            run('systemctl', 'stop', PUBLIC_UNIT.name)
    listeners = run('ss', '-4Hlnt', f'sport = :{args[1]}')
    check(not any(f'{args[0]}:{args[1]}' in line.split() or f'0.0.0.0:{args[1]}' in line.split()
                  for line in listeners.splitlines()), 'Listener still present. Retaining the closed guard.')
    fw.remove(*args)
    PUBLIC_UNIT.unlink(missing_ok=True)
    (RUN / 'Caddyfile').unlink(missing_ok=True)
    run('systemctl', 'daemon-reload')
    SNAPSHOT.unlink()
    print('Public entry closed')


def show_public(cfg):
    import entry_firewall as fw
    args = public_args(cfg)
    check(fw.status(*args) == 'open' and running(PUBLIC_UNIT, cfg['public'])
          and read(PUBLIC_UNIT).decode() == unit(True)
          and read(RUN / 'Caddyfile').decode() == render(cfg, True),
          'Public entry incomplete. Run entry close and inspect the service before retrying.')
    print(f"Public entry https://{cfg['public']['hostname']}:{args[1]}/ via {args[2]} on {args[0]}")


def open_public(raw, cfg):
    import entry_firewall as fw
    args = public_args(cfg)
    if SNAPSHOT.exists():
        check(parse(read(SNAPSHOT, True)) == cfg, 'Close the previous entry before applying a changed address')
        show_public(cfg)
        return
    credentials(cfg, True)
    check(read(ETC / 'Caddyfile').decode() == render(cfg, False)
          and running(LAN_UNIT, cfg['private']), 'Check the private entry and approved destination')
    conf = RUN / 'Caddyfile'
    unused(PUBLIC_UNIT)
    unused(conf)
    check(run('systemctl', 'show', PUBLIC_UNIT.name, '-p', 'LoadState', '--value') == 'not-found',
          'A public entry service already exists')
    check(fw.status(*args) == 'absent', 'Unexpected browser entry table. Inspect it first.')
    # Refuse to interfere with any existing listener before installing the guard.
    check(not run('ss', '-Hlnt', f'sport = :{args[1]}'), 'Public port already in use')
    create(SNAPSHOT, raw.decode(), 0o600)
    try:
        fw.ensure_closed(*args)
        create(conf, render(cfg, True))
        create(PUBLIC_UNIT, unit(True))
        start(PUBLIC_UNIT, cfg['public'])
        fw.allow(*args)
        show_public(cfg)
    except BaseException:
        close_public()
        raise


def main():
    parser = argparse.ArgumentParser(prog='./setup entry', description=
        'Optional WAVE-protected Site Manager link. Use /etc/nb-auth/entry.toml on a separate gateway. '
        'Install the private link first. Public access lasts until close or reboot.')
    parser.add_argument('action', choices=('install', 'open', 'close', 'status'))
    action = parser.parse_args().action
    check(os.geteuid() == 0, 'Use sudo ./setup entry ' + action)
    os.umask(0o077)
    RUN.mkdir(mode=0o755, exist_ok=True)
    for directory in ((RUN,) if action == 'close' else (RUN, ETC)):
        info = directory.lstat()
        check(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
              f'Use a protected root-owned directory for {directory}')
    RUN.chmod(0o755)
    with (RUN / 'lock').open('a') as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        if action == 'close':
            close_public()
            return
        raw = read(ETC / 'entry.toml', True)
        cfg = parse(raw)
        if action == 'install':
            install(cfg)
        elif action == 'open':
            open_public(raw, cfg)
        else:
            print('Private entry', private_status(cfg))
            print('Site Manager', cfg['site_manager'])
            if SNAPSHOT.exists():
                active = parse(read(SNAPSHOT, True))
                show_public(active)
                check(active == cfg, 'Configuration changed. Close before reopening.')
            else:
                unused(PUBLIC_UNIT)
                print('Public entry closed')


if __name__ == '__main__':
    try:
        main()
    except subprocess.CalledProcessError as exc:
        sys.exit(f'Entry command failed ({exc.cmd[0]}). Check systemctl status and the journal.')
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        sys.exit(f'Entry command stopped. {exc}')
