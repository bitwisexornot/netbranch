# firewall.py|installers/native/firewall.py|rev 4.0.0
"""Own only the NetBranch central IPv4 input table on Ubuntu 26.04."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys

NAME = 'netbranch_site'
OWNER = 'netbranch-installer-v4'
TABLE = ('ip', NAME)
LEASE = ('ip', 'netbranch_lease')
WAVE = {('ip', 'wave_site_lan'), ('ip', 'wave_site_edge')}
SERVICE = 'netbranch-firewall.service'
RULES = Path('/etc/netbranch/firewall.nft')
HELPER = Path('/usr/local/libexec/netbranch/netbranch-firewall.py')
STATE = Path('/run/netbranch-firewall/active.json')
UNITS = Path('/usr/local/lib/systemd/system')
DROPIN = '95-netbranch-firewall.conf'
BACKENDS = (33073, 33074, 33075, 33080, 33090, 33091, 33092)
UNIT = """# netbranch-firewall.service|/usr/local/lib/systemd/system/netbranch-firewall.service|rev 4.0.0
[Unit]
Description=NetBranch central IPv4 service policy
After=local-fs.target nftables.service ufw.service firewalld.service

[Service]
Type=oneshot
RemainAfterExit=yes
RuntimeDirectory=netbranch-firewall
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
ExecStart=/usr/bin/python3 -IB /usr/local/libexec/netbranch/netbranch-firewall.py start
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK
UMask=0077

[Install]
WantedBy=multi-user.target
"""
ORDER = """# 95-netbranch-firewall.conf|systemd service dependency|rev 4.0.0
[Unit]
Requires=netbranch-firewall.service
After=netbranch-firewall.service
"""


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def policy(cfg):
    if cfg['role'] == 'join':
        return ''
    require(cfg['role'] == 'central' and cfg['https_mode'] in ('auto', 'existing'),
            'unsupported central firewall profile')
    lines = ['# firewall.nft|/etc/netbranch/firewall.nft|rev 4.0.0',
             '# Atomic create. Other ports, forwarding and the SSH policy stay with the host.',
             f'create table ip {NAME} {{ comment "{OWNER}"; }}',
             f'add chain ip {NAME} input {{ type filter hook input priority -10; policy accept; }}']
    def rule(expr):
        lines.append(f'add rule ip {NAME} input ' + expr)
    rule('iifname "lo" return')
    rule('ct state established,related return')
    rule('tcp dport { ' + ', '.join(map(str, BACKENDS)) + ' } drop comment "Loopback backends only"')
    if cfg['https_mode'] == 'auto':
        rule('tcp dport { 80, 443 } accept comment "Caddy HTTP-01 and HTTPS"')
    rule('udp dport 3478 accept comment "Relay STUN"')
    if cfg['dns_enabled']:
        site, count = cfg['site'], cfg['dns_site_count']
        require(type(site) is int and site in (0, 1) and type(count) is int and 2 <= count <= 255
                and cfg['network'] == '100.64.0.0/10', 'invalid central DNS firewall scope')
        destination = f'172.16.{site}.254'
        sources = f'172.16.0.0-172.16.{count-1}.255, 100.64.0.0/10'
        for proto in ('tcp', 'udp'):
            match = f'ip daddr {destination} {proto} dport 53'
            rule(f'{match} ip saddr {{ {sources} }} accept comment "Sites and overlay"')
            rule(f'{match} drop comment "Private authority only"')
    return '\n'.join(lines) + '\n'


def dependencies(cfg):
    if cfg['role'] == 'join':
        return []
    services = ['netbranch-mesh', 'netbranch-signal', 'netbranch-relay']
    if cfg['dns_enabled']:
        services.append('pdns')
    if cfg['https_mode'] == 'auto':
        services.append('netbranch-caddy')
    return [s + '.service' for s in services]


def stage(root, cfg, write):
    if cfg['role'] != 'central':
        return
    write(root / RULES.relative_to('/'), policy(cfg), 0o600)
    write(root / HELPER.relative_to('/'), Path(__file__).read_bytes(), 0o644)
    units = root / UNITS.relative_to('/')
    write(units / SERVICE, UNIT, 0o644)
    for service in dependencies(cfg):
        write(units / (service + '.d') / DROPIN, ORDER, 0o644)


def nft(*arguments, batch=None):
    return subprocess.run(['/usr/sbin/nft', *arguments], text=True, input=batch, capture_output=True,
                          timeout=30, check=True).stdout


def check_managers():
    """Ubuntu enables the ufw boot unit even when its policy is disabled."""
    for service in ('ufw', 'nftables', 'firewalld', 'wavefirewalld', 'netfilter-persistent'):
        if service == 'ufw':
            config = Path('/etc/ufw/ufw.conf')
            if config.exists() and re.findall(r'^\s*ENABLED\s*=\s*(\S+)', config.read_text(), re.M) == ['no']:
                continue
        for verb in ('is-active', 'is-enabled'):
            result = subprocess.run(['systemctl', verb, service + '.service'], capture_output=True,
                                    text=True, timeout=20)
            status = result.stdout.strip()
            if verb == 'is-active':
                require(status in ('inactive', 'failed', 'unknown') and result.returncode != 0,
                        f'cannot take ownership alongside {service}.service ({status or "unknown state"})')
            else:
                require(status in ('disabled', 'static', 'masked', 'masked-runtime', 'not-found', 'indirect')
                        or (result.returncode == 4 and not status),
                        f'unsupported boot firewall owner {service}.service ({status or "unknown state"})')
    legacy = Path('/proc/net/ip_tables_names')
    if legacy.exists() and legacy.read_text().strip():
        require(shutil.which('iptables-legacy-save'), 'cannot verify legacy IPv4 policy')
        text = subprocess.check_output(['iptables-legacy-save'], text=True, timeout=10)
        require(not re.search(r'^(-A |:\S+ (?:DROP|REJECT) )', text, re.M),
                'legacy iptables owns the host firewall')


def inventory():
    entries = json.loads(nft('-j', '-a', 'list', 'ruleset'))['nftables']
    tables = {(entry['table']['family'], entry['table']['name']): entry['table'] for entry in entries
              if 'table' in entry}
    for key in WAVE & tables.keys():
        require(tables[key].get('comment') == 'wave-installer-v4', 'unrecognized WAVE firewall table')
    for key in {TABLE, LEASE} & tables.keys():
        require(tables[key].get('comment') == OWNER, 'unrecognized NetBranch firewall table')
    for entry in entries:
        chain = entry.get('chain', {})
        if 'hook' not in chain or chain['family'] not in ('ip', 'inet', 'bridge', 'netdev'):
            continue
        key = (chain['family'], chain['table'])
        require(key in {TABLE, LEASE} or key in WAVE, f'unsupported firewall owner {key[0]} {key[1]}')
    return tables.get(TABLE)


def preflight(text):
    check_managers()
    require(inventory() is None, 'existing NetBranch firewall, inspect its owner before installation')
    nft('--check', '-f', '-', batch=text)


def fingerprint(table):
    require(table and table.get('comment') == OWNER and type(table['handle']) is int, 'foreign firewall')
    data = json.loads(nft('-j', '-a', 'list', 'table', *TABLE))['nftables']
    current = next(item['table'] for item in data if 'table' in item)
    require(current == table, 'firewall changed during inspection')
    return dict(handle=table['handle'], sha256=hashlib.sha256(json.dumps(
        [entry for entry in data if 'metainfo' not in entry], sort_keys=True).encode()).hexdigest())


def owned(path):
    info = path.lstat()
    require(path == path.resolve(strict=True) and stat.S_ISREG(info.st_mode) and info.st_uid == 0
            and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600, f'unsafe file {path}')
    return path.read_text()


def start(rules=RULES, state=STATE):
    text = owned(rules)
    digest = hashlib.sha256(text.encode()).hexdigest()
    check_managers()
    table = inventory()
    if table:
        require(json.loads(owned(state)) == dict(fingerprint(table), policy=digest),
                'existing firewall does not match the boot receipt')
        return
    require(not os.path.lexists(state), 'stale boot receipt, inspect firewall state')
    nft('--check', '-f', '-', batch=text)
    # The exclusive table creation and all the rules form one kernel transaction.
    with state.open('x') as out:
        os.fchmod(out.fileno(), 0o600)
        try:
            nft('-f', '-', batch=text)
        except BaseException:
            state.unlink()
            raise
        json.dump(dict(fingerprint(inventory()), policy=digest), out)
        out.flush()
        os.fsync(out.fileno())


def rollback(rules=RULES, state=STATE):
    # Call only after the managed services have stopped. A replacement table
    # with the same name must never be detached by a failed old installation.
    if not os.path.lexists(state):
        return
    table = inventory()
    expected = dict(fingerprint(table), policy=hashlib.sha256(owned(rules).encode()).hexdigest())
    require(expected == json.loads(owned(state)), 'firewall changed, manual reconciliation required')
    nft('delete', 'table', 'ip', 'handle', str(table['handle']))
    state.unlink()


def systemctl(*args, check=True):
    return subprocess.run(['systemctl', *args], text=True, capture_output=True, timeout=120, check=check)


def check_services(cfg):
    # No existing service may be stopped by a new installation's rollback.
    require(not os.path.lexists(STATE), 'existing NetBranch firewall receipt')
    if cfg['https_mode'] == 'auto':
        for name in ('wave-caddy.service', 'waveportald@cli.service'):
            active = systemctl('show', name, '--value', '-p', 'ActiveState', check=False)
            boot = systemctl('is-enabled', name, check=False)
            require(active.stdout.strip() == 'inactive' and boot.returncode != 0 and
                    boot.stdout.strip() in ('disabled', 'masked', 'masked-runtime', 'not-found', ''),
                    f'preserve WAVE HTTPS owner {name}')
    for name in [SERVICE, *dependencies(cfg)]:
        current = systemctl('show', name, '--value', '-p', 'ActiveState', check=False)
        require(current.stdout.strip() == 'inactive', f'preserve existing service {name}')
        status = systemctl('is-enabled', name, check=False)
        require(status.returncode != 0 and status.stdout.strip() in ('disabled', 'not-found', ''),
                f'preserve existing boot owner {name}')
        if name != 'pdns.service':
            data = systemctl('show', name, '--value', '-p', 'LoadState', check=False)
            require(data.stdout.strip() == 'not-found', f'preserve existing unit {name}')
    # Never install port-specific restrictions over SSH or another listener.
    endpoints = [('0.0.0.0', p, socket.SOCK_STREAM) for p in BACKENDS]
    endpoints.append(('0.0.0.0', 3478, socket.SOCK_DGRAM))
    if cfg['https_mode'] == 'auto':
        endpoints.extend(('0.0.0.0', p, socket.SOCK_STREAM) for p in (80, 443))
    if cfg['dns_enabled']:
        endpoints.extend((f"172.16.{cfg['site']}.254", 53, kind)
                         for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM))
    for addr, port, kind in endpoints:
        with socket.socket(socket.AF_INET, kind) as sock:
            try:
                sock.bind((addr, port))
            except OSError as exc:
                raise ValueError(f'IPv4 endpoint {addr}:{port} unavailable, preserve existing listeners') from exc


def healthy():
    try:
        if systemctl('is-active', '--quiet', SERVICE, check=False).returncode:
            return False
        expected = dict(fingerprint(inventory()), policy=hashlib.sha256(owned(RULES).encode()).hexdigest())
        return json.loads(owned(STATE)) == expected
    except (KeyError, ValueError, OSError, subprocess.SubprocessError):
        return False


def activate(cfg, start_services):
    """Dependency drop-ins keep all managed units behind the policy at boot."""
    systemctl('daemon-reload')
    try:
        systemctl('enable', '--now', SERVICE)
        require(healthy(), 'IPv4 firewall verification failed')
        start_services()
        require(healthy(), 'IPv4 firewall changed during service startup')
    except BaseException:
        # The preflight requires inactive, disabled units. A missing unit
        # may never have been installed if package setup failed.
        for name in reversed(dependencies(cfg)):
            if systemctl('show', name, '--value', '-p', 'LoadState', check=False).stdout.strip() == 'not-found':
                continue
            systemctl('stop', name)
            systemctl('disable', name)
        systemctl('disable', '--now', SERVICE)
        rollback()
        raise


if __name__ == '__main__':
    if os.geteuid() != 0 or sys.argv[1:] != ['start']:
        sys.exit('Use the installed netbranch-firewall.service')
    try:
        start()
    except (KeyError, ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f'NetBranch firewall inactive: {error}')
