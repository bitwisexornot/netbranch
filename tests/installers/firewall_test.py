# firewall_test.py|tests/installers/firewall_test.py|rev 4.0.0
"""Exercise a real IPv4 input hook only in nested disposable QEMU namespaces."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'installers/native'))
import firewall

ME = Path(__file__).resolve()
CFG = dict(role='central', site=0, https_mode='auto', network='100.64.0.0/10',
           dns_enabled=True, dns_site_count=255)
TARGET = '172.16.0.254'
OTHER = '172.16.0.253'
PUBLIC = '203.0.113.2'
SOURCES = ('172.16.0.2', '172.16.254.2', '100.64.2.2', '172.16.255.2', PUBLIC)


def ip(*args):
    subprocess.run(['ip', *args], check=True)


def denied(fn, message):
    try:
        fn()
    except ValueError as exc:
        assert message in str(exc), str(exc)
    else:
        raise AssertionError(message)


def peer():
    print('ready', flush=True)
    assert input() == 'attached'
    ip('link', 'set', 'nbpeer', 'up')
    for source in SOURCES:
        ip('addr', 'add', source + '/32', 'dev', 'nbpeer')
    ip('route', 'add', 'default', 'dev', 'nbpeer')
    print('configured', flush=True)
    for line in sys.stdin:
        src, dst, proto, port = json.loads(line)
        with socket.socket(socket.AF_INET, proto) as sock:
            sock.settimeout(0.75)
            sock.bind((src, 0))
            if proto == socket.SOCK_DGRAM:
                sock.sendto(b'probe', (dst, port))
                print('udp', flush=True)
            else:
                print('yes' if sock.connect_ex((dst, port)) == 0 else 'no', flush=True)


def traffic():
    ip('link', 'set', 'lo', 'up')
    ip('link', 'add', 'nbhost', 'type', 'veth', 'peer', 'name', 'nbpeer')
    ip('link', 'set', 'nbhost', 'up')
    for address in (TARGET, OTHER):
        ip('addr', 'add', address + '/32', 'dev', 'nbhost')
    for source in SOURCES:
        ip('route', 'add', source + '/32', 'dev', 'nbhost')
    with subprocess.Popen(['unshare', '--net', sys.executable, '-IB', ME, '--peer'],
                          text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        assert child.stdout.readline().strip() == 'ready'
        ip('link', 'set', 'nbpeer', 'netns', str(child.pid))
        print('attached', file=child.stdin, flush=True)
        assert child.stdout.readline().strip() == 'configured'

        def probe(src, dst, proto, port, expected):
            with socket.socket(socket.AF_INET, proto) as server:
                server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                server.settimeout(0.75)
                server.bind((dst, port))
                if proto == socket.SOCK_STREAM:
                    server.listen()
                print(json.dumps([src, dst, proto, port]), file=child.stdin, flush=True)
                answer = child.stdout.readline().strip()
                assert answer in ('yes', 'no', 'udp')
                ok = answer == 'yes'
                if answer == 'udp':
                    try:
                        ok = server.recvfrom(16)[0] == b'probe'
                    except TimeoutError:
                        ok = False
                assert ok == expected, (src, dst, proto, port, expected, ok)
        for proto in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            for source in SOURCES:
                probe(source, TARGET, proto, 53, source in SOURCES[:3])
            probe(PUBLIC, OTHER, proto, 53, True)
        for port in (22, 80, 443, 33074, 33090):
            probe(PUBLIC, TARGET, socket.SOCK_STREAM, port, port < 1024)
        probe(PUBLIC, TARGET, socket.SOCK_DGRAM, 3478, True)
        child.stdin.close()
        assert child.wait(timeout=10) == 0
    print('PASS paired veth, routed and overlay DNS, denied outside and reserved range, .253 untouched, SSH and STUN')


def exercise(tmp):
    assert os.geteuid() == 0 and not json.loads(firewall.nft('-j', 'list', 'tables'))['nftables'][1:]
    text = firewall.policy(CFG)
    assert not firewall.policy(dict(role='join'))
    for site in (0, 1):
        for mode in ('auto', 'existing'):
            for dns in (True, False):
                data = firewall.policy(dict(CFG, site=site, https_mode=mode, dns_enabled=dns))
                assert ('80, 443' in data) == (mode == 'auto')
                assert ('dport 53' in data) == dns
                assert '5432' not in data and 'flush' not in data and 'forward' not in data.splitlines()[-1]
                firewall.nft('--check', '-f', '-', batch=data)
    firewall.nft('-f', '-', batch='create table ip external\nadd chain ip external input { type filter hook input priority 1; policy accept; }\n')
    denied(firewall.inventory, 'unsupported firewall owner')
    firewall.nft('delete', 'table', 'ip', 'external')
    firewall.nft('-f', '-', batch='create table ip wave_site_lan { comment "wave-installer-v4"; }\n'
                 'add chain ip wave_site_lan input { type filter hook input priority -11; policy accept; }\n')
    firewall.nft('add','table','ip','netbranch_lease')
    denied(firewall.inventory, 'unrecognized NetBranch firewall table')
    firewall.nft('delete','table','ip','netbranch_lease')
    firewall.nft('-f', '-', batch='create table ip netbranch_lease { comment "netbranch-installer-v4"; }\n'
                 'add chain ip netbranch_lease output { type filter hook output priority -11; policy accept; }\n')
    lease = firewall.nft('-j', '-a', 'list', 'table', 'ip', 'netbranch_lease')
    prior = firewall.nft('-j', '-a', 'list', 'table', 'ip', 'wave_site_lan')
    firewall.check_services(dict(CFG, dns_enabled=False, https_mode='existing'))
    for owner in ('wave-caddy.service', 'waveportald@cli.service'):
        for mode in ('active', 'enabled'):
            def conflicting(*args, **kwargs):
                if args[0] == 'show':
                    return subprocess.CompletedProcess([], 0, 'active' if args[1] == owner and mode == 'active' else 'inactive')
                if args[1] == owner and mode == 'enabled':
                    return subprocess.CompletedProcess([], 0, 'enabled')
                return subprocess.CompletedProcess([], 1, 'disabled')
            with patch.object(firewall, 'systemctl', conflicting):
                denied(lambda: firewall.check_services(CFG), 'preserve WAVE HTTPS owner ' + owner)
    firewall.preflight(text)
    rules, receipt = tmp / 'firewall.nft', tmp / 'active.json'
    rules.write_text(text)
    rules.chmod(0o600)
    firewall.start(rules, receipt)
    first = receipt.read_bytes()
    firewall.start(rules, receipt)
    assert receipt.read_bytes() == first
    traffic()
    firewall.rollback(rules, receipt)
    assert not receipt.exists() and firewall.inventory() is None
    assert lease == firewall.nft('-j', '-a', 'list', 'table', 'ip', 'netbranch_lease')
    assert prior == firewall.nft('-j', '-a', 'list', 'table', 'ip', 'wave_site_lan')
    firewall.start(rules, receipt)
    firewall.nft('add', 'rule', 'ip', firewall.NAME, 'input', 'tcp', 'dport', '12345', 'return')
    denied(lambda: firewall.rollback(rules, receipt), 'firewall changed')
    assert receipt.exists() and firewall.inventory() is not None
    with patch.object(firewall.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, 'active\n')):
        denied(firewall.check_managers, 'ownership')
    print('PASS nft syntax, exclusive owner, WAVE coexistence, replay, scoped rollback, drift refusal')


if __name__ == '__main__':
    if not __debug__ or os.geteuid() or not Path('/run/paired-lab').is_file():
        sys.exit('requires a disposable paired QEMU guest and sudo')
    if sys.argv[1:] == ['--peer']:
        peer()
    elif len(sys.argv) == 3 and sys.argv[1] == '--isolated':
        assert str(os.stat('/proc/self/ns/net').st_ino) != sys.argv[2]
        with tempfile.TemporaryDirectory() as tmp:
            exercise(Path(tmp))
    else:
        subprocess.run(['unshare', '--net', sys.executable, '-IB', ME, '--isolated',
                        str(os.stat('/proc/self/ns/net').st_ino)], check=True)
