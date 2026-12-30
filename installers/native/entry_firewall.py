# entry_firewall.py|installers/native/entry_firewall.py|rev 1.0.0
"""Own one IPv4 browser-entry filter. The caller serializes service transitions."""
import ipaddress
import json
import re
import subprocess

TABLE = 'nb_auth_entry'
OWNER = 'netbranch-entry-v1'
PRIORITY = -20


def _validate(ip, port, interface):
    if not isinstance(ip, str):
        raise ValueError('expected an IPv4 address')
    address = ipaddress.IPv4Address(ip)
    if (str(address) != ip or ip.startswith('0.') or address.is_loopback or
            address.is_multicast or address.is_reserved):
        raise ValueError('expected a unicast IPv4 destination')
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('expected a TCP port from 1 to 65535')
    if (not isinstance(interface, str) or interface == 'lo' or
            not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}', interface)):
        raise ValueError('invalid entry interface')


def _nft(*args, batch=None):
    try:
        return subprocess.run(['/usr/sbin/nft', *args], input=batch, text=True, capture_output=True,
                              timeout=30, check=True, env={}).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError('cannot inspect or update the browser entry firewall') from exc


def _require(ok):
    if not ok:
        raise ValueError('unrecognized or changed browser entry firewall; preserving existing policy')


def _rows(*selector):
    data = json.loads(_nft('-j', '-a', '-n', 'list', *selector))
    _require(isinstance(data, dict) and isinstance(data.get('nftables'), list))
    rows = data['nftables']
    _require(rows and all(isinstance(row, dict) and len(row) == 1 for row in rows))
    _require(isinstance(rows[0].get('metainfo'), dict))
    return rows[1:]


def _snapshot(ip, port, interface):
    _validate(ip, port, interface)
    # A failed read is never evidence that a table is absent.
    tables = [row.get('table') for row in _rows('tables')]
    _require(all(isinstance(t, dict) and 'family' in t and 'name' in t for t in tables))
    if not any(t['family'] == 'ip' and t['name'] == TABLE for t in tables):
        return 'absent', None

    rows = _rows('table', 'ip', TABLE)
    _require(len(rows) in (3, 4))

    def item(index, kind, expected):
        row = rows[index].get(kind)
        _require(isinstance(row, dict))
        handle = row.get('handle')
        _require(type(handle) is int and handle > 0)
        _require(row == dict(expected, handle=handle))
        return handle

    table = item(0, 'table', dict(family='ip', name=TABLE, comment=OWNER))
    item(1, 'chain', dict(family='ip', table=TABLE, name='input', type='filter',
                          hook='input', prio=PRIORITY, policy='accept'))

    def match(left, right):
        return {'match': {'op': '==', 'left': left, 'right': right}}

    target = [match({'payload': {'protocol': 'ip', 'field': 'daddr'}}, ip),
              match({'payload': {'protocol': 'tcp', 'field': 'dport'}}, port)]
    rule = dict(family='ip', table=TABLE, chain='input')
    item(-1, 'rule', dict(rule, expr=target + [{'drop': None}], comment=interface))
    if len(rows) == 3:
        return 'closed', table
    incoming = match({'meta': {'key': 'iifname'}}, interface)
    item(2, 'rule', dict(rule, expr=[incoming, *target, {'accept': None}]))
    return 'open', table


def status(ip: str, port: int, interface: str) -> str:
    return _snapshot(ip, port, interface)[0]


def _transition(ip, port, interface, desired):
    current, handle = _snapshot(ip, port, interface)
    if desired == 'open' and current != 'closed':
        raise ValueError('opening requires an owned closed entry')
    if desired == 'absent' and current == 'open':
        raise ValueError('close the entry before removing its firewall')
    if current == desired:
        return

    # Target the inspected kernel handle, never delete by a reusable name.
    # Exclusive create and all rules commit together in one nft transaction.
    lines = [] if handle is None else [f'delete table ip handle {handle}']
    if desired != 'absent':
        lines.append(f'create table ip {TABLE} {{ comment "{OWNER}"; }}')
        lines.append(f'add chain ip {TABLE} input {{ type filter hook input priority {PRIORITY}; policy accept; }}')
        target = f'ip daddr {ip} tcp dport {port}'
        if desired == 'open':
            lines.append(f'add rule ip {TABLE} input iifname "{interface}" {target} accept')
        lines.append(f'add rule ip {TABLE} input {target} drop comment "{interface}"')
    _nft('-f', '-', batch='\n'.join(lines) + '\n')
    if status(ip, port, interface) != desired:
        raise RuntimeError('browser entry firewall transition was not confirmed')


def ensure_closed(ip: str, port: int, interface: str) -> None:
    _transition(ip, port, interface, 'closed')


def allow(ip: str, port: int, interface: str) -> None:
    _transition(ip, port, interface, 'open')


def remove(ip: str, port: int, interface: str) -> None:
    _transition(ip, port, interface, 'absent')
