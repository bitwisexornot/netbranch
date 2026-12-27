# report.py|shared/mesh/meshlab/report.py|rev 5.0.0
"""Reconcile a completed direct run. No synthetic missing records."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
from uuid import UUID

def check(ok):
    if not ok:
        raise ValueError('invalid or incomplete kernel fixture evidence')

def reconcile(data):
    lines = [v.strip() for v in data.decode('utf-8', 'replace').splitlines() if v.startswith('DIRECT_')]
    check(len(lines) > 1)
    start = re.fullmatch(r'DIRECT_READY sites=(\d+) time_ms=(\d+)', lines[0])
    end = re.fullmatch(r'DIRECT_PASS sites=(\d+) ordered=(\d+) protocol=(UDP|TCP,UDP) time_ms=(\d+)', lines[-1])
    check(start and end)
    n, begin = map(int, start.groups())
    sites, count, finish = map(int, (end[1], end[2], end[4]))
    check(n == sites and 4 <= n <= 100 and n % 2 == 0 and count == n*(n-1) and finish >= begin)
    check(len(lines) == 2*n+1)
    identifiers = []
    for i, line in enumerate(lines[n:-1]):
        row = re.fullmatch(r'DIRECT_STATION source=site(\d{3}) id=([0-9a-f-]{36}) authenticated_peers=(\d+)', line)
        check(row and int(row[1]) == i and int(row[3]) == n-1)
        ident = UUID(row[2])
        check(ident.version == 4 and str(ident) == row[2] and row[2] not in identifiers)
        identifiers.append(row[2])
    order = list(range(n))
    pairs = set()
    rounds = []
    for i, line in enumerate(lines[1:n]):
        row = re.fullmatch(r'DIRECT_ROUND index=(\d+) ordered=(\d+) elapsed_ms=(\d+)', line)
        check(row and int(row[1]) == i and int(row[2]) == n)
        directed = [[a,b] for a,b in zip(order, reversed(order))]
        for a,b in directed:
            check(a != b and (a,b) not in pairs)
            pairs.add((a,b))
        rounds.append(dict(round=i, duration_ms=int(row[3]), scheduled_paths=directed))
        order[1:] = order[-1:] + order[1:-1]
    check(len(pairs) == count)
    return dict(scope=f'isolated Linux WireGuard direct {end[3]} only', log_sha256=sha256(data).hexdigest(),
                stations=identifiers, ordered=count, begin_ms=begin, finish_ms=finish, rounds=rounds)

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('serial_log', type=Path)
    print(json.dumps(reconcile(parser.parse_args().serial_log.read_bytes()), separators=(',',':')))
