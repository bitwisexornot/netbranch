# check.py|docs/mesh5/check.py|rev 1.0.0
import json
from pathlib import Path

base = Path(__file__).resolve().parent
root = base.parent.parent
data = json.loads((base / 'acceptance.json').read_text())
rows = data['gates']
if [r['id'] for r in rows] != [f'Q{i:02}' for i in range(1, 25)]:
    raise SystemExit('gate sequence')
if {n for r in rows for n in r['requirements']} != {f'R{i:02}' for i in range(1, 19)}:
    raise SystemExit('requirement coverage')
for row in rows:
    if row['status'] not in {'PASS', 'FAIL', 'NOT_RUN', 'UNVERIFIED'}:
        raise SystemExit('invalid status')
    if row['status'] == 'PASS' and not row['evidence']:
        raise SystemExit('missing evidence')
peer = (root / 'shared/auth/jwt/peer.go').read_text()
for token in ('base64.StdEncoding.Strict()', 'len(raw) != 32', 'sha256.Sum256', 'ErrToken'):
    if token not in peer:
        raise SystemExit('inspect peer key validation before changing the network grant')
print('source check passed, 24 gates mapped to 18 requirements')


# A case with partial evidence still needs a specific reason to remain open.
for row in rows:
    if not row.get('mandatory') or (row['status'] != 'PASS' and not row.get('blocker')):
        raise SystemExit('missing acceptance condition ' + row['id'])
    for name in row['evidence']:
        file = (base / name).resolve(strict=True)
        if not file.is_file() or not file.is_relative_to(base):
            raise SystemExit('nonlocal case evidence ' + row['id'])
    if row['status'] == 'UNVERIFIED' and not (row['observed'] and row['evidence']):
        raise SystemExit('missing partial observation ' + row['id'])
if data['release_ready'] != all(row['status'] == 'PASS' for row in rows):
    raise SystemExit('incorrect release readiness')

from subprocess import check_output
import sys
vectors = root / 'management/server/mesh/exchange/vectors_test.go'
if 'const vectorsDigest = "' + data['exchange_vectors_sha256'] + '"' not in vectors.read_text():
    raise SystemExit('paired Exchange conformance digest changed')
for mode in ('udp', 'tcp-udp'):
    stem = base / 'evidence' / ('direct-' + mode)
    result = check_output([sys.executable, str(root / 'shared/mesh/meshlab/report.py'),
                           str(stem.with_suffix('.txt'))])
    if result != stem.with_suffix('.json').read_bytes() or json.loads(result)['ordered'] != 9900:
        raise SystemExit('incomplete or inconsistent directed paths')
print('integrated verdicts and referenced evidence checked')

if (data.get('acceptance_scope') != 'isolated-engineering' or
        data.get('field_tests_required') is not False or data.get('long_workloads') != 'synthetic'):
    raise SystemExit('expected isolated engineering scope')
for row in rows:
    if row.get('method') not in ('host','guest','database','synthetic') or not row.get('criterion'):
        raise SystemExit('missing lab method or criterion ' + row['id'])
    if row['id'] in ('Q21','Q22','Q23') and row['method'] != 'synthetic':
        raise SystemExit('long workloads must use the synthetic model')
    if row['status'] == 'PASS' and (row['blocker'] or not row['observed']):
        raise SystemExit('ambiguous verdict ' + row['id'])
print('verified isolated scope and synthetic workload classification')

# Revision 03 checks use previously captured records. Do not run the workloads.
model = json.loads((base / 'evidence/model-03.json').read_text())
if {case['sites'] for case in model['results']} != {100,101} or len(model['results']) != 2:
    raise SystemExit('missing capacity case')
if set(model['controls']) != {'missing_reverse','duplicate','wrong_dns','invalid_limits',
                             'overlapping_interval','unfenced_promotion'}:
    raise SystemExit('missing synthetic control')
for result in model['results']:
    n = result['sites']
    retry = result['retry']
    want = {k: n*(n-1) for k in ('direct','forced-fallback','post-failover')}
    if (result['ordered_each_protocol'] != want or result['restored'] != n or
            result['measured_window_polls'] != n*1800 or result['virtual_burst_slots'] != n*22 or
            result['old_owner_refusals'] != 2 or not 5000 <= retry['min_gap_ms'] <= retry['max_gap_ms'] <= 10000
            or retry['after_return_ms'][-1] > 10000):
        raise SystemExit('incomplete virtual workload')

for mode in ('coordinator','installed'):
    if mode == 'installed' and rows[10]['status'] != 'PASS':
        continue
    stem = base / 'evidence' / ('cutover-' + mode)
    result = check_output([sys.executable, '-IB', str(root / 'shared/mesh/meshlab/cutover_report.py'),
                           mode, str(stem.with_suffix('.txt'))])
    if result != stem.with_suffix('.json').read_bytes():
        raise SystemExit('cutover record mismatch')
    if mode == 'installed':
        observation = json.loads((base / 'evidence/switch-03.json').read_text())
        if (observation['network'] != json.loads(result) or set(observation['selection_us']) != {'A','B'}
                or observation['operations'] != 5 or observation['matching_audit_rows'] != 5):
            raise SystemExit('incomplete installed switchover')
print('revision 03 evidence reconciled')
