# check.py|docs/mesh5/check.py|rev 1.1.0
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

# Revision 04 checks reconcile the recorded criteria without running guests.
observed = json.loads((base / 'results-04.json').read_text())
if observed['field_tests'] or observed['production_ready']:
    raise SystemExit('invalid trial scope')
signers, mobile = observed['signers'], observed['mobile']
if (signers['issuers'] != 2 or signers['epochs'] != [1, 2, 3] or
        len(set(signers['invalid_claims_rejected'])) != 14 or
        signers['accepted_at_age_300s'] or not signers['other_issuer_refetched_after_shutdown']):
    raise SystemExit('inconsistent signer evidence')
audio, positions = mobile['audio'], mobile['position']
if (mobile['simultaneous_devices'] != 2 or mobile['travel_commits'] != 3 or
        mobile['handoff_reopens'] != 6 or mobile['terminal_reopens'] != 1 or
        positions['scheduled'] != 12000 or positions['received'] + positions['lost'] != 12000 or
        positions['unavailable'] != 2460 or positions['duplicates_rejected'] != 2 or
        audio['direct'] != 100000 or audio['fallback'] != 19999 or audio['lost'] != 1 or
        audio['generated_L16_samples_checked'] != (audio['direct'] + audio['fallback']) * 480 or
        audio['reordered'] != 6 or not audio['independent_withdrawal'] or audio['live_SRTP']):
    raise SystemExit('inconsistent synthetic home evidence')
if [r['id'] for r in rows if r['status'] == 'PASS'] != observed['passed']:
    raise SystemExit('catalog and recorded passes differ')

import hashlib
if hashlib.sha256((base / 'inventory-04.json').read_bytes()).hexdigest() != observed['inventory_sha256']:
    raise SystemExit('inventory changed')
station, writer = observed['station'], observed['writer']
if (station['matched_receipts'] != 4 or station['attempts'] != 5 or
        not station['kernel_blocked_while_paused'] or
        station['udp'] != ['A', 'A-down', 'B', 'both-down', 'recovered-A', 'rotated'] or
        [p['serial'] for p in station['phases']] != [1,2,2,2,3,4,4] or
        [p['authorized'] for p in station['phases']] != [True, True, True, False, True, True, False]):
    raise SystemExit('station evidence differs')
if (writer['timeline'] != 2 or writer['readiness_while_fenced'] != 503 or
        not writer['same_service_invocations'] or writer['tls13_application_roles'] != 7 or
        [writer[x] for x in ('operations','delivered','audit')] != [5,5,5]):
    raise SystemExit('store evidence differs')
jobs, desk, login = observed['maintenance'], observed['desktop'], observed['attended']
if (jobs['audit_after_restart'] != 19 or jobs['receipts_after_restart'] != 4 or
        jobs['remaining_site_reservations'] or jobs['signed_installs'] != 2 or
        jobs['activation_checks'] != 6 or jobs['executed_payload']):
    raise SystemExit('maintenance evidence differs')
if (desk['interrupted_write_count'] != 1 or not desk['recovered_by_lookup'] or
        not desk['dns_containment'] or desk['audio_readiness_ports'] != [30001, 30002] or
        login['acknowledged'] != [[1,1],[1,2],[1,3],[2,4]] or not login['withdrawn']):
    raise SystemExit('access evidence differs')

inventory = json.loads((base / 'inventory-04.json').read_text())
if (len(inventory['go_dependencies']) != 25 or
        inventory['binaries']['netbranch-mesh-agent']['debian']['archive_sha256'] != station['agent_sha256'] or
        sum(r['debian']['payload_entries'] for r in inventory['binaries'].values()) != 67 or
        sum(r['debian']['control_entries'] for r in inventory['binaries'].values()) != 10):
    raise SystemExit('package inventory differs')

print('revision 04 evidence reconciled')
