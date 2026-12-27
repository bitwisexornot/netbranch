# check.py|docs/mesh5/check.py|rev 1.3.1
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
if (observed['passed'] != ['Q04', 'Q06', 'Q11', 'Q15', 'Q17', 'Q18', 'Q19', 'Q21', 'Q22', 'Q23']
        or not set(observed['passed']).issubset(r['id'] for r in rows if r['status'] == 'PASS')):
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

# Preserve historical pass sets and bind the current results to the actual
# source inventory and package records. This is an offline evidence check.
current = json.loads((base / 'results-05.json').read_bytes())
latest = json.loads((base / 'results-06.json').read_bytes())
revision = json.loads((base / 'results-07.json').read_bytes())
passed = current['passed']
if (hashlib.sha256((base / 'results-05.json').read_bytes()).hexdigest() !=
        'faf9a2cc8bf0fd6fb5f07be94e188aaefdafd2cd8c787b4d2878406338eb1acb' or
        current['prior_passed'] != observed['passed']
        or current['added'] != sorted(set(passed) - set(observed['passed']))
        or current['unverified'] != [r['id'] for r in rows if r['id'] not in passed]
        or current['field_tests'] or current['production_ready']):
    raise SystemExit('revision 05 verdict mismatch')
# Historical evidence continues to reference its original inputs. Require
# a replacement digest for each revised path and check its new bytes below.
for name, digest in current['artifacts'].items():
    if name == 'management/server/mesh/feed/fixture_snapshot.go':
        if (revision['superseded_05'] != {name: digest} or
                revision['artifacts'].get(name) in (None, digest)):
            raise SystemExit('feed fixture must retain the historical digest')
        continue
    if name in latest['superseded_05']:
        if name not in latest['artifacts']:
            raise SystemExit('invalid historical input ' + name)
        continue
    path = (root / name).resolve(strict=True)
    if path != root / name or not path.is_relative_to(root) or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise SystemExit('revision 05 artifact changed ' + name)
api = current['admission']
if (api['empty_stores'] != 2 or api['foreign_namespaces'] != 2 or api['rejected_variants'] != 5
        or api['applies'] != 2 or api['matching_rows'] != 5 or api['decisions'] != 2
        or api['status_reads'] != 2 or api['current_checks'] != 3 or api['management_floor'] != 11
        or api['stale_rejections'] != 1 or api['time_rejections'] != 2 or api['worker_successes'] < 2
        or not 0 <= api['drain_ms'] <= 7500 or not api['clock_fenced'] or api['operator_release']
        or api['thread_counts'] != dict.fromkeys(['admin-decision', 'feed-admin', 'feed-cli', 'credential-machine'], 9)):
    raise SystemExit('provisioning or native admission evidence differs')
transport = current['transport']
if (transport['requests'] != 16 or transport['starts'] != 1 or transport['records'] != 12
        or transport['survivor_roundtrips'] != 2 or not transport['retired_refused']
        or transport['automatic_site_switch'] or [r['stage'] for r in transport['stages']] != [
            'initial-relay', 'negotiated-direct', 'signal-loss', 'udp-loss-fallback',
            'relay-loss-reconciled', 'direct-restored']):
    raise SystemExit('transport evidence differs')
a, b = ([r[k] for r in transport['stages']] for k in ('relay_a', 'relay_b'))
if (a[0] != a[1] or a[1] != a[2] or a[3] != a[4] or a[4] != a[5]
        or b[:4] != [[0, 0]] * 4 or b[4] != b[5]
        or any(not (0 < a[0][d] < a[3][d] and b[4][d] > 0) for d in range(2))):
    raise SystemExit('relay counters inconsistent with path changes')
inventory = json.loads((base / 'inventory-05.json').read_bytes())
if inventory['format'] != 2:
    raise SystemExit('missing extended inventory')
station = current['station']
cuts = station['cutoffs']
faults = ['lost', 'digest', 'missing-checkpoint', 'peer-withdrawn', 'expired-replacement']
if ([e['fault'] for e in cuts] != faults or min(e['remaining_s'] for e in cuts) <= 0
        or any(e['elapsed_s'] <= 0 for e in cuts)
        or not set(faults + ['ENOSPC', 'expiry', 'revocation']).issubset(station['denied'])
        or station['entries'] != ['A', 'B', 'rotated'] or not station['real_reboot'] or not station['preorigin_nxdomain']
        or station['issuer_agent_joined'] or station['margin_sweep']['expired_at_1s'] != 250
        or station['attempts'] != station['receipts'] + 1):
    raise SystemExit('inconsistent station evidence')
pages = station['pages']
if ([e['committed'] for e in pages[:8]] != [33, 33, 34, 34, 35, 35, 36, 37]
        or [e['exposed'] for e in pages[:8]] != [33, 0, 1, 0, 1, 0, 1, 1]
        or [e['blocked'] for e in pages[:8]] != [False, True, False, True, False, True, False, True]):
    raise SystemExit('snapshot atomicity evidence differs')
sites = current['sites']
if (sites['issuers'] != 2 or sites['profiles'] != 2 or sites['approvals'] != [15, 3]
        or sites['streams'] != 4 or sites['operations'] != 16 or sites['matches'] != 16
        or not sites['after_restart'] or sites['previews'] != [12, 12]
        or sites['refused'] != ['ordinary', 'delegated', 'west-lost', 'stage-frozen', 'east-demoted']
        or sites['retired_reserved_prefixes'] != 2 or len(set(sites['accepted'])) != 15
        or not {'east-on-a','east-on-b','west-on-a','west-on-b','east-survives','stage-retired'}.issubset(sites['accepted'])):
    raise SystemExit('inconsistent issuer or lifecycle evidence')
rotation = current['rotation']
if (rotation['issuer_substitutions_refused'] != 5 or not rotation['rollback_preserved_predecessor']
        or not rotation['unbound_refused'] or not rotation['old_refused']
        or rotation['writer_denials'] != 14 or rotation['history'] != 2 or rotation['operations'] != 4
        or rotation['outbox'] != 4 or rotation['active_grants'] != 1 or rotation['receipt_recoveries'] != 1
        or rotation['paired_session'] or not 0 <= api['repeat_drain_ms'] <= 7500 or api['repeat_matching_rows'] != 5):
    raise SystemExit('incomplete credential rotation or repeated bootstrap evidence')
if (len(inventory['go_dependencies']) != 25 or len(inventory['debian_native']['elf_libraries']) != 5
        or sum(r['debian']['payload_entries'] for r in inventory['binaries'].values()) != 178
        or sum(r['debian']['control_entries'] for r in inventory['binaries'].values()) != 10):
    raise SystemExit('incomplete Debian inventory')
for role, size in [('netbranch-mesh', 18), ('netbranch-mesh-agent', 26)]:
    comparison = inventory['binaries'][role]['debian']['source_notice_comparison']
    if (comparison['module_files'] != size or len(set(comparison['exact_copies_in_package_docs'])) != size
            or len(comparison['index_sha256']) != 64):
        raise SystemExit('module notices differ for ' + role)
print('revision 05 evidence reconciled')


passed = latest['passed']
opens = [r['id'] for r in rows if r['id'] not in passed]
if (hashlib.sha256((base / 'results-06.json').read_bytes()).hexdigest() !=
        'f3b4ec057e3eb0633d49df78c7af56d7f43605f50cf2aa333d1f7febcf80a1d8'):
    raise SystemExit('revision 06 record changed')
if (latest['prior_passed'] != current['passed'] or latest['passed'] != passed
        or not set(current['passed']).issubset(passed)
        or latest['added'] != sorted(set(passed) - set(current['passed']))
        or latest['unverified'] != opens or len(passed) + len(opens) != 24
        or latest['production_ready'] or latest['field_tests']):
    raise SystemExit('revision 06 verdict mismatch')
if not set(latest['superseded_05']).issubset(current['artifacts']):
    raise SystemExit('unknown historical input')
required = {'docs/mesh5/' + n for n in ('acceptance.json', 'contract.json', 'inputs.json',
                                        'continuation-06.md', 'check.py')}
if not required.issubset(latest['artifacts']):
    raise SystemExit('incomplete revision 06 inventory')
superseded = {name: digest for name, digest in latest['artifacts'].items()
              if name in revision['artifacts']}
if (revision['superseded_06'] != superseded or
        any(revision['artifacts'][k] == v for k, v in superseded.items())):
    raise SystemExit('unexpected replacement of revision 06 inputs')
for name, digest in (latest['artifacts'] | revision['artifacts']).items():
    path = (root / name).resolve(strict=True)
    if (path != root / name or not path.is_relative_to(root) or not path.is_file()
            or hashlib.sha256(path.read_bytes()).hexdigest() != digest):
        raise SystemExit('reviewed artifact changed ' + name)
checks = root / 'tests/integration/native'
packages = json.loads((checks / 'observed-06-resolver.json').read_bytes())
resolver = json.loads((checks / 'surfaces-06-resolver.json').read_bytes())
if (not packages['independent_outputs_compared'] or len(packages['packages']) != 6
        or packages['sources_sha256'] != resolver['source_manifests_sha256']['rebuild']
        or set(packages['packages']) != set(resolver['package_sha256'])
        or any(resolver['package_sha256'][key]['both_rebuilds'] != info['deb_sha256']
               for key, info in packages['packages'].items())):
    raise SystemExit('NetBranch package comparison changed')
for name, change in resolver['source_changes_from_previous'].items():
    if latest['artifacts'].get(name) != change['after']:
        raise SystemExit('resolver source no longer matches the recorded comparison')
generated = json.loads((checks / 'generators-06.json').read_bytes())
for name, value in generated['files_sha256'].items():
    if (Path(name).name != name or
            hashlib.sha256((root / 'shared/management/proto' / name).read_bytes()).hexdigest() != value):
        raise SystemExit('generator input or output differs ' + name)
if (len(generated['files_sha256']) != 7 or not all(t.startswith('PASS.')
        for t in generated['observations'].values())):
    raise SystemExit('incomplete generation check')
retained = json.loads((checks / 'contracts-06.json').read_bytes())
if 'Q01' in passed and any(r['status'] != 'PASS' for r in retained['families'].values()):
    raise SystemExit('unverified generation prevents build qualification')


def retained_input(name, digest):
    path = (root / name).resolve(strict=True)
    if (not path.is_relative_to(root) or path != root / name
            or hashlib.sha256(path.read_bytes()).hexdigest() != digest):
        raise SystemExit('changed binding input or output ' + name)


print('revision 06 evidence reconciled', len(passed), 'passed', len(opens), 'open')

ids = [r['id'] for r in rows]
if (revision['revision'] != 7 or revision['scope'] != data['acceptance_scope']
        or revision['prior_passed'] != passed or revision['added'] != opens
        or revision['passed'] != ids or revision['unverified'] != []
        or revision['production_ready'] is not False or revision['field_tests'] is not False
        or data['release_ready'] is not True
        or any(r['status'] != 'PASS' or ('results-07.json' in r['evidence']) != (r['id'] in opens)
               for r in rows)):
    raise SystemExit('revision 07 isolated verdict mismatch')
required = {'docs/mesh5/' + name for name in ('check.py', 'README.md', 'acceptance.json',
                                              'inputs.json', 'contract.json')}
required.add('management/server/mesh/feed/fixture_snapshot.go')
required.update('tests/integration/native/' + name for name in (
    'contracts-07.json', 'contract-pins-07.json', 'contract-suppliers-07.json',
    'contracts.py', 'contracts_test.py', 'prepare-contracts.py', 'README.md',
    'observed-07.json', 'sources-07.sha256', 'surfaces.py'))
if set(revision['artifacts']) != required:
    raise SystemExit('incomplete revision 07 inventory')
rebuilt = json.loads((checks / 'observed-07.json').read_bytes())
manifest = checks / 'sources-07.sha256'
manifest_rows = [line.split('  ', 1) for line in manifest.read_text().splitlines()]
if (rebuilt['independent_outputs_compared'] is not True
        or rebuilt['sources_sha256'] != hashlib.sha256(manifest.read_bytes()).hexdigest()
        or rebuilt['source_files'] != len(manifest_rows) or len(manifest_rows) != 176
        or len(set(path for _, path in manifest_rows)) != len(manifest_rows)
        or rebuilt['modules_sha256'] != packages['modules_sha256']
        or rebuilt['packages'].keys() != packages['packages'].keys()
        or rebuilt['packages']['netbranch-request'] != packages['packages']['netbranch-request']
        or any(v['distribution_notices'] != packages['packages'][k]['distribution_notices']
               for k, v in rebuilt['packages'].items())):
    raise SystemExit('native rebuild inventory differs')
for digest, name in manifest_rows:
    retained_input(name, digest)
proof = json.loads((checks / 'contracts-07.json').read_bytes())
pins = json.loads((checks / 'contract-pins-07.json').read_bytes())
suppliers = json.loads((checks / 'contract-suppliers-07.json').read_bytes())
tools = proof['tools']
versions = {'bin/protoc': 'libprotoc 33.1', 'bin/oapi-codegen': 'v2.7.1',
            'bin/protoc-gen-go': 'v1.36.6', 'bin/protoc-gen-go-grpc': 'v1.6.1',
            'bin/protoc-gen-grpc-gateway': 'v2.26.3'}
if (proof['go'] != 'go version go1.26.12 linux/amd64' or proof['generation_requested'] is not True
        or set(tools) != set(retained['tools']) or set(proof['families']) != set(retained['families'])
        or proof['spec_only_sha256'] != retained['spec_only_sha256']
        or any(t['digest_approved'] is not True for t in tools.values())
        or any(tools[k]['observed'] != v or tools[k]['required'] != v for k, v in versions.items())
        or set(proof['modules']) != set(retained['modules'])
        or any(not (v['metadata_present'] and v['archive_present'])
               or v['version'] != retained['modules'][k]['version'] for k, v in proof['modules'].items())):
    raise SystemExit('generator profile differs')
compiler = suppliers['protoc']
linked = {'bin/protoc': compiler['executable_sha256'], **compiler['imported_sources_sha256']}
modules = set(suppliers['alpha_generator_modules'])
for name, entry in suppliers['go_tools']['binaries'].items():
    linked['bin/' + name] = entry['sha256']
    modules.update([entry['main'], *entry['dependencies']])
if (modules != set(suppliers['modules']) or len(modules) != 37
        or len(suppliers['alpha_generator_modules']) != 8
        or any(name + '@' + v['version'] not in modules for name, v in proof['modules'].items())
        or linked != {name: t['sha256'] for name, t in tools.items()}):
    raise SystemExit('generator supplier inventory differs')
for name, digest in proof['spec_only_sha256'].items():
    retained_input(name, digest)
# The only revised output is the reviewed gofmt alignment of three enum blocks.
expected_pins = dict(linked)
for family, old in retained['families'].items():
    item = proof['families'][family]
    expected = dict(old['outputs_sha256'])
    if family == 'shared/management/http/api':
        expected['types.gen.go'] = '0564c8010988018d07b4da142bb7ef682a9292d040c614d896333b4daaed290f'
    if (item['status'] != 'PASS' or item['blocked'] or item['inputs_sha256'] != old['inputs_sha256']
            or item['outputs_sha256'] != expected or item['runs_sha256'] != [expected, expected]):
        raise SystemExit('incomplete double regeneration ' + family)
    for name, digest in (item['inputs_sha256'] | {family + '/' + k: v for k, v in expected.items()}).items():
        retained_input(name, digest)
        expected_pins[name] = digest
if expected_pins != pins:
    raise SystemExit('generator pins differ from reviewed files')
print('revision 07 reconciled, 24/24 isolated checks passed, six binding outputs reproduced twice')
