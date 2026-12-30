# migration_test.py|tests/installers/migration_test.py|rev 1.0.0
"""Exercise the v5 migration boundary in a disposable Ubuntu guest, offline.

Run as root with --native for C++ dispatch. All fixtures live in a private
directory. No existing profile, live DNS database or enrollment is touched.
"""
import argparse
import base64
import copy
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch
import uuid

NATIVE = Path(__file__).resolve().parents[2] / 'installers/native'
sys.path.insert(0, str(NATIVE))
import dns
import migration
import source

COMMAND = [sys.executable, '-IB', str(NATIVE / 'migration.py')]
if '--native' in sys.argv:
    sys.argv.remove('--native')
    COMMAND = [str(NATIVE / 'netbranch-install/netbranch-install'), 'migrate']


def uid():
    return str(uuid.uuid4())


def fixture_toml(values):
    """Encode only fixture scalars, arrays and inline tables."""
    def value(v):
        if isinstance(v, list):
            return '[' + ', '.join(map(value, v)) + ']'
        if isinstance(v, dict):
            return '{' + ', '.join(f'{k} = {value(x)}' for k, x in v.items()) + '}'
        return json.dumps(v)
    return ''.join(f'{k} = {value(v)}\n' for k, v in values.items())


def private(path, body):
    path.write_text(body)
    path.chmod(0o600)


@unittest.skipUnless(os.geteuid() == 0, 'use root on the disposable Ubuntu guest')
class LegacyMigration(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='nb-migration-', dir='/root')
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.config = self.base / 'legacy.toml'
        self.profile = self.base / 'machine-client.toml'
        self.review = self.base / 'review.json'
        self.output = self.base / 'approved'
        self.site = uid()
        # These fields are the existing client/internal/meshagent/profile_linux.go
        # profile, not an installer recipe. No proof file or running agent exists.
        self.legacy = dict(contract='netbranch-5.0', schema_version=5, role='machine-client',
                           location_label='Cedar', network_id=uid(), cluster_id=uid(),
                           authority_id=uid(), site_id=self.site, ha=False,
                           origins=['https://old.lab.example'], ca_file='/etc/legacy/ca.pem',
                           management_key=base64.b64encode(secrets.token_bytes(32)).decode(),
                           interface='nb-old', mtu=1380, gateway_port=51820,
                           attempt_ms=2000, refresh_ms=4000, revision=5, credential_id=uid(), subject=uid())
        self.inventory = dict(
            schema=1, profile=str(self.profile), coordinator='https://connect.lab.example',
            sites=[dict(id=self.site, number=204, label='cedar', interface='enp2s0')],
            allocations=[dict(site=self.site, label='waveauthserver', address='172.16.204.4', approved=True),
                         dict(site=self.site, label='postgresql', address='172.16.204.252', approved=True),
                         dict(site=self.site, label='unused', address='172.16.204.27', approved=False)],
            routes=[dict(site=self.site, prefix='172.16.204.0/24')],
            rules=[dict(id=uid(), action='allow'), dict(id=uid(), action='deny')],
            principals=[dict(id=uid(), site=self.site, kind='machine', revoked=False),
                        dict(id=uid(), site=self.site, kind='human', revoked=True)])
        private(self.profile, fixture_toml(self.legacy))
        private(self.config, fixture_toml(self.inventory))

    def no_legacy_material(self, body):
        for key in ('credential_id', 'subject', 'management_key', 'ca_file'):
            self.assertFalse(self.legacy[key] in body, 'legacy identity data escaped the inventory')
        self.assertFalse(any(s in body for s in ('WAV1.', 'NBI1.', 'BEGIN PRIVATE KEY')),
                         'enrollment material must come from a fresh commissioning')

    def cli(self, *flags, success=True):
        result = subprocess.run([*COMMAND, *flags, '--config', self.config,
                                 '--json', '--non-interactive'], stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=90)
        self.no_legacy_material(result.stdout + result.stderr)
        self.assertNotIn('Traceback', result.stderr)
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)
        self.assertGreater(result.returncode, 0)
        self.assertFalse(self.output.exists())

    def plan(self):
        migration.migrate(self.config, self.review)
        return json.loads(self.review.read_text())

    def authorize(self, document):
        private(self.review, json.dumps({**document, 'approved': True}, indent=2) + '\n')

    def refused(self):
        with self.assertRaises((OSError, ValueError)):
            migration.migrate(self.config, self.output, self.review)
        self.assertFalse(self.output.exists())

    def test_cli_stages_private_recipes_without_activating_or_importing_grants(self):
        inputs = {p: p.read_bytes() for p in (self.profile, self.config)}
        self.profile.chmod(0o400)
        response = self.cli('--plan', '--output', self.review)
        self.assertEqual(response['state'], 'planned')
        self.assertEqual(response['conflicts'], 0)
        self.assertEqual(stat.S_IMODE(self.review.stat().st_mode), 0o600)
        plan = json.loads(self.review.read_text())
        self.assertIs(plan['approved'], False)
        self.assertEqual(plan['conflicts'], [])
        for k in ('role', 'site_id', 'network_id', 'contract', 'schema_version'):
            self.assertEqual(plan['profile'][k], self.legacy[k])
        for key in ('sites', 'allocations', 'routes', 'rules', 'principals'):
            self.assertEqual(len(plan['mapping'][key]), len(self.inventory[key]))
        self.assertFalse(plan['target']['all_to_all'])
        self.assertEqual([row['disposition'] for row in plan['mapping']['rules']],
                         ['manual-policy-review', 'manual-policy-review'])
        self.assertEqual([row['action'] for row in plan['mapping']['allocations']],
                         ['preserve', 'preserve', 'exclude'])
        self.assertEqual(plan['mapping']['routes'][0]['action'], 'new-site-invitation')
        actions = {row['id']: row['action'] for row in plan['mapping']['principals']}
        for p in self.inventory['principals']:
            self.assertEqual(actions[p['id']], 'retired' if p['revoked'] else 'reenroll')
        self.no_legacy_material(self.review.read_text())
        self.assertFalse(self.output.exists())
        self.cli('--apply', '--review', self.review, '--output', self.output, success=False)
        self.authorize(plan)
        result = self.cli('--apply', '--review', self.review, '--output', self.output)
        self.assertEqual(result['state'], 'staged')
        self.assertEqual(json.loads((self.output / 'migration.json').read_text()),
                         json.loads(self.review.read_text()))
        central = tomllib.loads((self.output / 'central.toml').read_text())
        self.assertEqual(central['role'], 'central')
        self.assertEqual(central['public_url'], self.inventory['coordinator'])
        self.assertEqual(central['network'], '100.64.0.0/10')
        self.assertFalse(central['all_to_all'])
        desktop = tomllib.loads((self.output / 'workstation.toml').read_text())
        self.assertEqual(desktop, dict(schema=1, role='join', coordinator=self.inventory['coordinator']))
        server = tomllib.loads((self.output / 'server.toml').read_text())
        self.assertEqual(server, dict(desktop, invitation_file='/root/build.invite'))
        branch = self.output / 'sites/204'
        gateway = tomllib.loads((branch / 'gateway.toml').read_text())
        self.assertEqual(gateway['gateway_site'], 204)
        self.assertEqual(gateway['coordinator'], self.inventory['coordinator'])
        self.assertEqual(gateway, dict(server, gateway_site=204))
        hosts = dns.read_hosts(branch / 'hosts.json')
        self.assertEqual(hosts, {'site': 204, 'hosts': {
            'waveauthserver': '172.16.204.4', 'postgresql': '172.16.204.252',
            'resolver': '172.16.204.253', 'gateway': '172.16.204.254'}})
        for path in [self.output, *self.output.rglob('*')]:
            self.assertFalse(path.is_symlink())
            self.assertEqual(path.stat().st_uid, 0)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700 if path.is_dir() else 0o600)
            if path.is_file():
                self.no_legacy_material(path.read_text())
        for path, before in inputs.items():
            self.assertTrue(path.read_bytes() == before, 'the v5 installation changed')
        self.assertEqual(stat.S_IMODE(self.profile.stat().st_mode), 0o400)
        with self.assertRaises((ValueError, OSError)):
            migration.migrate(self.config, self.output, self.review)
        self.assertEqual(dns.read_hosts(branch / 'hosts.json'), hosts)

    def test_cli_requires_one_action_and_separate_review(self):
        self.cli('--apply', '--output', self.output, success=False)
        self.cli('--plan', '--apply', '--review', self.review, '--output', self.output, success=False)
        self.cli('--plan', '--review', self.review, '--output', self.output, success=False)
        self.assertFalse(self.review.exists())

    def test_coordinator_and_multiple_sites_do_not_publish_unreviewed_gateways(self):
        # mesh.Config supplies bootstrap_site_id rather than the agent's role.
        p = dict(contract='netbranch-5.0', schema_version=5, network_id=uid(), cluster_id=uid(),
                 bootstrap_site_id=self.site, bootstrap_id=uid(), bootstrap_authority_id=uid(),
                 overlay='100.64.0.0/10', origins=['https://old.lab.example'], ha=False,
                 member_origin='https://old.lab.example', management_dsn_file='/etc/legacy/pg',
                 bootstrap_proof_file='/etc/legacy/proof')
        self.profile = self.base / 'runtime.toml'
        private(self.profile, fixture_toml(p))
        self.inventory['profile'] = str(self.profile)
        self.inventory['rules'] = []
        self.inventory['sites'].append(dict(id=uid(), number=0, label='primary', kind='central', interface='eth2'))
        self.inventory['sites'].append(dict(id=uid(), number=1, label='standby', kind='central', interface='eth3'))
        self.inventory['sites'].append(dict(id=uid(), number=254, label='fir', interface='eth1'))
        self.inventory['allocations'].append(dict(site=self.site, label='printer', address='172.16.204.212',
                                                  approved=True, extra=True))
        private(self.config, fixture_toml(self.inventory))
        review = self.plan()
        self.assertEqual(review['conflicts'], [])
        self.assertIs(review['target']['all_to_all'], True)
        self.assertEqual(review['profile']['site_id'], self.site)
        self.assertEqual(review['profile']['role'], 'coordinator')
        self.authorize(review)
        migration.migrate(self.config, self.output, self.review)
        for n in (0, 1):
            central = self.output / 'sites' / str(n)
            self.assertFalse((central / 'request.toml').exists())
            self.assertEqual(dns.read_hosts(central / 'hosts.json')['site'], n)
        extra = tomllib.loads((self.output / 'sites/204/extra-hosts.toml').read_text())
        self.assertEqual(extra, {'printer': 212})
        self.assertTrue((self.output / 'sites/204/gateway.toml').is_file())
        self.assertFalse((self.output / 'sites/254/gateway.toml').exists())
        self.assertTrue((self.output / 'sites/254/request.toml').is_file())
        for path in self.output.rglob('*'):
            if path.is_file():
                self.assertNotIn('/etc/legacy/', path.read_text())

    def test_conflicts_survive_approval_and_block_publication(self):
        for key, record in (
            ('sites', dict(id=uid(), number=204, label='duplicate', interface='enp3s0')),
            ('sites', dict(id=uid(), number=1, label='branch', interface='enp3s0')),
            ('sites', dict(id=uid(), number=255, label='outside', interface='enp3s0')),
            ('sites', dict(id=uid(), number=10, label='central', kind='central', interface='enp3s0')),
            ('allocations', dict(site=self.site, label='occupied', address='172.16.204.4', approved=True)),
            ('allocations', dict(site=self.site, label='outside', address='172.16.42.24', approved=True)),
            ('allocations', dict(site=self.site, label='pool', address='172.16.204.100', approved=True)),
            ('allocations', dict(site=self.site, label='postgresql', address='172.16.204.7', approved=True)),
            ('allocations', dict(site=self.site, label='extra', address='172.16.204.254', approved=True)),
            ('rules', dict(id=uid(), source=uid(), action='deny')),
            ('rules', self.inventory['rules'][0]),
            ('routes', dict(site=self.site, prefix='172.16.42.0/24')),
            ('principals', self.inventory['principals'][0]),
        ):
            with self.subTest(kind=key, fields=list(record)):
                edited = copy.deepcopy(self.inventory)
                edited[key].append(record)
                private(self.config, fixture_toml(edited))
                result = migration.migrate(self.config, self.review)
                self.assertEqual(result['state'], 'conflicts')
                plan = json.loads(self.review.read_text())
                self.assertTrue(plan['conflicts'])
                self.authorize(plan)
                self.refused()
                self.review.unlink()

    def test_only_approval_is_mutable_and_both_sources_are_bound(self):
        review = self.plan()
        for key, path in [('number', 'sites'), ('address', 'allocations'), ('revoked', 'principals')]:
            with self.subTest(field=key):
                tampered = copy.deepcopy(review)
                row = tampered['mapping'][path][0]
                row[key] = {'number': 254, 'address': '172.16.204.33', 'revoked': not row[key]}[key]
                self.authorize(tampered)
                self.refused()
        private(self.review, json.dumps({**review, 'approved': 1}))
        self.refused()
        self.authorize(review)
        for path, delta in ((self.config, {'coordinator': 'https://other.lab.example'}),
                            (self.profile, {'network_id': uid()})):
            with self.subTest(changed=path.name):
                original = path.read_text()
                private(path, fixture_toml({**tomllib.loads(original), **delta}))
                self.refused()
                private(path, original)

    def test_staging_failure_discards_partial_tree_and_leaves_review_retryable(self):
        self.authorize(self.plan())
        original = migration.write

        def interrupt(path, body):
            if path.name == 'request.toml':
                self.assertFalse(self.output.exists())
                raise OSError('simulated interrupted publication')
            original(path, body)

        with patch.object(migration, 'write', side_effect=interrupt):
            with self.assertRaisesRegex(OSError, 'interrupted publication'):
                migration.migrate(self.config, self.output, self.review)
        self.assertFalse(self.output.exists())
        self.assertEqual(set(self.base.iterdir()), {self.review, self.profile, self.config})
        self.assertEqual(migration.migrate(self.config, self.output, self.review)['state'], 'staged')

    def test_rejects_unrecognized_versions_mixed_domains_and_legacy_secrets(self):
        for delta in (dict(contract='netbranch-6.0'), dict(schema_version=6), dict(network_id='invalid')):
            with self.subTest(fields=list(delta)):
                private(self.profile, fixture_toml({**self.legacy, **delta}))
                with self.assertRaises(ValueError):
                    migration.migrate(self.config, self.review)
                self.assertFalse(self.review.exists())
        private(self.profile, fixture_toml(self.legacy))
        for delta in (dict(schema=2), dict(coordinator='http://connect.lab.example'),
                      dict(coordinator='https://connect.lab.example/path'), dict(proof_file='/unusable')):
            with self.subTest(fields=list(delta)):
                private(self.config, fixture_toml({**self.inventory, **delta}))
                with self.assertRaises(ValueError):
                    migration.migrate(self.config, self.review)
                self.assertFalse(self.review.exists())

    def test_legacy_guard_handles_files_and_dangling_links_without_mutation(self):
        root = self.base / 'etc/netbranch'
        root.mkdir(parents=True)
        with patch.object(source, 'ETC', root):
            source.ensure_no_legacy_profiles()
            for name in ('station-agent.toml', 'human-client.toml', 'machine-client.toml',
                         'mesh/coordinator/runtime.toml', 'mesh/readers/readers.toml',
                         'roles/device-manager.toml', 'roles/fleet-updater.toml', 'roles/mobile-client.toml'):
                with self.subTest(path=name):
                    path = root / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    private(path, self.profile.read_text())
                    with self.assertRaisesRegex(ValueError, 'migrate --plan'):
                        source.ensure_no_legacy_profiles()
                    path.unlink()
                    path.symlink_to(self.base / 'nonexistent')
                    with self.assertRaisesRegex(ValueError, 'migrate --plan'):
                        source.ensure_no_legacy_profiles()
                    path.unlink()
            source.ensure_no_legacy_profiles()
        for role in ('join', 'central'):
            with self.assertRaisesRegex(ValueError, 'migrate --plan'):
                source.inputs(self.legacy, role, False)

    def test_review_sealing_and_destination_exclusivity(self):
        plan = self.plan()
        self.authorize(plan)
        for path in (self.review, self.profile, self.config):
            with self.subTest(path=path.name):
                path.chmod(0o644)
                self.refused()
                path.chmod(0o600)
                alias = self.base / 'alias'
                os.link(path, alias)
                self.refused()
                alias.unlink()
                path.rename(alias)
                path.symlink_to(alias)
                self.refused()
                path.unlink()
                alias.rename(path)
        self.output.symlink_to(self.base / 'missing-output')
        with self.assertRaises((ValueError, OSError)):
            migration.migrate(self.config, self.output, self.review)
        self.assertTrue(self.output.is_symlink())
        self.assertFalse((self.base / 'missing-output').exists())

    def test_requested_site_survives_reservation_recipe_replay(self):
        self.authorize(self.plan())
        migration.migrate(self.config, self.output, self.review)
        branch = self.output / 'sites/204'
        request = branch / 'request.toml'
        expected = dns.read_hosts(branch / 'hosts.json')['hosts']

        def options(action):
            args = argparse.Namespace(action=action, request=request, config=self.output / 'central.toml',
                                      label=None, interface=None, output=None, hosts=None, tsig=None,
                                      non_interactive=True)
            dns.request_options(args)
            return args

        for _ in range(2):
            args = options('reserve')
            self.assertEqual(args.requested_site, 204)
            self.assertEqual(args.expected_hosts, expected)
            self.assertEqual(args.output, branch / 'handoff')
            self.assertEqual(tomllib.loads(request.read_text())['requested_site'], 204)
        cfg = tomllib.loads(request.read_text())
        self.assertEqual(cfg['expected_hosts'], expected)
        # The isolated PostgreSQL test exercises the real reservation transaction.
        # Here only its response is simulated, to check the on-disk exchange.
        with patch.object(dns, 'psql', return_value='204') as writer:
            for _ in range(2):
                dns.reserve({'dns_site_count': 255}, self.base, args.output, args.label,
                            args.interface, args.requested_site, args.expected_hosts)
            self.assertEqual(writer.call_count, 2)
            changed = dict(expected, waveauthserver='172.16.204.8')
            with self.assertRaises(ValueError):
                dns.reserve({'dns_site_count': 255}, self.base, args.output, args.label,
                            args.interface, args.requested_site, changed)
            self.assertEqual(writer.call_count, 2)
        binding = json.loads((args.output / 'request.json').read_text())
        self.assertEqual(binding['expected_hosts'], expected)
        self.assertEqual(binding['requested_site'], 204)
        returned = options('enroll')
        self.assertEqual(returned.expected, 204)
        self.assertEqual(returned.expected_hosts, expected)
        self.assertEqual(returned.hosts, args.output / 'hosts.json')
        dns.check_expected_hosts(dict(site=204, hosts=dict(expected, newservice='172.16.204.8')), expected)
        missing = expected.copy()
        del missing['waveauthserver']
        for hosts in (missing, changed):
            with self.assertRaises(ValueError):
                dns.check_expected_hosts(dict(site=204, hosts=hosts), expected)
        private(request, fixture_toml({**cfg, 'expected_hosts': changed}))
        with self.assertRaises(ValueError):
            options('enroll')
        private(request, fixture_toml({k: v for k, v in cfg.items() if k != 'requested_site'}))
        with self.assertRaises(ValueError):
            options('reserve')
        for n in (0, 1, -1, 255, True, '204'):
            with self.subTest(site=n):
                private(request, fixture_toml({**cfg, 'requested_site': n}))
                with self.assertRaises(ValueError):
                    options('reserve')


if __name__ == '__main__':
    if not __debug__ or os.geteuid():
        raise SystemExit('Run as root with Python assertions in a disposable Ubuntu guest')
    os.umask(0o077)
    unittest.main()
