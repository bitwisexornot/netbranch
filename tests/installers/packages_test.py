# packages_test.py|tests/installers/packages_test.py|rev 4.0.1
"""Verify apt acquisition, service ownership and rollback without changing the host."""
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'installers/native'))
import firewall
import source

EXAMPLE = REPO / 'examples/installers/generated'
CENTRAL = dict(role='central', site=0, https_mode='auto', network='100.64.0.0/10',
               dns_enabled=True, dns_site_count=255, dependencies='apt')


class Packages(unittest.TestCase):
    def test_missing_only(self):
        with patch.object(source.subprocess, 'run') as run, \
                patch.object(source, 'missing_packages', side_effect=[['wget'], [], []]):
            source.provision_packages(CENTRAL, ['wget', 'openssl'])
            source.provision_packages(CENTRAL, ['wget', 'openssl'])
            self.assertEqual(run.call_count, 2)
            command = run.call_args.args[0]
            self.assertEqual(command[-1], 'wget')
            self.assertIn('--no-remove', command)
            self.assertIn('Acquire::ForceIPv4=true', command)
            self.assertNotIn('openssl', command)

    def test_no_offline_download(self):
        with patch.object(source.subprocess, 'run') as run, \
                patch.object(source, 'missing_packages', return_value=['nftables']):
            with self.assertRaisesRegex(ValueError, 'missing offline Ubuntu packages: nftables'):
                source.provision_packages(dict(dependencies='offline'), ['nftables'])
            run.assert_not_called()

    def test_packages(self):
        current = source.packages(CENTRAL)
        self.assertIn('pdns-backend-pgsql', current['powerdns'])
        self.assertIn('wget', current['runtime'])
        self.assertIn('nftables', current['runtime'])
        self.assertIn('libssl-dev', current['build'])
        proxy = source.packages(dict(CENTRAL, https_mode='existing', dns_enabled=False))
        self.assertNotIn('wget', proxy['runtime'])
        self.assertEqual(proxy['powerdns'], [])
        self.assertNotIn('dns-root-data', current['runtime'])
        for invitation in ('', '/root/server.invite'):
            runtime = source.packages(dict(role='join', invitation_file=invitation))['runtime']
            self.assertTrue({'wireguard-tools', 'dns-root-data', 'unbound'} <= set(runtime))
        self.assertEqual(source.missing_packages(['coreutils', 'no-such-netbranch-package']),
                         ['no-such-netbranch-package'])

    def test_join_provisions_root_data_without_recommends(self):
        runtime = source.packages(dict(role='join'))['runtime']
        with patch.object(source.subprocess, 'run') as run, patch.object(
                source, 'missing_packages', side_effect=[['dns-root-data'], ['dns-root-data'], []]):
            with self.assertRaisesRegex(ValueError, 'missing offline Ubuntu packages: dns-root-data'):
                source.provision_packages(dict(dependencies='offline'), runtime)
            run.assert_not_called()
            source.provision_packages(dict(dependencies='apt'), runtime)
            command = run.call_args.args[0]
            self.assertIn('--no-install-recommends', command)
            self.assertEqual(command[-1], 'dns-root-data')
            self.assertNotIn('unbound', command)

    def test_samples(self):
        for name, value in [('firewall.nft', firewall.policy(CENTRAL)),
                            (firewall.SERVICE, firewall.UNIT), (firewall.DROPIN, firewall.ORDER)]:
            self.assertEqual((EXAMPLE / name).read_text(), value)
        self.assertIn('172.16.0.0-172.16.2.255', firewall.policy(dict(CENTRAL, dns_site_count=3)))
        self.assertNotIn('172.16.0.0-172.16.3.255', firewall.policy(dict(CENTRAL, dns_site_count=3)))
        self.assertEqual(firewall.dependencies(dict(role='join')), [])
        self.assertNotIn('pdns.service', firewall.dependencies(dict(CENTRAL, dns_enabled=False)))
        self.assertNotIn('netbranch-caddy.service', firewall.dependencies(dict(CENTRAL, https_mode='existing')))

    def test_activation_rollback(self):
        operations = []
        def control(*args, **kwargs):
            operations.append(args)
            return subprocess.CompletedProcess([], 0, 'loaded')
        def fail():
            raise ValueError('stop fixture')
        with patch.object(firewall, 'systemctl', control), patch.object(firewall, 'healthy', return_value=True), \
                patch.object(firewall, 'rollback', lambda: operations.append(('remove-policy',))):
            with self.assertRaisesRegex(ValueError, 'stop fixture'):
                firewall.activate(CENTRAL, fail)
        self.assertEqual(operations[1], ('enable', '--now', firewall.SERVICE))
        self.assertEqual(operations[-1], ('remove-policy',))
        self.assertEqual(operations[-2], ('disable', '--now', firewall.SERVICE))
        for service in firewall.dependencies(CENTRAL):
            self.assertIn(('stop', service), operations)
            self.assertIn(('disable', service), operations)

    def test_failed_stop_keeps_policy(self):
        def control(*args, **kwargs):
            if args[0] == 'stop':
                raise OSError('unit busy')
            return subprocess.CompletedProcess([], 0, 'loaded')
        with patch.object(firewall, 'systemctl', control), patch.object(firewall, 'healthy', return_value=False), \
                patch.object(firewall, 'rollback') as rollback:
            with self.assertRaisesRegex(OSError, 'unit busy'):
                firewall.activate(CENTRAL, lambda: None)
            rollback.assert_not_called()


if __name__ == '__main__':
    unittest.main()
