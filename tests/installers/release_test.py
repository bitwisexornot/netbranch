# release_test.py|tests/installers/release_test.py|rev 6.0.1
"""Ubuntu guest tests for v6 binary-only replacement. Uses private temporary paths."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'installers/native'))
import release as r
import source


class MachineReadiness(unittest.TestCase):
    def setUp(self):
        self.receipt = {'role': 'join'}
        self.before = ('machine', 7)
        self.elapsed = 0
        def advance(seconds):
            self.assertGreater(seconds, 0)
            self.assertLessEqual(seconds, 5)
            self.elapsed += seconds
        for p in (patch.object(r.time, 'monotonic', lambda: self.elapsed),
                  patch.object(r.time, 'sleep', advance), patch.object(r, 'human', return_value=False)):
            p.start()
            self.addCleanup(p.stop)
        self.command = self.enterContext(patch.object(r, 'command'))
        self.identity = self.enterContext(patch.object(r, 'device_identity'))

    def test_cold_restart_does_not_spawn_status_clients_for_a_stale_map(self):
        self.identity.side_effect = lambda _: self.before if self.elapsed < 112 else ('machine', 8)
        r.healthy(self.receipt, self.before)
        self.assertGreaterEqual(self.elapsed, 112)
        self.assertLessEqual(self.elapsed, 117)
        self.assertEqual(self.command.call_count, 2)
        self.assertIn('status-v6', self.command.call_args.args)

    def test_serial_never_advances(self):
        self.identity.return_value = self.before
        with self.assertRaisesRegex(ValueError, 'fresh coordinator serial'):
            r.healthy(self.receipt, self.before)
        self.assertEqual(self.elapsed, 240)
        self.command.assert_not_called()

    def test_recheck_identity_after_checking_interface(self):
        self.identity.side_effect = [('machine', 8), ('other', 9)]
        with self.assertRaisesRegex(ValueError, 'identity changed'):
            r.healthy(self.receipt, self.before)
        self.assertEqual(self.elapsed, 0)

    def test_active_unit_alone_is_insufficient(self):
        self.identity.return_value = ('machine', 8)
        def inactive(*args):
            if 'status-v6' in args:
                raise OSError('no link')
        self.command.side_effect = inactive
        with self.assertRaisesRegex(ValueError, 'active enrolled interface'):
            r.healthy(self.receipt, self.before)
        self.assertEqual(self.elapsed, 240)


@unittest.skipUnless(os.geteuid()==0,'run as root inside a disposable Ubuntu guest')
class Release(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.release=self.root/'netbranch-build/releases'
        metadata=self.root/'var/lib/netbranch/install'
        metadata.mkdir(parents=True,mode=0o700)
        mocks=[patch.multiple(r,ROOT=self.root,RELEASES=self.release,RECEIPT=metadata/'receipt.json',
                             HISTORY=metadata/'previous.json',JOURNAL=metadata/'transition.json'),
               patch.object(source,'check_runtime'),patch.object(r,'command'),patch.object(r,'healthy'),
               patch.object(r,'device_identity',return_value=('bound',11))]
        for m in mocks:
            m.start()
            self.addCleanup(m.stop)
        self.install=str(uuid.uuid4())
        self.binary=str(r.LIB/'netbranch-mesh-agent')
        self.before=self.make_release(b'original')
        self.after=self.make_release(b'candidate')
        self.write(self.binary,b'original',0o755)
        self.write(str(r.UNITS/'netbranch-mesh-agent.service'),b'unit',0o644)
        self.write('etc/netbranch/agent.toml',f'role="machine"\ninstallation_id="{self.install}"\nstate_dir="/var/lib/netbranch/agent"\n')
        self.write('etc/netbranch/secrets/agent/build.invite',b'private')
        paths=[self.binary,str(r.UNITS/'netbranch-mesh-agent.service'),'etc/netbranch/agent.toml','etc/netbranch/secrets/agent/build.invite']
        self.receipt=dict(schema=1,role='join',installation_id=self.install,state='services-active',release=self.before.name,
                          revision=hashlib.sha256(b'original').hexdigest(),files=[r.inspect_file(self.root/path,path) for path in paths])
        r.publish(r.RECEIPT,self.receipt)

    def write(self,name,data,mode=0o600):
        source.write(self.root/name,data,mode)

    def make_release(self,payload,role='join',notice=None):
        folder=self.release/str(uuid.uuid4())
        for name in r.programs(role):
            source.write(folder/'rootfs'/name,payload,0o755)
        if notice:
            source.write(folder/'rootfs'/r.DOCS/'LICENSE',notice,0o644)
        source.write(folder/'metadata/manifest.json',json.dumps(dict(schema=1,role=role,architecture='x86_64',
            os='ubuntu-26.04',revision=hashlib.sha256(payload).hexdigest(),files=source.inventory(folder/'rootfs'))))
        return folder

    def test_central_all_binaries_and_notices(self):
        before=self.make_release(b'original','central',b'notice')
        after=self.make_release(b'candidate','central',b'notice')
        changed=self.make_release(b'candidate','central',b'changed notice')
        paths=[]
        for name in source.PROGRAMS['central']:
            program=str(r.LIB/name)
            unit=str(r.UNITS/(name+'.service'))
            self.write(program,b'original',0o755)
            self.write(unit,b'unit',0o644)
            paths.extend([program,unit])
        self.write(str(r.DOCS/'LICENSE'),b'notice',0o644)
        paths.append(str(r.DOCS/'LICENSE'))
        for name in ['central.toml','signal.toml','relay.toml','secrets/mesh/wave.link','secrets/mesh/transport.pem',
                     'secrets/mesh/management.key','secrets/mesh/wrapping.key','secrets/mesh/database.toml']:
            path='etc/netbranch/'+name
            self.write(path,f'installation_id="{self.install}"\n' if name=='central.toml' else b'fixture')
            paths.append(path)
        receipt=dict(self.receipt,role='central',release=before.name,files=[r.inspect_file(self.root/n,n) for n in paths])
        r.publish(r.RECEIPT,receipt)
        with self.assertRaisesRegex(ValueError,'license files'):
            r.transaction('upgrade',changed)
        r.command.assert_not_called()
        self.assertEqual(r.transaction('upgrade',after)['release'],after.name)
        for name in r.programs('central'):
            self.assertEqual((self.root/name).read_bytes(),b'candidate')
        self.assertEqual(r.transaction('rollback',None),receipt)
        for name in r.programs('central'):
            self.assertEqual((self.root/name).read_bytes(),b'original')

    def test_preflight_refusal_does_not_stop(self):
        source.check_runtime.side_effect=ValueError('preflight refusal')
        with self.assertRaisesRegex(ValueError,'preflight refusal'):
            r.transaction('upgrade',self.after)
        r.command.assert_not_called()
        self.assertFalse(r.JOURNAL.exists())

    def test_round_trip(self):
        secret=self.root/'etc/netbranch/secrets/agent/build.invite'
        original=secret.stat()
        self.assertEqual(r.transaction('upgrade',self.after)['release'],self.after.name)
        self.assertEqual((self.root/self.binary).read_bytes(),b'candidate')
        self.assertEqual(r.transaction('rollback',None),self.receipt)
        self.assertEqual((self.root/self.binary).read_bytes(),b'original')
        self.assertEqual(secret.stat().st_ino,original.st_ino)
        self.assertFalse(r.JOURNAL.exists())
        with self.assertRaises(ValueError):r.transaction('rollback',None)

    def test_allow_rollback_with_stopped_service(self):
        r.transaction('upgrade',self.after)
        r.healthy.reset_mock()
        self.assertEqual(r.transaction('rollback',None),self.receipt)
        r.healthy.assert_called_once_with(self.receipt,('bound',11))

    def test_unhealthy_restores_previous_release(self):
        r.healthy.side_effect=[None,ValueError('unhealthy'),None]
        with self.assertRaisesRegex(ValueError,'unhealthy'):r.transaction('upgrade',self.after)
        self.assertEqual((self.root/self.binary).read_bytes(),b'original')
        self.assertEqual(r.read_json(r.RECEIPT),self.receipt)
        self.assertFalse(r.JOURNAL.exists())

    def test_interrupted_recovery(self):
        r.healthy.side_effect=[None,ValueError('new unavailable'),ValueError('old unavailable')]
        with self.assertRaisesRegex(ValueError,'recovery incomplete'):r.transaction('upgrade',self.after)
        self.assertTrue(r.JOURNAL.exists())
        with self.assertRaisesRegex(ValueError,'rollback first'):r.transaction('upgrade',self.after)
        r.healthy.side_effect=None
        self.assertEqual(r.transaction('rollback',None),self.receipt)
        self.assertFalse(r.JOURNAL.exists())

    def test_drift_precedes_any_stop(self):
        (self.root/'etc/netbranch/agent.toml').write_bytes(b'edited')
        with self.assertRaisesRegex(ValueError,'drift'):r.transaction('upgrade',self.after)
        r.command.assert_not_called()

    def test_invalid_release(self):
        (self.after/'rootfs'/self.binary).write_bytes(b'wrong')
        with self.assertRaises(ValueError):r.transaction('upgrade',self.after)
        r.command.assert_not_called()
        other=self.make_release(b'new')
        (other/'rootfs'/'alias').symlink_to(self.root/self.binary)
        with self.assertRaises(ValueError):r.transaction('upgrade',other)
        r.command.assert_not_called()

    def test_version_upgrade_rejects_direct_downgrade(self):
        path=self.after/'metadata/manifest.json'
        r.publish(path,dict(r.read_json(path),version='6.1.0'))
        r.transaction('upgrade',self.after)
        r.command.reset_mock()
        with self.assertRaisesRegex(ValueError,'downgrade'):
            r.transaction('upgrade',self.before)
        r.command.assert_not_called()
        self.assertEqual(r.transaction('rollback',None),self.receipt)

    def test_unrelated_protocol_is_rejected(self):
        path=self.after/'metadata/manifest.json'
        r.publish(path,dict(r.read_json(path),version='5.9.0'))
        with self.assertRaisesRegex(ValueError,'different protocol'):
            r.transaction('upgrade',self.after)
        r.command.assert_not_called()

    def test_space_refusal_precedes_stop(self):
        with patch.object(source.shutil,'disk_usage') as usage:
            usage.return_value.free=1024
            with self.assertRaisesRegex(ValueError,'insufficient free space'):
                r.transaction('upgrade',self.after)
        r.command.assert_not_called()
        self.assertFalse(r.JOURNAL.exists())

    def test_repair_from_recorded_release(self):
        (self.root/self.binary).unlink()
        secret=self.root/'etc/netbranch/secrets/agent/build.invite'
        inode=secret.stat().st_ino
        self.assertEqual(r.transaction('repair',None),self.receipt)
        self.assertEqual((self.root/self.binary).read_bytes(),b'original')
        self.assertEqual(secret.stat().st_ino,inode)
        (self.root/self.binary).write_bytes(b'damaged')
        self.assertEqual(r.transaction('repair',None),self.receipt)
        self.assertEqual((self.root/self.binary).read_bytes(),b'original')
        r.command.reset_mock()
        secret.write_bytes(b'different')
        with self.assertRaisesRegex(ValueError,'configuration drift'):
            r.transaction('repair',None)
        r.command.assert_not_called()

    def test_repair_refuses_symlink(self):
        binary=self.root/self.binary
        binary.unlink()
        binary.symlink_to(self.root/'etc/netbranch/agent.toml')
        with self.assertRaisesRegex(ValueError,'unsafe file'):
            r.transaction('repair',None)
        r.command.assert_not_called()

    def test_interruption_cannot_be_repaired_as_current(self):
        r.publish(r.JOURNAL,{'old':self.receipt,'new':r.target_receipt(self.receipt,self.after)})
        with self.assertRaisesRegex(ValueError,'rollback first'):
            r.transaction('repair',None)
        self.assertEqual(r.transaction('rollback',None),self.receipt)

    def test_recovery_digest_does_not_follow_temporary_enrollment_path(self):
        a=source.rollout_digest(dict(role='join',invitation_file='/run/a'),'test')
        b=source.rollout_digest(dict(role='join',invitation_file='/run/b'),'test')
        self.assertEqual(a,b)
        self.assertNotEqual(a,source.rollout_digest(dict(role='join'),'different'))


    def test_companion_requires_completed_primary_and_separate_state(self):
        parent = self.root / 'central'
        parent.mkdir()
        path = parent / 'receipt.json'
        r.publish(path,self.receipt)
        with self.assertRaises(ValueError):
            source.companion_target(path)
        r.publish(path,dict(self.receipt,role='central'))
        self.assertEqual(source.companion_target(path),parent/'agent/receipt.json')
        r.publish(parent/'transition.json',{})
        with self.assertRaises(ValueError):
            source.companion_target(path)

    def test_companion_never_replaces_a_notice(self):
        path = Path('/usr/local/share/doc/netbranch/LICENSE')
        with patch.object(source, 'RECEIPT', self.root/'agent/receipt.json'), patch.object(source,'matches',return_value=True) as same:
            self.assertTrue(source.shared_notice('join',path,{}))
            self.assertFalse(source.shared_notice('central',path,{}))
            self.assertFalse(source.shared_notice('join',Path('/etc/netbranch/agent.toml'),{}))
            same.return_value = False
            with self.assertRaises(ValueError):
                source.shared_notice('join',path,{})

    def test_wrong_role_or_receipt(self):
        manifest=self.after/'metadata/manifest.json'
        data=r.read_json(manifest)
        r.publish(manifest,dict(data,role='central'))
        with self.assertRaisesRegex(ValueError,'incompatible'):r.transaction('upgrade',self.after)
        r.publish(r.RECEIPT,dict(self.receipt,release='../outside'))
        with self.assertRaises(ValueError):r.transaction('upgrade',self.after)
        r.command.assert_not_called()


if __name__=='__main__':
    os.umask(0o077)
    unittest.main()
