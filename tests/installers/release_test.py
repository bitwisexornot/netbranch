# release_test.py|tests/installers/release_test.py|rev 4.0.0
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

    def make_release(self,payload):
        folder=self.release/str(uuid.uuid4())
        source.write(folder/'rootfs'/self.binary,payload,0o755)
        source.write(folder/'metadata/manifest.json',json.dumps(dict(schema=1,role='join',architecture='x86_64',
            os='ubuntu-26.04',revision=hashlib.sha256(payload).hexdigest(),files=source.inventory(folder/'rootfs'))))
        return folder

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
