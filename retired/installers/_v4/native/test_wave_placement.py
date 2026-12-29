# test_wave_placement.py|retired/installers/_v4/native/test_wave_placement.py|rev 4.3.0
"""Run inside Debian QEMU. Pass an optional WAVE source directory for contract replay."""
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
import placement as p
import placement_test as fixture


def proposal(plan):
    aa = plan["arms"]["A"]
    paths = [dict(r,interface="ens4",source="192.168.10.1",destination="192.168.10.2") for r in aa["paths"]]
    return dict(arm="A", operation=fixture.identifier(), sequence=1, state="active",
                applicationGeneration=fixture.identifier(), tunnel="wt0",
                tenantNetworks=["100.64.0.0/16","fd00:22::/64"], paths=paths,
                coldSHA256="a"*64,runningSHA256="b"*64,refreshSHA256="c"*64)


class Paired(unittest.TestCase):
    def test_interrupted_publication(self):
        with tempfile.TemporaryDirectory(dir="/run") as path:
            receipt = Path(path) / "approved.json"
            p.publish(receipt, {"generation": 1})
            with patch.object(p.os, "replace", side_effect=OSError("power loss")), self.assertRaises(OSError):
                p.publish(receipt, {"generation": 2})
            self.assertEqual(p.strict_json(p.read(receipt)), {"generation": 1})
            self.assertEqual(list(receipt.parent.iterdir()), [receipt])
            p.publish(receipt, {"generation": 2})
            self.assertEqual(p.strict_json(p.read(receipt)), {"generation": 2})

    @patch.object(p, "SCHEMA_ID_SHA256", p.checksum(b"peer.test.v1"))
    def test_relay_and_slot(self):
        plan = fixture.allocation()
        for arm in plan["arms"].values():
            arm.update(subscriber_relay_sha256="c"*64,disabled_inventory_sha256="d"*64)
        plan["fleet"] = dict(site="north",export_sha256="e"*64,exporter_sha256="f"*64,
                             revision=1,pool="172.20.0.0/16",prefix=23,slots={"north":0,"south":1})
        p.validate(plan,int(time.time()))
        for mutate in (lambda d:d["arms"]["A"].pop("subscriber_relay_sha256"),
                       lambda d:d["arms"]["B"].update(disabled_inventory_sha256="a"*64),
                       lambda d:d["fleet"]["slots"].update(north=1),
                       lambda d:d["fleet"].update(prefix=24),
                       lambda d:d["arms"]["A"].update(netbranch_mode={}),
                       lambda d:d["fleet"].update(extra=True)):
            bad = deepcopy(plan)
            mutate(bad)
            with self.assertRaises(ValueError):
                p.validate(bad,int(time.time()))


def replay(wave):
    sys.path.insert(0, str(wave.resolve() / "deploy/racks/commissioning"))
    import test_netbranch_mode as w
    plan = w.sample()
    raw = w.stage.toml_text(plan).encode()
    assert p.tomllib.loads(raw.decode()) == w.a.decode_toml(raw) == plan
    w.a.evaluate(plan, int(time.time()))
    p.validate(plan, int(time.time()))
    owner = p.project(plan,raw,proposal(plan))
    assert owner["service"] == w.a.netbranch_endpoints(plan)
    assert owner["firewallTables"] == ["netbranch"]
    keys = {role: Ed25519PrivateKey.generate() for role in ("network","security")}
    pub = {k:bytes.fromhex("302a300506032b6570032100")+v.public_key().public_bytes_raw() for k,v in keys.items()}
    signatures = {k:v.sign((plan["contract"]+"/"+k).encode()+b"\0"+raw) for k,v in keys.items()}
    p.verify(raw,plan["contract"],pub,signatures)
    key = Ed25519PrivateKey.generate()
    scope = dict(version=1,arm="A",generation=plan["generation"],deploymentID=fixture.identifier(),
                 allocationSHA256=p.checksum(raw),publicKey=key.public_key().public_bytes_raw().hex())
    obs = p.witness(owner,time.time_ns(),time.clock_gettime_ns(time.CLOCK_BOOTTIME))
    frame = p.signed_observation(owner,obs,scope,key.private_bytes_raw())
    policy = dict(scope,observerKeys={"A":scope["publicKey"]})
    assert w.nb.observed(p.encode(frame),policy,"A",time.time_ns()//1_000_000)[2]
    try:
        w.nb.observed(p.encode(frame),policy,"A",frame["expiresMS"])
    except ValueError:
        pass
    else:
        raise AssertionError("expired observation accepted")
    print("PASS shared TOML, matched A/B endpoints, certificate machine firewall, signed placement and expiry")
    # Replay the two application-only profiles rendered by the other owner.
    import test_service_fronts as service
    import service_front
    site = service.Fronts()
    try:
        site.setUp()
        plan = w.enable(deepcopy(site.plan),fronts=True)
        raw = w.stage.toml_text(plan).encode()
        site.approve(w.a.PROFILE,raw,plan["contract"])
        profile = w.a.decode_toml((w.HERE / "service-fronts.example.toml").read_bytes())
        profile.update(allocation=plan["generation"], allocationSHA256=p.checksum(raw))
        site.approve(site.manifest.with_suffix(".toml"), w.stage.toml_text(profile).encode(),
                     "wave.racks.service-fronts")
        p.validate(plan, int(time.time()))
        approved = p.project(plan,raw,proposal(plan))["service"]
        assert approved == w.a.netbranch_endpoints(plan)
        projected = service.fronts.review()["fronts"]
        assert {row["arm"] for row in projected} == {"A","B"}
        for row in projected:
            front = row["profile"]
            expected = approved["arms"][row["arm"]]
            assert front["listen"] == expected["address"] and front["port"] == expected["port"]
            assert front["path"]["destinations"] == [expected["target"]]
            with patch.object(Path, "read_text", return_value=plan["arms"][row["arm"]]["netbranch"]["machine"]):
                service_front.validate(front,front["name"])
    finally:
        site.doCleanups()
    print("PASS both approved peer-front profiles, fleet, DNS address and TLS target")



if __name__ == "__main__":
    if len(sys.argv)==2 and not sys.argv[1].startswith("-"):
        replay(Path(sys.argv[1]))
    else:
        unittest.main()
