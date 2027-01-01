# wave_domains_trial.py|tests/installers/wave_domains_trial.py|rev 1.0.0
"""Run on a disposable Ubuntu guest with a local WAVE checkout. No listeners or live databases."""
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch
import os
import subprocess
import sys
import tempfile
import tomllib


def main(wave):
    nb = Path(__file__).resolve().parents[2]
    native = nb / "installers/native"
    sys.path[:0] = [str(native), str(wave / "installers/site"), str(wave / "netbranch/tools/wave-link")]
    import dns
    import issue
    import master
    import site_hosts
    import site_lan
    import source

    def render(folder, name, raw):
        recipe = folder / (name + ".toml")
        recipe.write_text(source.toml(raw))
        root = folder / name
        subprocess.run([native / "netbranch-install/netbranch-install", "render", recipe, root,
                        "--non-interactive", "--json"], check=True, timeout=240)
        return root / "etc/netbranch"

    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir="/root") as tmp:
        folder = Path(tmp)
        handoff = folder / "reservation"
        # Stub only the allocator's SQL reply and the approval transaction.
        with patch.object(dns, "psql", return_value="42"):
            dns.reserve(dns.config({}), folder, handoff, "cedar", "ens18", 42)
        raw = dict(schema=1, lan=dict(reservation=str(handoff / "lan.toml")), site=dict(organization="sample"),
                   link=dict(enabled=True, database=dict(user="wave_link", sslcert="/etc/wave/db.crt", sslkey="/etc/wave/db.key")))
        site = tomllib.loads(master.render(raw, folder / "recipes")["site.toml"])
        link = master.configure_site.component(site["link"])
        assert link["database"]["host"] == "42.postgresql.wave.lan"
        assert link["issuer"] == "https://login.wavenet.zone"
        assert link["coordinator"] == "https://connect.wavenet.zone"
        hosts = site_lan.assign(master.configure_site.component(site["lan"]))
        rows = dns.host_rows(dict(site=42, hosts=hosts), 255)
        assert dns.hosts_tsv(rows) == site_hosts.render(42, hosts)

        class Approved:
            def execute(self, sql, fields):
                assert sql == issue.ISSUE
                assert fields[:3] == (link["organization"], link["issuer"], link["coordinator"])
                return self

            def fetchone(self):
                return ("sample", "fixture")

        issue.issue(link, folder, lambda _: nullcontext(Approved()))
        for idx in (0, 1):
            seed = "" if idx == 0 else str(folder / "central0/etc/netbranch/secrets/mesh")
            root = render(folder, "central" + str(idx), dict(role="central", site=idx, https_mode="existing",
                          ha_seed_directory=seed, pairing_file=str(folder / "wave.link")))
            config = tomllib.loads((root / "central.toml").read_text())
            assert config["public_url"] == link["coordinator"] and config["issuer"] == link["issuer"]
            assert config["site"] == idx
            assert (root / "secrets/mesh/wave.link").read_bytes() == (folder / "wave.link").read_bytes()

        root = render(folder, "desktop", dict(role="join", endpoint="192.0.2.10:51820", label="workstation"))
        agent = tomllib.loads((root / "agent.toml").read_text())
        assert agent["coordinator"] == link["coordinator"] and agent["role"] == "human"
        print("PASS site 42 LAN handoff, WAVE link, Central A and B, workstation")


if __name__ == "__main__":
    if len(sys.argv) != 2 or os.geteuid() or not __debug__:
        raise SystemExit("Run as guest root with python3 -IB tests/installers/wave_domains_trial.py /absolute/WAVE_Platform")
    main(Path(sys.argv[1]).resolve(strict=True))
