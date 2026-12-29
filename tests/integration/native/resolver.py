# resolver.py|tests/integration/native/resolver.py|rev 5.0.0
"""Compare the resolver rebuild with its predecessor and the Q20 purge archives.

First run report.py with both new outputs, --compare and matching sources,
saving observed-06-resolver.json. Run from a checkout matching the rebuild.

python3 -IB tests/integration/native/resolver.py /previous /first /second \
    /purge-run /results/observed-06-resolver.json > /results/surfaces-06-resolver.json

The purge run supplies payload.sha256 and payload/packages/*.deb. Only
the six NetBranch package hashes are needed from this historical record.
This script performs no package installation or product execution.
"""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
surface = runpy.run_path(str(HERE / "surfaces.py"))
check, digest, pins = (surface[key] for key in ("check", "digest", "pins"))
AGENT = "netbranch-mesh-agent"
EXE = "usr/lib/netbranch/5.0.0/" + AGENT
DOC = "usr/share/doc/" + AGENT + "/"
PREVIOUS = "93811ce82681a18f1854d58c01429511270563eef4851db9c35ae7ab719d6603"


def sha(path):
    return digest(path.read_bytes())


def changes(old, new):
    check(old.keys() == new.keys(), "inventory paths changed")
    return {p: {"before": value, "after": new[p]} for p, value in old.items() if value != new[p]}


def installed(run, expected):
    root = run / "payload/packages"
    archives = {name + "_5.0.0_amd64.deb": h for name, h in expected.items()}
    check({p.name for p in root.glob("*.deb")} == archives.keys(), "purge package set")
    manifest = pins((run / "payload.sha256").read_bytes())
    members = {}
    for name, value in archives.items():
        deb = root / name
        check(not deb.is_symlink() and sha(deb) == value == manifest["./packages/" + name],
              "purge archive differs " + name)
        for path, (_, data) in surface["archive"](deb).items():
            if isinstance(data, bytes) and not path.endswith("/SHA256SUMS"):
                check(path not in members, "shared purge path")
                members[path] = digest(data)
    return members


def compare(source, previous, first, second, purge, comparison):
    check(len({p.resolve() for p in (previous, first, second)}) == 3, "use three distinct builds")
    original = json.loads((HERE.parents[2] / "retired/qualification/native/surfaces-06.json").read_bytes())
    observed = json.loads(comparison.read_bytes())
    prior = previous / "SOURCES.sha256"
    current = first / "SOURCES.sha256"
    check(sha(prior) == PREVIOUS, "wrong predecessor")
    check(observed["independent_outputs_compared"] and sha(current) == observed["sources_sha256"]
          == sha(second / "SOURCES.sha256"), "independent comparison required")
    manifest = pins(current.read_bytes())
    edits = changes(pins(prior.read_bytes()), manifest)
    check(set(edits) == {"client/internal/routemanager/routed/unbound_linux" + suffix
                         for suffix in (".go", "_test.go")}, "unexpected source changes")
    for path in edits:
        check(sha(source / path) == manifest[path], "source drift " + path)
    declarations, embed = surface["declarations"](source, manifest)
    check(declarations == original["declarations"], "declaration change")
    old, before, modules = surface["inspect"](previous, embed)
    check(old == original["packages"] and modules == original["module_pins"], "predecessor drift")
    packages, files, selected = surface["inspect"](first, embed)
    check((packages, files, selected) == surface["inspect"](second, embed), "builds differ")
    check(selected == modules and observed["modules_sha256"] == sha(first / "MODULES.txt"), "module change")
    check(set(changes(before, files)) == {EXE}, "unexpected new package member change")
    check(set(changes(old, packages)) == {AGENT}, "unexpected package drift")
    check(set(changes(old[AGENT], packages[AGENT])) == {"deb_sha256", "active_sha256"},
          "agent surface changed")
    markers = {}
    for label, build in (("previous", previous), ("both_rebuilds", first)):
        data = (build / "bin" / AGENT).read_bytes()
        markers[label] = {name: name.encode() in data for name in
                          ("/usr/sbin/unbound-control", "/run/unbound.ctl", "/usr/sbin/unbound-checkconf", "UBCT1  ")}
        check(list(markers[label].values()) == [label == "previous", True, True, label == "both_rebuilds"],
              "unexpected resolver strings")
    for name, pkg in packages.items():
        record = observed["packages"][name]
        check(record["deb_sha256"] == pkg["deb_sha256"] and record["executable_sha256"] ==
              files["usr/lib/netbranch/5.0.0/" + name], "comparison record mismatch")
        for path, pin in record["distribution_notices"].items():
            check(files["usr/share/doc/" + name + "/toolchain/" + path] == pin, "notice drift")
    baseline = original["guest_comparison"]
    guest = installed(purge, baseline["guest_deb_sha256"])
    expected = {p: {"before": h["guest"], "after": h["current"]}
                for p, h in baseline["changed_payloads_except_sums"].items()}
    check(changes(guest, before) == expected, "historical guest mismatch")
    notices = {k[len(DOC):]: h for k, h in files.items()
               if k.startswith((DOC + "toolchain/", DOC + "third-party/"))}
    check(len(notices) == packages[AGENT]["notice_files"] and
          all(guest[DOC + k] == h for k, h in notices.items()), "agent notice changes")
    return {
        "scope": "Static comparison. The original installation and purge results apply only to the purge archives.",
        "debian_version": "5.0.0",
        "agent_binary_strings_present": markers,
        "prior_surfaces_sha256": sha(HERE.parents[2] / "retired/qualification/native/surfaces-06.json"),
        "rebuild_observed_sha256": sha(comparison),
        "source_manifests_sha256": {"previous": PREVIOUS, "rebuild": sha(current)},
        "source_changes_from_previous": edits,
        "package_sha256": {k: {"purge": baseline["guest_deb_sha256"][k], "previous": old[k]["deb_sha256"],
                               "both_rebuilds": pkg["deb_sha256"]} for k, pkg in packages.items()},
        "changed_members_from_purge_except_sums": changes(guest, files),
        "changed_members_from_previous_except_sums": changes(before, files),
        "identical_agent_notices_sha256": notices,
        "agent_copyright_sha256": files[DOC + "copyright"],
        "agent_module_count": len(packages[AGENT]["binary"]["modules"]),
        "identical_agent_controls_and_services": True,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("previous", "first", "second", "purge", "comparison"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--source", type=Path, default=HERE.parents[2])
    print(json.dumps(compare(**vars(parser.parse_args())), sort_keys=True, indent=2))
