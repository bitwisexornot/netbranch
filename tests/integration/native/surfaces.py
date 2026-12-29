# surfaces.py|tests/integration/native/surfaces.py|rev 5.0.1
"""Static Q20 inventory. Run from a matching source checkout with Go 1.26.

python3 -IB tests/integration/native/surfaces.py /build/current /build/guest

Use retained output directories from native/build.sh. Reads actual Debian
archive streams, never executes or installs the products. The source checks
cover this release's explicit dispatch tables, not arbitrary Go control flow.
Keep MODULES.txt and the separate license inventory with the result.
"""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import subprocess
import tarfile

MODULE = "github.com/bitwisexornot/netbranch"
SERVER = "management/server/mesh/"
NATIVE = "installers/native/mesh/"
LOCAL = ("device-manager", "mobile-client", "fleet-updater")
AGENTS = ("human-client", "machine-client", "station-agent")
PACKAGES = {"netbranch-mesh": ["mesh", "readers"], "netbranch-request": [],
            "netbranch-mesh-agent": list(AGENTS), **{"netbranch-" + k: [k] for k in LOCAL}}
EMBED = ("site/index.html", "site/manager.js", "site/manager.css", "schema.sql", "events.sql", "feed/schema.sql")
RETIRED = ("dashboard", "combined", "roster", "mcp", "proxy", "vnc", "ssh", "web-shell", "host-access",
           "serve-old", "setup-key", "personal-token", "exit-node")
RPC = ("ProxyService", "ManagementService")


def check(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


def pins(data):
    values = {}
    for line in data.decode().splitlines():
        pin, name = line.split("  ", 1)
        check(re.fullmatch("[a-f0-9]{64}", pin) and name not in values and
              not name.startswith("/") and ".." not in Path(name).parts, "invalid pin")
        values[name] = pin
    return values


def archive(deb, control=False):
    # No extraction, symlink traversal, maintainer scripts or package loaders.
    raw = subprocess.check_output(["dpkg-deb", "--ctrl-tarfile" if control else "--fsys-tarfile", deb])
    files, dirs = {}, set()
    with tarfile.open(fileobj=BytesIO(raw), mode="r:") as stream:
        for item in stream:
            name = item.name.removeprefix("./")
            check(item.uid == item.gid == 0 and str(Path(name)) == name and not name.startswith("/")
                  and ".." not in Path(name).parts and name not in dirs | files.keys(), "unexpected archive entry")
            if item.isdir():
                check(item.mode == 0o755, name)
                dirs.add(name)
            elif item.isfile():
                files[name] = item.mode, stream.extractfile(item).read()
            else:
                check(item.issym() and not control and item.mode == 0o777, name)
                files[name] = item.mode, item.linkname
    check(dirs == {str(p) for name in files for p in Path(name).parents}, "undeclared directory")
    return files


def go_image(build, package, image, modules):
    path = build / "bin" / package
    check(not path.is_symlink() and path.read_bytes() == image and image.startswith(b"\x7fELF"), package)
    for service in RPC:
        for name in (f"Register{service}Server", f"New{service}Client", f"/management.{service}/"):
            check(name.encode() not in image, "retired RPC entry " + name)
    if package == "netbranch-request":
        return {"source": NATIVE + "request.cpp"}
    lines = subprocess.check_output(["go", "version", "-m", path], text=True).splitlines()
    records = [line.split() for line in lines[1:]]
    main = {"netbranch-mesh": "management/tools/mesh",
            "netbranch-mesh-agent": "client/cmd/mesh-agent"}.get(package, "client/cmd/mesh-role")
    check(records[:2] == [["path", MODULE + "/" + main], ["mod", MODULE, "(devel)"]], "wrong main")
    deps = []
    for kind, *fields in records[2:]:
        if kind == "build":
            continue
        check(kind == "dep" and len(fields) == 3 and modules.get(fields[0]) == fields[1:], "unpinned module")
        deps.append(fields[0])
    sources = re.findall(re.escape(MODULE.encode()) + rb"/([A-Za-z0-9_./-]+\.go)\x00", image)
    dirs = {str(Path(p.decode()).parent) for p in sources}
    allowed = {main, "shared/mesh"}
    if package == "netbranch-mesh":
        allowed.update((SERVER.rstrip("/"), SERVER + "feed", SERVER + "exchange"))
        # Revision 07 centralizes deferred rollback. Require the new directory
        # only for builds whose source manifest includes the reviewed helper.
        helper = SERVER + "internal/txguard/rollback.go"
        manifest = pins((build / "SOURCES.sha256").read_bytes())
        if helper in manifest:
            check(manifest[helper] == "70d5f15af249f2875e391cb9b9e91ac0092048b09a7dd18fa4d30f962300187b",
                  "review transaction cleanup changes")
            allowed.add(SERVER + "internal/txguard")
    elif package == "netbranch-mesh-agent":
        allowed.update(("client/internal/meshagent", "client/internal/leaseguard", "client/internal/routemanager/routed",
                        "shared/management/endpoint", "shared/management/proto", "shared/management/networkmap/routed"))
        check(all(s.encode() in image for s in RPC + ("SSHConfig", "EndpointFrame")), "reinspect descriptors")
    else:
        allowed.update(("shared/mesh/maintenance", "shared/mesh/mobile"))
    check(dirs == allowed, "unreviewed linked source paths " + str(dirs ^ allowed))
    return {"go": lines[0].split()[-1], "main": main, "linked_source_directories": sorted(dirs), "modules": sorted(deps)}


def package_report(build, name, modules, embedded):
    deb = build / f"{name}_5.0.0_amd64.deb"
    control = archive(deb, True)
    hooks = set() if name == "netbranch-request" else {"postinst", "prerm"}
    check(set(control) == {"control"} | hooks and control["control"][0] == 0o644 and
          all(control[h][0] == 0o755 for h in hooks), "unexpected package hook")
    fields = control["control"][1].decode().splitlines()
    check({"Package: " + name, "Architecture: amd64", "Version: 5.0.0"} <= set(fields), "wrong package")
    files = archive(deb)
    doc = "usr/share/doc/" + name + "/"
    link, exe = "usr/bin/" + name, "usr/lib/netbranch/5.0.0/" + name
    check(files[link] == (0o777, "../" + exe[4:]), "wrong command")
    check(files[doc + "roles.json"][1] == (build / "roles.json").read_bytes(), "role declaration mismatch")
    image = files[exe][1]
    binary = go_image(build, name, image, modules)
    if name == "netbranch-mesh":
        for member, data in embedded.items():
            check(image.count(data) == 1, "missing or duplicate embedded " + member)
    active = {exe: 0o755}
    if name == "netbranch-mesh":
        active.update({"usr/lib/" + k + ".d/netbranch-mesh.conf": 0o644 for k in ("sysusers", "tmpfiles")})
    elif name == "netbranch-mesh-agent":
        active["usr/sbin/netbranch-mesh-resolver"] = 0o755
    elif name != "netbranch-request":
        active["usr/lib/sysusers.d/" + name + ".conf"] = 0o644
    services = {}
    for role in PACKAGES[name]:
        unit = "usr/lib/systemd/system/netbranch-" + role + ".service"
        active[unit] = 0o644
        rows = files[unit][1].decode().splitlines()
        command, = [line for line in rows if line.startswith("ExecStart=")]
        check(command.startswith("ExecStart=/" + link + " ") and "NoNewPrivileges=yes" in rows, unit)
        services[role] = [s for s in rows if s.startswith(("Exec", "User=", "ConditionPathExists=",
                                                           "LoadCredential=", "CapabilityBoundingSet="))]
    docs = {"INSTALL.md", "copyright", "roles.json", "SHA256SUMS"}
    docs.update({"netbranch-mesh": {"roles.sql", "AGPL-3", "README.md"}, "netbranch-request": set(),
                 "netbranch-mesh-agent": {"AGENT.md", "ENDPOINTS.md", "netbranch.conf",
                                          "unbound.apparmor"}}.get(name, {"ROLES.md"}))
    for key, (mode, body) in files.items():
        check(not re.search(r"/(?:netbranch-)?(?:" + "|".join(RETIRED) + r")([./-]|$)", key, re.I), key)
        if key.startswith(doc):
            rest = key[len(doc):]
            notice = re.fullmatch(r"toolchain/(?:[^/]+/copyright|go/(?:LICENSE|PATENTS))|third-party/(modules.json|.+/(AUTHORS|LICENSE(\.md|\.txt)?|PATENTS|NOTICE.txt))", rest)
            check(mode == 0o644 and (rest in docs or notice), key)
    check({k: v[0] for k, v in files.items() if k != link and not k.startswith(doc)} == active, "unexpected payload")
    check(all(doc + k in files for k in docs), "missing documentation")
    hashes = {k: digest(data) for k, (_, data) in files.items() if k not in (doc + "SHA256SUMS", link)}
    check(hashes == pins(files[doc + "SHA256SUMS"][1]), "invalid shipped sums")
    return {"deb_sha256": digest(deb.read_bytes()), "owned_paths": len(files), "command": link,
            "controls": {k: digest(v[1]) for k, v in control.items()}, "services": services,
            "active_sha256": {k: hashes[k] for k in active}, "binary": binary,
            "support_files": sorted(docs), "notice_files": len(files) - len(active) - 1 - len(docs)}, hashes


def words(found, expected):
    check(set(found) == set(expected.split()), "dispatch differs " + str(set(found) ^ set(expected.split())))
    return sorted(set(found))


def cases(text):
    return re.findall(r'"([^"]+)"', "\n".join(re.findall(r'^\s*case ("[^:\n]+"):', text, re.M)))


def declarations(source, manifest):
    def read(path):
        raw = (source / path).read_bytes()
        check(digest(raw) == manifest[path], "source drift " + path)
        return raw.decode()

    def server(path):
        return read(SERVER + path)

    def role(path):
        return read("client/cmd/mesh-role/" + path + "_linux.go")

    embedded = {k: server(k).encode() for k in EMBED}
    check(set(p.name for p in (source / SERVER / "site").iterdir()) == {"index.html", "manager.css", "manager.js"},
          "extra site asset")
    cli = read("management/tools/mesh/main.go")
    main = role("main")
    agent = read("client/internal/meshagent/control_linux.go")
    actions = "site.list site.plan site.reserve site.enroll site.rename site.transition service.publish service.withdraw " \
              "gateway.register gateway.verify gateway.isolate machine.register authority.suspend operation.status"
    routes = server("http.go") + server("manager.go") + read("shared/mesh/topology_wire.go")
    profile = read("client/internal/meshagent/profile_linux.go")
    for body in (profile, server("config.go"), role("profile")):
        check(".DisallowUnknownFields()" in body, "missing strict TOML decoder")
    for body in (profile, server("config.go"), server("reader.go"), server("submit.go"), main):
        check(".SchemaVersion" in body and ".Contract" in body, "missing profile gate")
    config = server("config.go")
    profiles = {"coordinator": config.split("type Authority struct")[0],
                "authority": config.split("type Authority struct")[1], "approval_client": server("submit.go"),
                "readers": server("reader.go"), "channel": server("exchange/client.go"),
                "agent": profile.split("type identity struct")[0],
                "local_zone": read("client/internal/routemanager/routed/local_linux.go"),
                "service_roles": role("profile")}
    keys = {k: sorted(set(re.findall(r'toml:"([a-z0-9_]+)', v))) for k, v in profiles.items()}
    for k, values in keys.items():
        check(values and (k in ("channel", "local_zone") or {"contract", "schema_version"} <= set(values)), k)
    check("//go:embed site/*" in server("manager.go") and
          "//go:embed schema.sql events.sql feed/schema.sql" in server("store.go"), "unexpected embedding")
    producers = {"operations.go": ["mesh.operation"], "schema.sql": ["mesh.outbox"],
                 "store.go": ["mesh_events.audit"], "feed/reader.go": ["mesh.feed_receipt", "mesh.grant_event"],
                 "machine.go": ["mesh.machine_attempt", "mesh.credential_history"]}
    for file, tables in producers.items():
        for table in tables:
            check("INSERT INTO " + table + "(" in server(file), "producer " + table)
    check("role=%s action=%s operation=%s applied" in main, "role journal missing")
    declared = {
        "coordinator_commands": words(cases(cli) + re.findall(r'args\[0\] == "([^"]+)"', cli),
                                      "version id submit readers trust digest plan apply verify status serve fingerprint project"),
        "request_commands": words(re.findall(r'op=="([^"]+)"', read(NATIVE + "request.cpp")), "version request install"),
        "agent_flags": words(re.findall(r'flag.String\("([^"]+)"', read("client/cmd/mesh-agent/main_linux.go")),
                             "action config confirm if-grant"),
        "agent_actions": words(cases(agent.split("func Execute(")[1]),
                               "init public attest run status pins login renew connect recover disconnect logout"),
        "local_commands": words(cases(main.split("func main()")[1]), "version serve submit"),
        "assignment_actions": words(cases(main.split("func main()")[0]), "enroll lookup prepare advance abort revoke"),
        "updater_actions": words(cases(role("fleet")), "stage activate result"),
        "coordinator_paths": words(re.findall(r'"(/[^"]*)"', routes),
                                   "/v5/live /v5/ready /v5/sites /v5/sites/manager.css /v5/sites/manager.js "
                                   "/v5/admin/preview /v5/admin/operations /v5/peer/identity /v5/peer/command"),
        "peer_actions": words(cases(server("peer.go")) + re.findall(r'r.Action == "([^"]+)"', server("peer.go")),
                              "login credential fetch ack logout"),
        "private_client_paths": words(re.findall(r'"(/[^"]*)"', server("exchange/client.go")),
                                      "/private/admin-decision /private/credential /private/credential-check "
                                      "/private/credential-status /private/poll /private/ack /private/snapshot /private/entitlements"),
        "site_actions": words(re.findall(r'<option value="([^"]+)"', server("site/index.html")), actions),
        "intent_actions": words(cases(server("protocol.go")), actions + " network.bootstrap"),
        "site_posts": words(re.findall(r'post\("([^"]+)"', server("site/manager.js")),
                            "/v5/admin/preview /v5/admin/operations"),
        "declared_sql_objects": sorted(re.findall(
            r"^CREATE ((?:CONSTRAINT |UNIQUE )?[A-Z]+ [a-z_0-9.]+)",
            "\n".join(server(s) for s in EMBED if s.endswith(".sql")), re.M)),
        "receipt_and_audit_inserts": producers, "local_journal": "role, action, operation, applied or denial",
        "toml_fields_by_source": keys,
        "profile_checks": "TOML unknown-field rejection, contract and schema gates in reviewed sources",
        "embedded_sha256": {k: digest(v) for k, v in embedded.items()}}
    return declared, embedded


def inspect(build, embedded):
    check({p.name for p in build.glob("*.deb")} == {name + "_5.0.0_amd64.deb" for name in PACKAGES},
          "wrong package set")
    sums = pins((build / "SHA256SUMS").read_bytes())
    for file in ("roles.json", "SOURCES.sha256", "MODULES.txt"):
        check(digest((build / file).read_bytes()) == sums["./" + file], "manifest drift " + file)
    roles = json.loads((build / "roles.json").read_bytes())
    check(set(roles["packages"]) == set(PACKAGES) and roles["contract"] == "netbranch-5.0" and
          roles["schema_version"] == 5 and not roles["fleet_ready"], "unexpected role set")
    raw = (build / "MODULES.txt").read_bytes()
    check(digest(raw) == "96bc69a51f29816c0b80def0c39fafedc8dee98d5ebf35c6724644a4040c2386", "review module changes")
    modules = {name: [version, pin] for name, version, pin in
               (line.split() for line in raw.decode().splitlines()[1:])}
    packages, files = {}, {}
    for name in PACKAGES:
        packages[name], members = package_report(build, name, modules, embedded)
        check(packages[name]["deb_sha256"] == sums[f"./{name}_5.0.0_amd64.deb"], "archive drift " + name)
        check(not files.keys() & members.keys(), "shared package member")
        files.update(members)
    check({m for p in packages.values() for m in p["binary"].get("modules", [])} == modules.keys(), "module set")
    return packages, files, modules


def report(source, current, guest):
    check(not current.samefile(guest), "provide separate archives")
    manifest = pins((current / "SOURCES.sha256").read_bytes())
    previous = pins((guest / "SOURCES.sha256").read_bytes())
    declared, embedded = declarations(source, manifest)
    packages, files, modules = inspect(current, embedded)
    installed, before, _ = inspect(guest, embedded)
    changes = {p for p in files if files[p] != before[p]}
    exe = "usr/lib/netbranch/5.0.0/netbranch-mesh"
    check(files.keys() == before.keys() and changes <= {exe, "usr/share/doc/netbranch-mesh/README.md"},
          "unexpected guest difference")
    for name in PACKAGES:
        a, b = packages[name], installed[name]
        if name != "netbranch-mesh":
            check(a == b, "guest package differs " + name)
        for key in ("controls", "services", "binary", "owned_paths", "command"):
            check(a[key] == b[key], "guest surface differs " + name + " " + key)
    delta = sorted(p for p in previous.keys() | manifest.keys() if previous.get(p) != manifest.get(p)
                   and not p.endswith("_test.go") and "/testdata/" not in p)
    # These two reviewed coordinator outputs differ in response reconciliation,
    # OpenSSH policy and site readback. Do not accept other executable drift.
    if exe in changes:
        check(before[exe] == "6cf48c684ddddd19bc54f167194f7461552c5b0ad41caf2cd1c324060554f19a" and
              files[exe] == "c31d87bb32b28b4c2646660f385156d85ebe3368ffecfe2a9a6ee936164818c4",
              "review coordinator changes")
    check(set(delta) <= {SERVER + k for k in ("machine.go", "operations.go", "station.go", "fixture_site.go", "README.md")},
          "review changed input " + str(delta))
    return {"packages": packages, "module_pins": modules, "declarations": declared,
            "source_manifest_sha256": {"current": digest((current / "SOURCES.sha256").read_bytes()),
                                       "guest": digest((guest / "SOURCES.sha256").read_bytes())},
            "guest_comparison": {"guest_deb_sha256": {k: v["deb_sha256"] for k, v in installed.items()},
                                 "changed_payloads_except_sums": {k: {"guest": before[k], "current": files[k]} for k in changes},
                                 "changed_sources_excluding_tests_and_testdata": delta,
                                 "identical_archives": sorted(k for k in PACKAGES if packages[k] == installed[k])},
            "excluded_command_and_package_names": RETIRED,
            "descriptor_residue": {"package": "netbranch-mesh-agent", "generated_services": RPC,
                                   "message": "SSHConfig", "absent": "generated service constructors, registration names and method paths"},
            "scope": "Static Debian archive and explicit dispatch checks. Descriptor names persist in the shared protobuf package. "
                     "No runtime reachability proof, dependency call graph or claim of identical coordinator behavior."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("current", type=Path)
    parser.add_argument("guest", type=Path)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[3])
    args = parser.parse_args()
    print(json.dumps(report(args.source, args.current.resolve(), args.guest.resolve()), sort_keys=True, indent=2))
