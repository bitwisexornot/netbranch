# configuration_inventory.py|tools/configuration_inventory.py|rev 1.1.1
"""Refresh the tracked configuration index without consulting live host files."""
import argparse
from collections import Counter
from pathlib import Path
import re
import runpy
import subprocess

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "docs/installation"
PATTERN = re.compile(
    r"\.(?:toml|cfg|ini|conf|cnf|config|env|jsonc?|ya?ml|xml|properties|plist|"
    r"service|timer|socket|path|mount|target|network|netdev|link|rules|policy|nft|caddyfile|"
    r"desktop|list|sources|invite|key|pem|crt|pgpass|sysconfig|hba|dconf|params|prefs|"
    r"preset|apparmor|mobileconfig|reg|adml|admx|manifest|rc|nsi|nsis|nsh|wxs|kts|prettierrc|"
    r"logrotate|editorconfig|gitattributes|gitmodules)(?:\.[^.]+)*$", re.I)



def extra(path):
    return (path.startswith("examples/installers/generated/") and not path.endswith(".md")
            or path.endswith(("netbranch-ui.rb.tmpl", "test_data/sample_key", "test_data/sample_key.pub")))


def classify(path):
    p = Path(path)
    if path.startswith("examples/client/policy/"):
        return "endpoint policy"
    if path.startswith("examples/installers/generated/"):
        return "rendered example"
    if path.startswith("examples/installers/"):
        if p.name in {"station-csr.toml", "station-agent.toml", "coordinator.toml", "machine-client.toml",
                      "mobile-client.toml", "human-client.toml", "fleet-updater.toml", "device-manager.toml"}:
            return "legacy recipe"
        if p.name in {"build.invite", "wave.link"}:
            return "synthetic enrollment"
        if p.name == "migration.toml":
            return "migration review"
        return "host recipe"
    if path.startswith(("installers/native/mesh/", "installers/packaging/")):
        return "package or legacy"
    if path.startswith("installers/"):
        return "installer input"
    if path.startswith(("examples/observability/", "examples/pki/", "examples/proxy/")):
        return "external integration"
    if path.startswith(("examples/", "services/", "management/", "tools/")):
        return "component or integration"
    if path.startswith("client/"):
        return "client assets"
    return "engineering"


def additional():
    # Import only the static path sets. The unittest entry point remains inactive.
    constants = runpy.run_path(str(ROOT / "tests/installers/file_matrix_test.py"))
    groups = ("CENTRAL", "FIREWALL", "DNS", "HTTPS", "AGENT")
    rows = ["selection\tdestination\towner\tgroup\tmode\tstage"]
    def add(kind, name):
        user, group, mode = "root", "root", "0644"
        if name.startswith("etc/netbranch/secrets/mesh/"):
            user = group = "netbranch-mesh"
            mode = "0400"
        elif name in ("etc/netbranch/central.toml", "etc/netbranch/signal.toml", "etc/netbranch/relay.toml"):
            group = "netbranch-" + ("mesh" if name.endswith("central.toml") else Path(name).stem)
            mode = "0640"
        elif name in ("etc/netbranch/agent.toml", "etc/netbranch/secrets/agent/build.invite",
                      "etc/netbranch/firewall.nft"):
            mode = "0600"
        elif name == "etc/caddy/netbranch.Caddyfile":
            group, mode = "netbranch-caddy", "0640"
        elif name == "etc/netbranch/proxy.Caddyfile":
            mode = "0640"
        elif name == "etc/powerdns/pdns-netbranch.conf":
            group, mode = "pdns", "0640"
        elif name == "usr/local/bin/netbranch":
            mode = "0755"
        stage = "native deployment"
        if name.endswith("zones.sql"):
            stage = "seed transaction only"
        elif kind == "dns" and "95-netbranch" not in name:
            stage = "PowerDNS provisioning"
        elif kind == "https" and "95-netbranch" not in name:
            stage = "Caddy provisioning"
        rows.append("\t".join((kind, "/" + name, user, group, mode, stage)))
    for name in groups:
        for path in sorted(constants[name]):
            add(name.lower(), path)
    add("existing ingress", "etc/netbranch/proxy.Caddyfile")
    add("machine agent", "etc/netbranch/secrets/agent/build.invite")
    add("human agent", "usr/local/bin/netbranch")
    return {"configuration-render.tsv": rows}


def paths():
    raw = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
    for name in sorted(set(raw.decode().split("\0")) - {""}):
        if name.startswith("docs/installation/configuration-"):
            continue
        if (PATTERN.search(Path(name).name) or extra(name) or
                Path(name).name in {"go.mod", "go.sum", "robots.txt", "debian-amd64.lock", "Caddyfile"}):
            if any(c in name for c in "\t\r\n"):
                raise ValueError("Invalid path for TSV")
            yield name


def disposition(name):
    parts = Path(name).parts
    # The installer reads this pin directly when selecting the Caddy source.
    if name == "third_party/caddy/source.toml":
        return "installer input"
    if "third_party" in parts or "vendor" in parts or "node_modules" in parts:
        return "dependency"
    if parts[0] == "retired":
        return "retired"
    if {"test", "tests", "testdata", "test_data", "fixtures", "golden", "testing", "labs", "benchmarks"} & set(parts):
        return "test or lab"
    if Path(name).name in {"go.mod", "go.sum", "debian-amd64.lock", ".prettierrc"}:
        return "engineering"
    if name.startswith((".github/", ".git", ".go", ".editorconfig", ".coderabbit", "LICENSES/")):
        return "engineering"
    return classify(name)


def main():
    options = argparse.ArgumentParser(description=__doc__)
    options.add_argument("--check", action="store_true", help="exit nonzero on inventory drift")
    options.add_argument("--list-dependencies", action="store_true",
                         help="list dependency candidates on stdout without changing the indexes")
    args = options.parse_args()
    rows = [(disposition(p), p) for p in paths()]
    if args.list_dependencies:
        for kind, path in rows:
            if kind == "dependency":
                print(path)
        return
    counts = Counter(label for label, _ in rows)
    print(len(rows), "configuration candidates including dependencies")
    for label, count in sorted(counts.items()):
        print(f"{count:5d}  {label}")
    # Dependencies belong to the vendor build. Count them without copying their trees.
    index = ["disposition\trepository_path"]
    index.extend(f"{kind}\t{path}" for kind, path in rows if kind != "dependency")
    outputs = {"configuration-files.tsv": index, **additional()}
    if not args.check:
        OUTPUT.mkdir(parents=True, exist_ok=True)
    for name, lines in outputs.items():
        dest = OUTPUT / name
        body = ("\n".join(lines) + "\n").encode()
        if args.check:
            if not dest.is_file() or dest.read_bytes() != body:
                raise SystemExit(f"Inventory drift in {dest.relative_to(ROOT)}")
        else:
            dest.write_bytes(body)


if __name__ == "__main__":
    main()
