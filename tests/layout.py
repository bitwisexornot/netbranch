# layout.py|tests/layout.py|rev 1.0.0
"""Read-only checks for local imports, source boundaries, links and lab topology."""
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import sys
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
MODULE = "github.com/bitwisexornot/netbranch/"
RESTRICTED = (
    "management/", "services/composition/combined/", "services/edge/proxy/",
    "services/transport/relay/", "services/transport/signal/", "tools/idp-migrate/",
)
IMPORT = re.compile(r'^\s*(?:import\s+)?(?:\w+\s+|[.]\s+)?["`]' + re.escape(MODULE) + r'([^"`]+)["`]', re.M)


def imports(paths, errors):
    packages = {path.parent for path in paths}
    edges = 0
    for path in paths:
        owner = path.relative_to(ROOT).as_posix()
        tests = owner.startswith("tests/") or owner.endswith("_test.go") or "/test/" in owner
        for dep in IMPORT.findall(path.read_text()):
            edges += 1
            if ROOT / dep not in packages:
                errors.append(f"{owner} references missing package {dep}")
            if "/internal/" in dep and not owner.startswith(dep.split("/internal/")[0] + "/"):
                errors.append(f"{owner} imports internal package {dep} outside its domain")
            if (not tests and not owner.startswith(RESTRICTED)
                    and (dep + "/").startswith(RESTRICTED)):
                errors.append(f"{owner} imports separately licensed package {dep}")
    print(f"Inspected {edges} local import references in {len(paths)} Go files")


def links(paths, errors):
    count = 0
    for path in paths:
        document = re.sub(r'^`{3}.*?^`{3}', '', path.read_text(), flags=re.S | re.M)
        for target in re.findall(r'\]\(([^()\s]+)\)', document):
            url = urlsplit(target)
            if url.scheme or url.netloc or not url.path or url.path.startswith('/'):
                continue
            resolved = (path.parent / unquote(url.path)).resolve()
            if not resolved.is_relative_to(ROOT) or not resolved.exists():
                errors.append(f"{path.relative_to(ROOT)} broken link {target}")
            count += 1
    print(f"Inspected {count} local links in {len(paths)} documents")


def contracts(errors):
    native = ROOT / "tests/integration/native"
    pins = json.loads((native / "contract-pins-07.json").read_bytes())
    for name, digest in pins.items():
        if name.startswith(("include/", "bin/")):
            continue
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != digest:
            errors.append(f"retained contract input drift at {name}")
    role_data = json.loads((ROOT / 'installers/native/mesh/roles.json').read_bytes())
    roles = runpy.run_path(str(ROOT / "installers/install"))
    if set(roles["PACKAGES"].values()) != set(role_data["packages"]):
        errors.append('installer and native package rosters differ')
    if (role_data.get("primary"), role_data.get("ubuntu"), role_data["debian"]) != ("ubuntu", "26.04", 13):
        errors.append('unexpected platform contract')
    runner = runpy.run_path(str(ROOT / "tests/labs/qemu/run.py"))
    plans = sorted((ROOT / "examples/labs/qemu").glob("*.json"))
    if not plans or not any(p.name == "installer-packages-pair.json" for p in plans):
        errors.append("missing installer QEMU topologies")
    for path in plans:
        runner["load_topology"](path)
    print(f"Inspected package roster, retained generator inputs and {len(plans)} QEMU topologies")


def archives(errors):
    """Check archived bytes without executing historical code or following links."""
    seen = set()
    originals = set()
    with (ROOT / "retired/INVENTORY.tsv").open(newline="") as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            name = row["archived_path"]
            original = row["source_path"]
            path = ROOT / name
            if (name in seen or original in originals or not name.startswith("retired/")
                    or not path.resolve().is_relative_to(ROOT / "retired")
                    or path.resolve() != path or not path.is_file()
                    or hashlib.sha256(path.read_bytes()).hexdigest() != row["sha256"]):
                errors.append(f"archived file mismatch or duplicate: {name}")
            seen.add(name)
            originals.add(original)
    if not seen:
        errors.append("empty archive inventory")
    print(f"Inspected {len(seen)} archived files")


def main():
    files = []
    for directory, dirs, names in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in {".git", "vendor", "node_modules", "__pycache__"}
                   and not (Path(directory) == ROOT and d == "retired")]
        files.extend(Path(directory) / name for name in names)
    errors = []
    imports([p for p in files if p.suffix == ".go"], errors)
    links([p for p in files if p.suffix.lower() == ".md"], errors)
    contracts(errors)
    archives(errors)
    for message in sorted(errors):
        print(message, file=sys.stderr)
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
