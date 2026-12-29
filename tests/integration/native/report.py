# report.py|tests/integration/native/report.py|rev 5.0.0
"""Compare two native build roots and attribute request archive members.

Reads GNU ld maps, GNU ar archives and Ubuntu 26.04 or Debian 13 amd64 build artifacts.
Never runs a program under review. Use with tests/integration/native/inventory.py, which
reconciles the packaged payloads, modules and direct ELF imports.
"""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import subprocess


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def commitment(index):
    raw = json.dumps(index, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def compiler_major():
    major = subprocess.check_output(["g++", "-dumpversion"], text=True).strip()
    require(major in {"14", "15"}, "unsupported GCC runtime archive")
    return major


def notice_files(role, goroot):
    docs = Path("/usr/share/doc")
    files = {"libc6-dev/copyright": docs / "libc6-dev/copyright"}
    if role == "netbranch-request":
        for package in (f"gcc-{compiler_major()}-base", "libssl3t64"):
            files[package + "/copyright"] = docs / package / "copyright"
    elif (goroot / "LICENSE").is_file():
        files["go/LICENSE"] = goroot / "LICENSE"
        if (goroot / "PATENTS").is_file():
            files["go/PATENTS"] = goroot / "PATENTS"
    else:
        for package in ("golang-1.26-go", "golang-1.26-src"):
            files[package + "/copyright"] = goroot.parent.parent / "share/doc" / package / "copyright"
    return {name: sha(file) for name, file in files.items()}


def package(build, role, goroot):
    directory = build / "debian" / role
    docs = Path("usr/share/doc") / role / "toolchain"
    expected = notice_files(role, goroot)
    paths = [file for file in (directory / docs).rglob("*") if file.is_file()]
    actual = {file.relative_to(directory / docs).as_posix(): sha(file) for file in paths}
    require(expected == actual and not any(p.is_symlink() for p in paths), "distribution notice mismatch")
    manifest = (build / (role + ".sha256")).read_text().splitlines()
    for name, value in actual.items():
        require(f"{value}  {docs / name}" in manifest, "notice omitted from package manifest")
    image = sha(build / "bin" / role)
    require(image == sha(directory / "usr/bin" / role), "package executable mismatch")
    return {"executable_sha256": image, "distribution_notices": actual,
            "deb_sha256": sha(build / (role + "_5.0.0_amd64.deb"))}


def archive_inputs(path, members):
    # Only a unique member name is attributable from the GNU ld map.
    available = Counter(subprocess.check_output(["ar", "t", path], text=True).splitlines())
    require(all(available[name] == 1 for name in members), "missing or ambiguous archive member")
    return {"archive_sha256": sha(path), "members": sorted(members), "count": len(members)}


def link(build, source, manifest):
    image = build / "bin/netbranch-request"
    raw = image.with_suffix(".map").read_text()
    require(raw.startswith("Archive member included") and
            re.findall(r"^OUTPUT\(([^ ]+) elf64-x86-64\)$", raw, re.M) == [str(image)],
            "unexpected map or output")
    inputs = {Path(line).resolve(strict=True) for line in re.findall(r"^LOAD (.+)$", raw, re.M)}
    obj = image.with_suffix(".o")
    require(obj in inputs, "request object absent from map")
    roots = (Path("/usr/lib"), Path("/usr/lib64"))
    require(all(p == obj or any(p.is_relative_to(d) for d in roots) for p in inputs),
            "unreviewed linker input")
    groups = defaultdict(set)
    for name, member in re.findall(r"^(/[^\s()]+\.a)\(([^)]+)\)", raw, re.M):
        path = Path(name).resolve(strict=True)
        require(path in inputs, "archive absent from LOAD")
        groups[path].add(member)
    gcc = Path("/usr/lib/gcc/x86_64-linux-gnu") / compiler_major()
    require({gcc / "libstdc++.a", gcc / "libgcc_eh.a"} <= groups.keys(),
            "expected static runtime members absent")
    # The dependency rule uses the trusted build's nb-cert working directory.
    text = image.with_suffix(".d").read_text().replace("\\\n", " ")
    target, deps = text.split(": ", 1)
    require(target == str(obj), "dependency rule does not describe the retained object")
    headers = {}
    for token in deps.split():
        path = (source / "tools/pki/nb-cert" / token).resolve(strict=True)
        if path.is_relative_to(source):
            label = path.relative_to(source).as_posix()
            require(label in manifest, "repository compile input absent from source manifest")
        else:
            require(path.is_relative_to("/usr/include") or path.is_relative_to(gcc) or path.is_relative_to("/usr/lib/linux/uapi/x86"),
                    "unreviewed compiler include")
            label = str(path)
        headers[label] = sha(path)
    require({"installers/native/mesh/request.cpp", "tools/pki/nb-cert/pki.hpp", "tools/pki/nb-cert/vault.hpp"}
            <= headers.keys(), "missing request input")
    return {"object_sha256": sha(obj), "compile_inputs": len(headers),
            "compile_inputs_sha256": commitment(headers),
            "loaded": {str(p): sha(p) for p in inputs if p != obj},
            "static_selection": {str(p): archive_inputs(p, members) for p, members in groups.items()}}


def verified(root, index):
    result = {}
    for line in index.read_text().splitlines():
        value, name = line.split("  ", 1)
        path = root / name
        require(path.is_relative_to(root) and not Path(name).is_absolute()
                and path.resolve(strict=True) == path and path not in result and sha(path) == value,
                "invalid manifest entry " + name)
        result[path] = value
    return {path.relative_to(root).as_posix(): value for path, value in result.items()}


def report(build, goroot, source):
    roles = set(json.loads((build / "roles.json").read_text())["packages"])
    expected = {"netbranch-" + r for r in ("mesh", "mesh-agent", "request", "mobile-client",
                                             "device-manager", "fleet-updater")}
    require(roles == expected, "unexpected native role set")
    sums = verified(build, build / "SHA256SUMS")
    required = {"install", "SOURCES.sha256", "roles.json", "MODULES.txt", "BUILD.txt", "bin/netbranch-request.d",
                "bin/netbranch-request.o", "bin/netbranch-request.map"}
    for role in roles:
        required.update(("bin/" + role, role + ".sha256", role + "_5.0.0_amd64.deb"))
    require(required <= sums.keys(), "incomplete build manifest")
    manifest = verified(source, build / "SOURCES.sha256")
    require({"go.mod", "go.sum", "installers/native/build.sh", "installers/install",
             "installers/native/mesh/toolchain-notices.py"} <= manifest.keys(),
            "incomplete source manifest")
    return {"sources_sha256": sums["SOURCES.sha256"], "source_files": len(manifest),
            "modules_sha256": sums["MODULES.txt"],
            "request": link(build, source, manifest),
            "packages": {r: package(build, r, goroot) for r in sorted(roles)}}

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[3])
    parser.add_argument("--compare", type=Path)
    parser.add_argument("--other-source", type=Path)
    args = parser.parse_args()
    root = Path(subprocess.check_output(["go", "env", "GOROOT"], text=True).strip()).resolve(strict=True)
    first = args.build.resolve(strict=True)
    source = args.source.resolve(strict=True)
    data = report(first, root, source)
    if args.compare:
        second = args.compare.resolve(strict=True)
        require(not first.samefile(second), "select separate output roots")
        other = (args.other_source or source).resolve(strict=True)
        require(data == report(second, root, other), "source, compiler input, binary, notice or package drift")
    data["independent_outputs_compared"] = bool(args.compare)
    print(json.dumps(data, indent=2, sort_keys=True))
