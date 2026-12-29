# inventory.py|tests/integration/native/inventory.py|rev 1.2.0
r"""Produce deterministic, offline Linux binary and Go module evidence.

With Python 3.11+, readelf and the pinned local Go toolchain on PATH, run
from the directory containing the offline module cache and package build.

    python3 -IB tests/integration/native/inventory.py --cache cache/pkg/mod \
      --pins build/MODULES.txt --debian build --go build/bin/server \
      --elf build/bin/helper > inventory.json

Repeat --go for each Go ELF and --elf for each native ELF. Supply a complete
MODULES.txt or a focused go.sum whose non-go.mod lines exactly match the
embedded dependencies. The cache must include module ZIPs and source trees.
Optional --debian requires dpkg-deb. It compares the archive's control and
payload entries with the staged tree, roles and build checksums.
Use --manifest ROOT SUMS to check a separate staged file list. No executable
under review is invoked. The default format preserves the original direct
dependency and module-root report. Add --debian-go-root TOOL for the unpacked
Debian Go 1.26 amd64 packages. Select --ubuntu26-sysroot ROOT for Ubuntu
26.04 amd64 with GCC 15, or --debian13-sysroot ROOT for Debian 13 with GCC 14.
Each of these options enables the extended notice scan.

    python3 -IB tests/integration/native/inventory.py --cache cache/pkg/mod \
      --pins build/MODULES.txt --debian build --require-notices --debian-go-root tool \
      --debian13-sysroot / --go build/bin/netbranch-mesh \
      --go build/bin/netbranch-mesh-agent --elf build/bin/netbranch-request \
      > inventory.json

The native profile follows DT_NEEDED in the specified build tree and
records candidate inputs to the static C++ runtime link. Package names
select copyright documents explicitly. No target loading, ldd, compiler
execution, package ownership inference or legal classification is used.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile
import zipfile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_manifest(root, manifest):
    root = root.resolve(strict=True)
    entries = {}
    for line in manifest.read_text().splitlines():
        value, name = line.split("  ", 1)
        path = (root / name).resolve(strict=True)
        require(path.is_relative_to(root) and path not in entries and digest(path) == value,
                f"invalid manifest entry {name}")
        entries[path] = value
    require(entries, "empty manifest")
    return entries


def notice(name):
    return re.fullmatch(r"(?:licen[cs]e|copying|notice|copyright|patents|authors)(?:[.-].*)?",
                        Path(name).name, re.IGNORECASE) is not None


def source_licenses(cache, module, version, pin, extended):
    # This build only admits canonical lowercase module cache paths.
    require(re.fullmatch(r"[a-z0-9._/-]+", module) and
            not set(module.split("/")) & {"", ".", ".."} and
            re.fullmatch(r"v[0-9][a-z0-9.+-]*", version), "unsupported cache path")
    prefix = f"{module}@{version}/"
    archive = cache / "cache/download" / module / "@v" / (version + ".zip")
    # Recompute the Go dirhash.Hash1 summary of the cached module ZIP.
    summary = hashlib.sha256()
    licenses, notices = {}, {}
    with zipfile.ZipFile(archive) as bundle:
        files = bundle.namelist()
        require(len(files) == len(set(files)), "duplicate ZIP entry")
        for name in sorted(files):
            require(name.startswith(prefix) and "\n" not in name, "invalid ZIP entry")
            with bundle.open(name) as stream:
                value = hashlib.file_digest(stream, "sha256").hexdigest()
            summary.update(f"{value}  {name}\n".encode())
            leaf = name.removeprefix(prefix)
            if extended and not name.endswith("/") and notice(leaf):
                notices[leaf] = value
            if leaf.startswith("LICENSE") and "/" not in leaf:
                licenses[leaf] = value
    require("h1:" + base64.b64encode(summary.digest()).decode() == pin, f"module mismatch {module}")
    local = {p.name: digest(p) for p in (cache / prefix).glob("LICENSE*") if p.is_file()}
    require(licenses and local == licenses, f"license mismatch {module}")
    record = {"version": version, "h1": pin, "license_sha256": licenses}
    if extended:
        root = cache / prefix
        cached = {p.relative_to(root).as_posix(): digest(p) for p in root.rglob("*")
                  if notice(p.name) and p.is_file() and not p.is_symlink()}
        require(cached == notices, f"source notice mismatch {module}")
        record["source_notices_sha256"] = notices
    return record


def go_info(binary, pins, seen, main):
    lines = subprocess.check_output(["go", "version", "-m", binary.resolve()], text=True).splitlines()
    result = {"toolchain": lines[0].rsplit(": ", 1)[1], "modules": []}
    for line in lines[1:]:
        fields = line.split()
        if not fields:
            continue
        if fields[0] == "path":
            result["package"] = fields[1]
        elif fields[0] == "mod":
            result["main_module"] = fields[1]
        elif fields[0] == "dep":
            _, module, version, pin = fields
            require(pins.get(module) == (version, pin), f"unmatched dependency {module}")
            seen.add(module)
            result["modules"].append(module)
        elif fields[0] == "=>":
            raise ValueError("module replacements require separate review")
    require(result.get("package") and result.get("main_module") and
            (not main or main == result["main_module"]), "main module mismatch")
    return result


def archive_entries(archive, tree, control):
    # Stream without extracting files or invoking maintainer scripts.
    directory = tree / "DEBIAN" if control else tree
    flag = "--ctrl-tarfile" if control else "--fsys-tarfile"
    expected = {p.relative_to(directory).as_posix(): p for p in directory.rglob("*")
                if control or p.relative_to(directory).parts[0] != "DEBIAN"}
    expected["."] = directory
    count = len(expected)
    with subprocess.Popen(["dpkg-deb", flag, archive.resolve()], stdout=subprocess.PIPE) as proc:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tar:
            for member in tar:
                key = member.name.removeprefix("./")
                source = expected.pop(key, None)
                require(source is not None and member.uid == member.gid == 0,
                        f"unexpected entry, duplicate or wrong owner: {key}")
                require(member.mode == source.lstat().st_mode & 0o7777, f"mode mismatch: {key}")
                if source.is_symlink():
                    require(member.issym() and member.linkname == str(source.readlink())
                            and source.resolve(strict=True).is_relative_to(directory.resolve()),
                            f"link mismatch: {key}")
                elif source.is_dir():
                    require(member.isdir(), f"directory mismatch: {key}")
                else:
                    require(source.is_file() and member.isfile() and member.size == source.stat().st_size,
                            f"file mismatch: {key}")
                    hasher = hashlib.sha256()
                    with tar.extractfile(member) as data:
                        for block in iter(lambda: data.read(131072), b""):
                            hasher.update(block)
                    require(hasher.hexdigest() == digest(source), f"content mismatch: {key}")
        proc.stdout.read()
        require(proc.wait() == 0 and not expected, f"incomplete archive: {archive.name}")
    return count


def debian(root, binaries, pins):
    sums = check_manifest(root, root / "SHA256SUMS")
    roles = root / "roles.json"
    declared = json.loads(roles.read_text())
    require(set(declared["packages"]) == set(binaries) and pins.resolve() in sums,
            "package roster or pins mismatch")
    for name, binary in binaries.items():
        tree = root / "debian" / name
        docs = tree / "usr/share/doc" / name
        files = check_manifest(tree, docs / "SHA256SUMS")
        manifest_hash = sums[(root / (name + ".sha256")).resolve()]
        require(digest(docs / "SHA256SUMS") == manifest_hash, "package manifest mismatch")
        installed = (tree / "usr/bin" / name).resolve(strict=True)
        require(files[installed] == sums[installed] == binary["sha256"] and
                files[(docs / "roles.json").resolve()] == sums[roles.resolve()], "staged binary or roles mismatch")
        control = (tree / "DEBIAN/control").read_text()
        fields = dict(line.split(": ", 1) for line in control.splitlines() if ": " in line)
        require(fields["Package"] == name and fields["Architecture"] == declared["architecture"],
                "control identity mismatch")
        archive = f"{name}_{fields['Version']}_{fields['Architecture']}.deb"
        binary["debian"] = {
            "archive": archive, "archive_sha256": sums[(root / archive).resolve()],
            "control_entries": archive_entries(root / archive, tree, True),
            "payload_entries": archive_entries(root / archive, tree, False),
            "installed_path": "/" + installed.relative_to(tree.resolve()).as_posix(),
            "depends": fields["Depends"], "manifest_sha256": manifest_hash,
            "notices_sha256": {p.name: h for p, h in files.items() if p.parent == docs.resolve()
                               and (p.name == "copyright" or p.name.startswith(("LICENSE", "AGPL-")))},
        }
    return {"roles": declared, "roles_sha256": digest(roles), "build_manifest_sha256": digest(root / "SHA256SUMS")}


def image_file(root, relative):
    path = (root / relative).resolve(strict=True)
    require(path.is_relative_to(root) and path.is_file(), f"unexpected build file {relative}")
    return path


def component(root, relative, doc):
    return {"file": relative, "sha256": digest(image_file(root, relative)),
            "copyright": doc, "copyright_sha256":
            digest(image_file(root, f"usr/share/doc/{doc}/copyright"))}


def go_profile(root, binaries):
    root = root.resolve(strict=True)
    lib = "usr/lib/go-1.26"
    version = image_file(root, lib + "/VERSION").read_text().splitlines()[0]
    require({b["go"]["toolchain"] for b in binaries.values() if "go" in b} == {version},
            "Go package version differs from embedded versions")
    src = root / "usr/share/go-1.26/src"
    require(src.resolve(strict=True).is_relative_to(root), "Go source outside package tree")
    notices = {p.relative_to(src).as_posix(): digest(image_file(root, p.relative_to(root)))
               for p in src.rglob("*") if notice(p.name) and p.is_file()}
    require(notices, "empty Go source notice scan")
    tools = ["bin/go"] + ["pkg/tool/linux_amd64/" + tool for tool in ("asm", "cgo", "compile", "link")]
    return {"version": version,
            "tool_sha256": {tool: digest(image_file(root, lib + "/" + tool)) for tool in tools},
            "copyright_sha256": {p: digest(image_file(root, f"usr/share/doc/{p}/copyright"))
                                 for p in ("golang-1.26-go", "golang-1.26-src")},
            "source_notices_sha256": notices,
            "scope": "Entire unpacked Go source tree including command tools and tests."}


def elf_info(path):
    dynamic = subprocess.check_output(["readelf", "-dW", path.resolve()], text=True)
    libs = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", dynamic)
    require(len(libs) == dynamic.count("(NEEDED)") and all("/" not in lib for lib in libs),
            "unresolved or path-based NEEDED entry")
    return libs, dynamic


def native_profile(root, binaries, ubuntu=False):
    version, distribution = (15, "Ubuntu 26.04") if ubuntu else (14, "Debian 13")
    # This explicit ABI and document map is for the selected amd64 build.
    # A newly linked library needs a reviewed mapping before publication.
    docs = {"ld-linux-x86-64.so.2": "libc6", "libc.so.6": "libc6", "libcrypto.so.3": "libssl3t64",
            "libz.so.1": "zlib1g", "libzstd.so.1": "libzstd1"}
    root = root.resolve(strict=True)
    lib = "usr/lib/x86_64-linux-gnu/"
    gcc = f"usr/lib/gcc/x86_64-linux-gnu/{version}/"
    graph = {}
    for binary in binaries.values():
        pending = set(binary["elf_needed"])
        reached = set()
        while pending:
            name = pending.pop()
            if name in reached:
                continue
            require(name in docs, f"unmapped runtime library {name}")
            if name not in graph:
                needed, dynamic = elf_info(image_file(root, lib + name))
                require(re.findall(r"\(SONAME\).*?\[([^\]]+)\]", dynamic) == [name] and
                        "(RPATH)" not in dynamic and "(RUNPATH)" not in dynamic,
                        f"unexpected SONAME or search path {name}")
                graph[name] = component(root, lib + name, docs[name])
                graph[name]["elf_needed"] = needed
            reached.add(name)
            pending.update(graph[name]["elf_needed"])
        binary["build_image_elf_closure"] = sorted(reached)
    runtime = [component(root, gcc + f, f"libgcc-{version}-dev")
               for f in ["libgcc.a", "libgcc_eh.a", "crtbeginS.o", "crtendS.o"]]
    runtime.append(component(root, gcc + "libstdc++.a", f"libstdc++-{version}-dev"))
    runtime += [component(root, lib + f, "libc6-dev")
                for f in ["Scrt1.o", "crti.o", "crtn.o", "libc_nonshared.a"]]
    tools = {"gcc": f"gcc-{version}", "g++": f"g++-{version}", "as": "binutils", "ld": "binutils",
             "make": "make", "dpkg-deb": "dpkg"}
    return {"elf_libraries": graph, "static_link_candidates": runtime,
            "tools": [component(root, "usr/bin/" + name, doc) for name, doc in tools.items()],
            "scope": f"{distribution} amd64 build image. Document names are explicit references. "
                     f"Static inputs are GCC {version} candidates for the request utility. No linker map was supplied."}


def compare_notices(root, binaries, modules, required):
    # A combined notices file can satisfy multiple attributions without any
    # byte-for-byte match. Report the comparison without interpreting it.
    for name, binary in binaries.items():
        if "go" not in binary:
            continue
        docs = root / "debian" / name / "usr/share/doc" / name
        hashes = {digest(p) for p in docs.rglob("*") if p.is_file() and not p.is_symlink()}
        index = {}
        for module in binary["go"]["modules"]:
            info = modules[module]
            prefix = module + "@" + info["version"] + "/"
            index[module] = {"version": info["version"], "h1": info["h1"],
                             "files": {prefix + k: v for k, v in info["source_notices_sha256"].items()}}
        candidate = {k: v for entry in index.values() for k, v in entry["files"].items()}
        match = {
            "module_files": len(candidate),
            "exact_copies_in_package_docs": sorted(k for k, v in candidate.items() if v in hashes),
        }
        folder = docs / "third-party"
        if required or folder.exists():
            listing = folder / "modules.json"
            canonical = (json.dumps(index, sort_keys=True, indent=2) + "\n").encode()
            require(listing.is_file() and not listing.is_symlink() and listing.read_bytes() == canonical,
                    f"module notice index missing or mismatched {name}")
            match["index_sha256"] = digest(listing)
            expected = {**candidate, "modules.json": match["index_sha256"]}
            actual = {p.relative_to(folder).as_posix(): digest(p) for p in folder.rglob("*")
                      if p.is_file() and not p.is_symlink()}
            manifest = check_manifest(root / "debian" / name, docs / "SHA256SUMS")
            require(actual == expected and
                    all(manifest.get((folder / k).resolve()) == v for k, v in expected.items()),
                    f"module notice content or manifest mismatch {name}")
        binary["debian"]["source_notice_comparison"] = match


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--pins", type=Path, required=True)
    parser.add_argument("--go", type=Path, action="append", required=True)
    parser.add_argument("--elf", type=Path, action="append", default=[])
    parser.add_argument("--debian", type=Path)
    parser.add_argument("--require-notices", action="store_true",
                        help="require pinned, indexed copies of every linked Go module notice")
    parser.add_argument("--debian-go-root", type=Path)
    native = parser.add_mutually_exclusive_group()
    native.add_argument("--ubuntu26-sysroot", type=Path)
    native.add_argument("--debian13-sysroot", type=Path)
    parser.add_argument("--manifest", type=Path, nargs=2, metavar=("ROOT", "SUMS"))
    args = parser.parse_args()
    sysroot = args.ubuntu26_sysroot or args.debian13_sysroot
    root_module = None
    pins, binaries, seen = {}, {}, set()
    for line in args.pins.read_text().splitlines():
        row = line.split()
        if len(row) == 1:
            require(root_module is None, "duplicate root module")
            root_module = row[0]
            continue
        module, version, pin = row
        if not version.endswith("/go.mod"):
            require(module not in pins, "duplicate pin")
            pins[module] = (version, pin)
    for binary in args.go + args.elf:
        require(binary.name not in binaries, "duplicate binary")
        libs, dynamic = elf_info(binary)
        if sysroot:
            require("(RPATH)" not in dynamic and "(RUNPATH)" not in dynamic, "custom ELF search path")
        item = {"sha256": digest(binary), "elf_needed": libs}
        if binary in args.go:
            item["go"] = go_info(binary, pins, seen, root_module)
        binaries[binary.name] = item
    require(seen == pins.keys(), "unused module pins")
    require(not args.require_notices or args.debian, "--require-notices needs a staged Debian tree")
    extended = bool(args.require_notices or args.debian_go_root or sysroot)
    modules = {m: source_licenses(args.cache, m, v, h, extended)
               for m, (v, h) in pins.items()}
    result = {
        "format": 1, "binaries": binaries, "go_dependencies": modules,
        "pin_file": args.pins.name, "pin_sha256": digest(args.pins),
        "checks": "Embedded Go dependencies match pins and cached module ZIP h1. Root LICENSE* files match those archives.",
        "limits": "Module-level source evidence and direct ELF NEEDED only. Native code, standard library, plugins, transitive libraries and individual source file notices require separate review. No licensing determination.",
    }
    if args.debian:
        result["debian"] = debian(args.debian, binaries, args.pins)
        if extended:
            compare_notices(args.debian, binaries, modules, args.require_notices)
    if extended:
        result["format"] = 2
        result["checks"] += (" Common license, notice, authorship and patent filenames at every depth "
                             "match the cached sources. Optional build profiles identify separate inputs.")
        result["limits"] = ("No file-level license classification or release determination. Source notices "
                            "can include unused packages. Build-image evidence cannot identify loaded plugins, "
                            "linked archive members, installed guest packages or the sufficiency of bundled notices.")
    if args.debian_go_root:
        result["debian_go"] = go_profile(args.debian_go_root, binaries)
    if sysroot:
        distro, release = ("ubuntu", "26.04") if args.ubuntu26_sysroot else ("debian", 13)
        require(args.debian and result["debian"]["roles"]["architecture"] == "amd64" and
                result["debian"]["roles"].get(distro) == release,
                f"requires {distro} {release} amd64 package roster")
        result[distro + "_native"] = native_profile(sysroot, binaries, bool(args.ubuntu26_sysroot))
    if args.manifest:
        root, manifest = args.manifest
        files = check_manifest(root, manifest)
        require(all(p.resolve() in files for p in args.go), "Go binary missing from staging manifest")
        result["staging_manifest_sha256"] = digest(manifest)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
