# contracts.py|tests/integration/native/contracts.py|rev 5.0.2
"""Check retained HTTP and daemon bindings offline from the repository root.

    python3 -IB tests/integration/native/contracts.py /approved/tools > inventory.json
    python3 -IB tests/integration/native/contracts.py /approved/tools --pins /reviewed/files.json

Default inventory never runs generators. Supply an independently reviewed JSON
map of names to SHA-256 hex digests to enable regeneration in the host
build lane. Include tool-relative bin/<name> and include/google/protobuf/
entries and the repository-relative inputs and outputs for each family.
See README.md for the layout. Use an immutable tool directory, a reviewed checkout with local
references only, a disconnected host and a disposable Go cache. Go module
checks use repository pins. A prepared tools/mod directory takes priority
over any pre-existing module cache.
No package installation occurs.

Alpha calls the existing Mage method using only the generator package inputs.
This avoids embedding its previous bundle through runtime_tooling.go. Each
family gets two fresh source trees and byte comparisons with the checkout.
Exit 0 requires all comparisons, 1 means a failure, 2 means unverified.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

HTTP = Path("shared/management/http")
V1, ALPHA, CLIENT = HTTP / "api", HTTP / "apiv1alpha1", Path("client/proto")
INPUTS = {
    V1: [V1 / file for file in ("cfg.yaml", "generate.sh", "openapi.yml")],
    ALPHA: [Path("go.mod"), Path("go.sum"), Path("magefiles/openapi.go"), ALPHA / "tooling.go",
            *sorted(p for p in ALPHA.rglob("*.yaml") if p != ALPHA / "bundle.yaml")],
    CLIENT: [CLIENT / "daemon.proto", CLIENT / "generate.sh"],
}
OUTPUTS = {
    V1: ["types.gen.go"], ALPHA: ["bundle.yaml", "types.gen.go"],
    CLIENT: ["daemon.pb.go", "daemon_grpc.pb.go", "daemon.pb.gw.go"],
}
GO_TOOLS = {
    "oapi-codegen": ("github.com/oapi-codegen/oapi-codegen/v2", "/cmd/oapi-codegen", "v2.7.1"),
    "protoc-gen-go": ("google.golang.org/protobuf", "/cmd/protoc-gen-go", "v1.36.6"),
    "protoc-gen-go-grpc": ("google.golang.org/grpc/cmd/protoc-gen-go-grpc", "", "v1.6.1"),
    "protoc-gen-grpc-gateway": ("github.com/grpc-ecosystem/grpc-gateway/v2", "/protoc-gen-grpc-gateway", "v2.26.3"),
}
ALPHA_MODULES = {"github.com/magefile/mage": "v1.17.2", "github.com/pb33f/libopenapi": "v0.41.2"}
INCLUDES = ["include/google/protobuf/" + name + ".proto" for name in ("duration", "timestamp", "descriptor")]
ENV = dict(os.environ, GOPROXY="off", GONOPROXY="none", GOVCS="*:off", GOWORK="off",
           GOTOOLCHAIN="local", GOFLAGS="", GOENV="off", CGO_ENABLED="0")


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def run(*args, cwd=None):
    return subprocess.check_output(args, env=ENV, cwd=cwd, text=True, timeout=240).strip()


def inspect_tools(tools, pins):
    result = {}
    previous = json.loads(Path("retired/qualification/native/generators-06.json").read_text())
    for name in ["bin/protoc", *("bin/" + tool for tool in GO_TOOLS), *INCLUDES]:
        path = tools / name
        actual = digest(path) if path.is_file() else None
        trusted = actual is not None and pins.get(name) == actual
        item = result[name] = {"sha256": actual, "digest_approved": trusted}
        if name == "bin/protoc":
            item["required"] = "libprotoc 33.1"
            if actual == previous["tool_sha256"][name]:
                item["observed"] = "libprotoc " + previous["tools"]["protoc"]
            elif trusted:
                item["observed"] = run(path, "--version")
        elif path.name in GO_TOOLS:
            module, suffix, version = GO_TOOLS[path.name]
            item["required"] = version
            item["path"] = module + suffix
            if actual:
                try:
                    info = run("go", "version", "-m", path)
                except subprocess.CalledProcessError:
                    continue
                fields = re.search(r"^\s*mod\s+(\S+)\s+(\S+)", info, re.M)
                if (fields and fields[1] == module and not re.search(r"^\s*=>", info, re.M)
                        and re.search(r"^\s*path\s+" + re.escape(item["path"]) + r"$", info, re.M)):
                    item["observed"] = fields[2]
    return result


def reviewed_family(family, inputs, outputs, pins):
    files = {**inputs, **{str(family / name): value for name, value in outputs.items()}}
    return {name: "unreviewed file or content change" for name, value in files.items()
            if pins.get(name) != value}


def manifest(root):
    files = {}
    for path in root.rglob("*"):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError("unexpected generator filesystem entry")
        if path.is_file():
            files[path.relative_to(root)] = digest(path)
    return files


def generated_files(family, root, initial):
    current = manifest(root)
    required = {family / name for name in OUTPUTS[family]}
    if (set(current) != initial.keys() | required or required & initial.keys()
            or any(current[path] != value for path, value in initial.items())):
        raise ValueError("generator changed inputs or emitted unexpected file set")
    return {path.name: current[path] for path in required}


def generate(family, tools, root):
    for path in INPUTS[family]:
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, root / path)
    initial = manifest(root)
    if family == V1:
        run(tools / "bin/oapi-codegen", "--config", "cfg.yaml", "openapi.yml", cwd=root / V1)
    elif family == CLIENT:
        plugins = ["--plugin=" + name + "=" + str(tools / "bin" / name)
                   for name in GO_TOOLS if name.startswith("protoc-")]
        run(tools / "bin/protoc", "-I", ".", "-I", tools / "include", *plugins, "./daemon.proto",
            "--go_out=../", "--go-grpc_out=../", "--grpc-gateway_out=../",
            "--grpc-gateway_opt=generate_unbound_methods=true", "--experimental_allow_proto3_optional",
            cwd=root / CLIENT)
    else:
        (root / "magefiles/main.go").write_text(
            "// main.go|magefiles/main.go|rev 5.0.0\npackage main\n"
            "func main() { var o Openapi; if err := o.GenerateV1Bindings(nil); err != nil { panic(err) } }\n")
        initial = manifest(root)
        run("go", "list", "-buildvcs=false", "-mod=readonly", "-deps", "-p", "2", "./magefiles", cwd=root)
        run("go", "mod", "verify", cwd=root)
        run("go", "run", "-buildvcs=false", "-mod=readonly", "-p", "2", "./magefiles", cwd=root)
    return generated_files(family, root, initial)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tools", type=Path)
    parser.add_argument("--pins", type=Path)
    args = parser.parse_args()
    tools = args.tools.resolve(strict=True)
    if (tools / "mod").is_dir():
        ENV["GOMODCACHE"] = str(tools / "mod")
    host = run("go", "version")
    if host not in ("go version go1.26.10 linux/amd64", "go version go1.26.12 linux/amd64"):
        raise ValueError("unsupported build toolchain")
    pins = json.loads(args.pins.read_text()) if args.pins else {}
    info = inspect_tools(tools, pins)
    cache = Path(run("go", "env", "GOMODCACHE")) / "cache/download"
    sums = {(m, v): h for m, v, h in map(str.split, Path("go.sum").read_text().splitlines())}
    modules = {}
    for module, version in [*ALPHA_MODULES.items(), *((m, v) for m, _, v in GO_TOOLS.values())]:
        base = cache / module / "@v"
        modules[module] = {"version": version, "go_sum_h1": sums.get((module, version)),
                           "metadata_present": (base / (version + ".mod")).is_file(),
                           "archive_present": (base / (version + ".zip")).is_file()}
    missing = {}
    declared = [line.split() for line in Path("go.mod").read_text().splitlines()]
    for module, version in ALPHA_MODULES.items():
        if [module, version] not in declared or (module, version) not in sums:
            missing[module] = "missing module pin"
        elif not modules[module]["metadata_present"]:
            missing[module] = "missing module metadata"
        elif not modules[module]["archive_present"]:
            missing[module] = "missing module archive"
    for path in INPUTS[ALPHA]:
        if path.suffix == ".go" and pins.get(str(path)) != digest(path):
            missing[str(path)] = "source digest not approved"
    families = {}
    for family in INPUTS:
        expected = {name: digest(family / name) for name in OUTPUTS[family]}
        blocked = missing.copy() if family == ALPHA else {}
        for name, item in info.items():
            if family == ALPHA or (name == "bin/oapi-codegen") != (family == V1):
                continue
            if not item["sha256"]:
                blocked[name] = "missing file"
            elif item.get("required") != item.get("observed"):
                blocked[name] = "wrong or unverified version"
            elif not item["digest_approved"]:
                blocked[name] = "digest not approved"
        record = families[str(family)] = {
            "inputs_sha256": {str(p): digest(p) for p in INPUTS[family]},
            "outputs_sha256": expected, "runs_sha256": [], "blocked": blocked, "status": "UNVERIFIED",
        }
        if args.pins:
            blocked.update(reviewed_family(family, record["inputs_sha256"], expected, pins))
        if args.pins and not blocked:
            try:
                for _ in range(2):
                    with tempfile.TemporaryDirectory() as tmp:
                        actual = generate(family, tools, Path(tmp))
                        record["runs_sha256"].append(actual)
                        if actual != expected:
                            changed = sorted(k for k in actual if actual[k] != expected[k])
                            raise ValueError(f"{family} generated bytes differ in {changed}")
                record["status"] = "PASS"
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                print(error, file=sys.stderr)
                record["status"] = "FAIL"
    workload = Path("management/server/workload/openapi.yaml")
    print(json.dumps({"go": host, "families": families, "tools": info, "modules": modules,
                      "spec_only_sha256": {str(workload): digest(workload)},
                      "generation_requested": bool(args.pins)}, indent=2, sort_keys=True))
    statuses = {item["status"] for item in families.values()}
    return 1 if "FAIL" in statuses else 2 if "UNVERIFIED" in statuses else 0


if __name__ == "__main__":
    sys.exit(main())
