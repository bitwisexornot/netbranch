# prepare-contracts.py|tests/integration/native/prepare-contracts.py|rev 5.0.0
"""Prepare a new, reusable Linux amd64 generator directory while connected."""
import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
PROTOC = "https://github.com/protocolbuffers/protobuf/releases/download/v33.1/protoc-33.1-linux-x86_64.zip"
ARCHIVE = "f3340e28a83d1c637d8bafdeed92b9f7db6a384c26bca880a6e5217b40a4328b"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tools", type=Path, help="new absolute directory outside this checkout")
    args = parser.parse_args()
    target = args.tools.resolve()
    if (Path.cwd() != HERE.parents[2] or target != args.tools or target.is_relative_to(Path.cwd())
            or target.exists() or not target.parent.is_dir()):
        parser.error("run at repository root with a new canonical path under an existing external directory")
    spec = runpy.run_path(str(HERE / "contracts.py"))
    pins = json.loads((HERE / "contract-pins-07.json").read_bytes())
    for paths in spec["INPUTS"].values():
        for path in paths:
            if path.is_symlink() or spec["digest"](path) != pins[str(path)]:
                raise SystemExit(f"review generator input {path}")
    target.mkdir(mode=0o700)
    (target / "bin").mkdir()
    env = dict(spec["ENV"], GOPATH=str(target / "go"), GOMODCACHE=str(target / "mod"),
               GOBIN=str(target / "bin"), GOPROXY="https://proxy.golang.org", GOSUMDB="sum.golang.org",
               GOPRIVATE="", GONOSUMDB="none", GOAMD64="v1", GOMAXPROCS="4")

    def go(*args, cwd=target):
        return subprocess.check_output(["go", *args], env=env, cwd=cwd, text=True, timeout=600).strip()

    if go("version") != "go version go1.26.12 linux/amd64":
        raise SystemExit("use Go 1.26.12 for the reviewed tool binaries")
    archive = target / "protoc.zip"
    subprocess.run(["curl", "--fail", "--silent", "--show-error", "--location", "--retry", "3",
                    "--proto", "=https", "--proto-redir", "=https", "--max-time", "180",
                    "--output", archive, PROTOC], check=True)
    if spec["digest"](archive) != ARCHIVE:
        raise SystemExit("protoc release checksum mismatch")
    with zipfile.ZipFile(archive) as package:
        for name in ["bin/protoc", *spec["INCLUDES"]]:
            package.extract(name, target)
    (target / "bin/protoc").chmod(0o755)
    # Versioned installation preserves the generator's version in the Go header.
    for module, suffix, version in spec["GO_TOOLS"].values():
        go("install", "-p", "4", "-trimpath", "-buildvcs=false", f"{module}{suffix}@{version}")
    with tempfile.TemporaryDirectory(dir=target) as tmp:
        for path in spec["INPUTS"][spec["ALPHA"]]:
            if path.suffix in (".mod", ".sum", ".go"):
                destination = Path(tmp) / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, destination)
        go("list", "-buildvcs=false", "-mod=readonly", "-deps", "-p", "2", "./magefiles", cwd=tmp)
        go("mod", "verify", cwd=tmp)
    for name, item in spec["inspect_tools"](target, pins).items():
        if not item["digest_approved"] or item.get("observed") != item.get("required"):
            raise SystemExit(f"tool verification failed for {name}")
    print("Verified compiler, imports, four Go tools and alpha module cache.")


if __name__ == "__main__":
    main()
