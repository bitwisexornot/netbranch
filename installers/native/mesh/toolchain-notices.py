# toolchain-notices.py|installers/native/mesh/toolchain-notices.py|rev 5.0.1
"""Stage toolchain notices beside module documents in a fresh Ubuntu or Debian build."""
from pathlib import Path
import subprocess
import sys


def notices(role):
    docs = Path("/usr/share/doc")
    yield "libc6-dev/copyright", docs / "libc6-dev/copyright"
    if role == "netbranch-request":
        # The request tool links static C++ and GCC archive members.
        major = subprocess.check_output(["g++", "-dumpversion"], text=True).strip()
        if major not in {"14", "15"}:
            raise ValueError("review this compiler's runtime notices")
        gcc = docs / f"gcc-{major}-base/copyright"
        if any((docs / package / "copyright").read_bytes() != gcc.read_bytes()
               for package in (f"libgcc-{major}-dev", f"libstdc++-{major}-dev")):
            raise ValueError("review distinct GCC toolchain notices")
        yield f"gcc-{major}-base/copyright", gcc
        yield "libssl3t64/copyright", docs / "libssl3t64/copyright"
        return
    root = Path(subprocess.check_output(["go", "env", "GOROOT"], text=True).strip())
    if not root.is_absolute():
        raise ValueError("absolute Go toolchain path required")
    if (root / "LICENSE").is_file():
        yield "go/LICENSE", root / "LICENSE"
        if (root / "PATENTS").is_file():
            yield "go/PATENTS", root / "PATENTS"
    else:
        for name in ("golang-1.26-go", "golang-1.26-src"):
            yield name + "/copyright", root.parent.parent / "share/doc" / name / "copyright"


def stage(role, directory):
    if (role not in {"netbranch-request", "netbranch-mesh", "netbranch-mesh-agent",
                     "netbranch-mobile-client", "netbranch-device-manager", "netbranch-fleet-updater"}
            or directory.name != role or directory != directory.resolve(strict=True)):
        raise ValueError("unexpected role or staging directory")
    destination = directory / "toolchain"
    destination.mkdir()
    for name, source in notices(role):
        raw = source.read_bytes()
        if not raw or len(raw) > 1024 * 1024:
            raise ValueError("empty or oversized distribution notice")
        target = destination / name
        target.parent.mkdir(exist_ok=True)
        with target.open("xb") as output:
            output.write(raw)


if __name__ == "__main__":
    stage(sys.argv[1], Path(sys.argv[2]))
