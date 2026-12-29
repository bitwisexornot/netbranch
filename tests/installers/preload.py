# preload.py|tests/installers/preload.py|rev 5.0.0
"""Offline prerequisites for a disposable Ubuntu 26.04 amd64 installer guest."""
from hashlib import sha256
import os
from pathlib import Path
import platform
import subprocess
import tempfile


# Six distribution packages authenticated against the Ubuntu archive indices.
# Keep the exact lock in source. The guest staging tree is writable by the lab user.
MANIFEST = "622fc7b9a816254593ee066e6d7cee0d8bbd42a9805c751ff41f1a7c3b5cd32e"


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def stage(source, private):
    require(source.is_dir() and not source.is_symlink(), "expected ubuntu/ beside preload.py")
    lock = source / "ENDPOINTS.sha256"
    require(lock.is_file() and not lock.is_symlink(), "missing regular ENDPOINTS.sha256")
    data = lock.read_bytes()
    require(sha256(data).hexdigest() == MANIFEST, "unrecognized Ubuntu package manifest")
    files = {}
    for line in data.decode("ascii").splitlines():
        digest, name = line.split("  ")
        files[name] = digest
    require(len(files) == 6 and {p.name for p in source.iterdir()} == set(files) | {lock.name},
            "expected exactly the six locked Ubuntu packages and ENDPOINTS.sha256")
    packages = []
    for name, digest in files.items():
        deb = source / name
        require(deb.is_file() and not deb.is_symlink(), f"expected regular file {name}")
        data = deb.read_bytes()
        require(sha256(data).hexdigest() == digest, f"Ubuntu package digest mismatch for {name}")
        # Install from the root-owned copy of the verified bytes.
        path = private / name
        path.write_bytes(data)
        packages.append(path)
    return packages


def installed(name):
    return subprocess.check_output(
        ["dpkg-query", "-W", "-f=${db:Status-Status} ${Version} ${Architecture}", name],
        text=True).strip()


def main():
    require(os.geteuid() == 0 and subprocess.check_output(
        ["systemd-detect-virt", "--vm"], text=True).strip() in {"qemu", "kvm"},
        "run only as root in a disposable QEMU guest")
    release = platform.freedesktop_os_release()
    require(release["ID"] == "ubuntu" and release["VERSION_ID"] == "26.04"
            and subprocess.check_output(["dpkg", "--print-architecture"], text=True).strip() == "amd64",
            "require Ubuntu 26.04 amd64")
    require(not Path("/etc/netbranch").exists() and not Path("/var/lib/netbranch").exists(),
            "require a fresh guest without any existing installation")
    for name in ("iproute2", "nftables", "kmod"):
        require(installed(name).startswith("installed "), f"base image lacks {name}")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir="/root") as temp:
        packages = stage(Path(__file__).resolve().with_name("ubuntu"), Path(temp))
        print("PASS all six Ubuntu archive pins", flush=True)
        subprocess.run(["dpkg", "--no-force-downgrade", "--install", *packages], check=True)
        for deb in packages:
            name, version, architecture = deb.stem.split("_")
            require(installed(name) == f"installed {version} {architecture}", f"wrong package {name}")
        print("PASS offline Ubuntu 26.04 endpoint prerequisites", flush=True)


if __name__ == "__main__":
    main()
