# guest.py|tests/installers/guest.py|rev 5.0.2
"""QEMU-only checks. Package mode requires a fresh disposable systemd guest."""
import argparse
import base64
from contextlib import redirect_stdout
import hashlib
import io
import itertools
import json
import os
from pathlib import Path
import platform
import runpy
import secrets
import shutil
import subprocess
import sys
import tempfile
import uuid


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def write(path, values):
    path.write_text("".join(f"{k} = {json.dumps(v)}\n" for k, v in values.items()))
    path.chmod(0o600)
    return path


def case(root, role, network, dependencies, topology):
    values = dict(role=role, network=network, dependencies=dependencies,
                  packages=str(root / "packages"), manifest_sha256="0" * 64)
    if role == "station-csr":
        values.update(peer="station-a", device=str(root / "station-a"),
                      ca=str(root / "ca.pem"), ca_sha256="1" * 64, leaf=str(root / "leaf.pem"))
    else:
        values.update(profiles=str(root))
    if role == "coordinator":
        values.update(topology=topology)
    if role in ("station-agent", "human-client", "machine-client"):
        values.update(private_parents=["lab.internal"])
    return values


def cli(install, phase, config=None, error=None):
    cmd = [sys.executable, "-IB", install, phase]
    if config is not None:
        cmd.append(config)
    proc = subprocess.run(cmd, text=True, capture_output=True)
    if error is None:
        require(proc.returncode == 0, f"{phase} failed\n{proc.stdout}\n{proc.stderr}")
    else:
        require(proc.returncode != 0 and error in proc.stderr, f"expected {error} in {proc.stderr}")
    return proc.stdout


def profile_check(module, settings):
    # Cross-check commissioning intent without creating a peer or a database.
    role = settings["role"]
    if role in ("station-csr", "device-manager", "fleet-updater", "mobile-client"):
        return
    ha = settings["network"] != "single"
    origins = ["https://a.example.invalid"]
    if ha:
        origins.append("https://b.example.invalid")
    profile = dict(contract="netbranch-5.0", schema_version=5, ha=ha, origins=origins)
    if role == "coordinator":
        profile.update(member_origin=origins[-1] if settings["network"] == "ha-b" else origins[0])
        if ha:
            profile.update(redis_url_file="/root/redis", redis_ca_file="/root/redis-ca")
        if settings["topology"] == "mesh":
            profile.update(topology_key_file="/root/signing-key", topology_key_sha256="a" * 64)
    else:
        profile.update(role=role)
    module["validate"](settings, profile)
    wrong = [dict(ha=not ha)]
    if role == "coordinator":
        wrong += [dict(member_origin="https://wrong.example.invalid"),
                  dict(bootstrap_proof_file="/root/owner")]
    else:
        wrong.append(dict(role="other"))
    for mismatch in wrong:
        try:
            module["validate"](settings, profile | mismatch)
        except ValueError:
            continue
        raise RuntimeError("role or topology mismatch accepted")


def matrix(root, install):
    module = runpy.run_path(str(install))
    config = root / "commission.toml"
    profiles = cli(install, "profiles")
    cases = {}
    count = 0
    roles = {"coordinator": ["single", "ha-a", "ha-b"],
             "station-agent": ["single", "ha"], "human-client": ["single", "ha"],
             "machine-client": ["single", "ha"], "station-csr": ["local"],
             "mobile-client": ["local"], "device-manager": ["local"], "fleet-updater": ["local"]}
    require(set(module["NETWORKS"]) == set(roles), "update the guest profile list")
    for role, networks in roles.items():
        require(role in profiles, f"missing role {role}")
        modes = ["mesh", "control-only"] if role == "coordinator" else [None]
        for network, deps, mode in itertools.product(networks, ["offline", "apt"], modes):
            values = case(root, role, network, deps, mode)
            settings = module["settings"](write(config, values))
            profile_check(module, settings)
            with redirect_stdout(io.StringIO()) as buf:
                module["execute"](settings, "plan")
            plan = buf.getvalue()
            require(role in plan and network in plan and "check -> install" in plan,
                    "incorrect plan")
            require(("bootstrap-plan" in plan) == (role == "coordinator" and network != "ha-b"),
                    "unexpected bootstrap ownership")
            cases.setdefault(role, values)
            count += 1
    require(count == 32, "matrix count mismatch")
    print("PASS 32 plans (16 role/network/topology combinations x 2 dependency modes)", flush=True)

    base = cases["station-agent"]
    cli(install, "plan", write(config, base))
    bad = [
        (dict(network="ha-b"), "incompatible network"),
        (dict(private_parents=["a.internal", "b.a.internal"]), "overlapping DNS"),
        (dict(private_parents=["invalid;touch.test"]), "private DNS"),
        (dict(dependencies="untrusted"), "dependencies must"),
        (dict(packages="../packages"), "canonical absolute path"),
        (dict(bootstrap=True), "incompatible settings"),
        (dict(manifest_sha256="wrong"), "authenticated build manifest"),
    ]
    for extra, error in bad:
        cli(install, "plan", write(config, base | extra), error)
    cli(install, "bootstrap", write(config, cases["coordinator"] | {"network": "ha-b"}),
        "phase is unavailable")
    config.chmod(0o644)
    cli(install, "plan", config, "unprotected file")
    alias = root / "alias.toml"
    config.chmod(0o600)
    alias.symlink_to(config)
    cli(install, "plan", alias, "unprotected file")
    pkg = root / "packages"
    pkg.mkdir(mode=0o700)
    (pkg / "SHA256SUMS").write_text("invalid\n")
    cli(install, "check", config, "manifest pin mismatch")
    print("PASS profiles, plan and 11 rejection checks", flush=True)
    return cases


def local_profile(role):
    # Disposable verifier bytes only. No signing operation or live assignment.
    def key():
        return base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    data = dict(contract="netbranch-5.0", schema_version=5, role=role,
                network_id=str(uuid.uuid4()), site_id=str(uuid.uuid4()),
                installation_id=str(uuid.uuid4()), command_key=key())
    if role == "mobile-client":
        data.update(device_id=str(uuid.uuid4()))
    if role == "fleet-updater":
        data.update(arm="A", release_key=key(), contract_sha256="a" * 64, schema_sha256="b" * 64)
    return data


def issue_fixture(root, install, config, values):
    # A disposable test issuer in a private temporary directory. Its key is
    # never installed as a trust anchor or copied outside this guest.
    ca, leaf = root / "ca.pem", root / "leaf.pem"
    issuer = root / "issuer.key"
    request = root / "station-a/request.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ed25519", "-noenc",
                    "-subj", "/CN=lab", "-days", "2", "-keyout", issuer, "-out", ca,
                    "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                    "-addext", "keyUsage=critical,keyCertSign"], check=True)
    extensions = root / "leaf.cnf"
    extensions.write_text("basicConstraints=critical,CA:FALSE\n"
                          "keyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n"
                          "subjectAltName=URI:urn:netbranch:machine:lab:station-a\n")
    subprocess.run(["openssl", "x509", "-req", "-in", request, "-CA", ca, "-CAkey", issuer,
                    "-set_serial", "2", "-days", "1", "-extfile", extensions, "-out", leaf], check=True)
    issuer.unlink()
    cli(install, "accept", config, "unapproved certificate authority")
    der = subprocess.check_output(["openssl", "x509", "-in", ca, "-outform", "DER"])
    write(config, values | {"ca_sha256": hashlib.sha256(der).hexdigest()})
    fingerprint = cli(install, "accept", config)
    require(fingerprint == cli(install, "accept", config), "certificate replay differs")
    require((root / "station-a/machine.pem").read_bytes() == leaf.read_bytes(), "wrong leaf")


def packages(root, install, cases, args):
    require(not Path("/etc/netbranch").exists() and not Path("/var/lib/netbranch").exists(),
            "require a fresh guest without any existing installation")
    source = install.parent / "packages"
    pkg = root / "packages"
    shutil.copyfile(source / "SHA256SUMS", pkg / "SHA256SUMS")
    pin = hashlib.sha256((pkg / "SHA256SUMS").read_bytes()).hexdigest()
    config = root / "commission.toml"
    installed = set()
    for role, values in cases.items():
        endpoint = role in ("station-agent", "human-client", "machine-client")
        if args.exclude_endpoints and endpoint or args.request_only and role != "station-csr":
            print("SKIP package", role, flush=True)
            continue
        name = {"coordinator": "mesh", "station-csr": "request"}.get(role, "mesh-agent" if endpoint else role)
        values = values | {"manifest_sha256": pin, "dependencies": "apt" if args.apt else "offline"}
        write(config, values)
        if name not in installed:
            filename = f"netbranch-{name}_5.0.0_amd64.deb"
            shutil.copyfile(source / filename, pkg / filename)
            cli(install, "check", config)
            cli(install, "install", config)
            installed.add(name)
            print("PASS package", filename, "apt" if args.apt else "offline", flush=True)
        if role == "station-csr":
            cli(install, "request", config)
            require((root / "station-a/request.pem").is_file(), "missing station CSR")
            cli(install, "request", config, "fresh directory")
            issue_fixture(root, install, config, values)
            cli(install, "status", config)
            print("PASS CSR, duplicate refusal, CA pin rejection and signed leaf install/replay", flush=True)
        elif endpoint:
            cli(install, "init", config)
            state = Path("/var/lib/netbranch") / role
            require(all((state / name).is_file() for name in ("identity.toml", "checkpoint.toml")),
                    "incomplete endpoint initialization")
            print("PASS endpoint initialization", role, flush=True)
            if args.resolver and role == "station-agent":
                cli(install, "resolver", config)
                controls = subprocess.check_output(
                    ["/usr/sbin/unbound-control", "-s", "/run/unbound.ctl", "list_local_zones"],
                    text=True)
                require("lab.internal. static" in controls.splitlines(), "missing live DNS guard")
                print("PASS resolver static guard and Unbound restart", flush=True)
        elif role == "coordinator":
            subprocess.run(["netbranch-mesh", "version"], check=True)
            for service in ("netbranch-mesh", "netbranch-readers"):
                require(subprocess.check_output(["systemctl", "show", "--value", "-p",
                                                 "ActiveState", service], text=True).strip() == "inactive",
                        "coordinator unexpectedly active")
            print("PASS coordinator and reader remain stopped", flush=True)
        else:
            data = local_profile(role)
            src = root / (role + ".toml")
            write(src, data)
            cli(install, "configure", config)
            cli(install, "configure", config)
            write(src, data | {"installation_id": str(uuid.uuid4())})
            cli(install, "configure", config, "refusing to replace")
            cli(install, "activate", config)
            cli(install, "status", config)
            subprocess.run(["systemctl", "disable", "--now", "netbranch-" + role], check=True)
            print("PASS local profile replay, replacement refusal, activation and status", role, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--packages", action="store_true")
    group.add_argument("--request-only", action="store_true")
    parser.add_argument("--exclude-endpoints", action="store_true")
    parser.add_argument("--resolver", action="store_true", help="install the dedicated lab DNS guard")
    parser.add_argument("--apt", action="store_true", help="exercise the configured target APT sources")
    args = parser.parse_args()
    require(not args.resolver or (args.packages and not args.exclude_endpoints),
            "resolver requires the endpoint package")
    require(not args.apt or args.packages or args.request_only, "APT requires package tests")
    require(not args.exclude_endpoints or args.packages, "use --exclude-endpoints with --packages")
    require(os.geteuid() == 0 and subprocess.check_output(
        ["systemd-detect-virt", "--vm"], text=True).strip() in {"qemu", "kvm"},
        "run only in a disposable QEMU guest")
    print(platform.freedesktop_os_release()["PRETTY_NAME"], platform.release(), flush=True)
    os.umask(0o077)
    install = Path(__file__).resolve().with_name("install")
    with tempfile.TemporaryDirectory(dir="/root") as work:
        cases = matrix(Path(work), install)
        if args.packages or args.request_only:
            packages(Path(work), install, cases, args)
        else:
            print("SKIP package and service installation (plan run)", flush=True)


if __name__ == "__main__":
    main()
