<!-- README.md|tests/integration/README.md|rev 0.2.0 -->
# Native integration and QEMU tests

Run the [5.0 installer suite](../installers/README.md) in fresh Ubuntu 26.04 LTS amd64 guests. Repeat on Debian 13 Trixie for compatibility. See [QEMU setup](../labs/README.md) and [qualification records](../../docs/qualification/README.md).

- [native](native/README.md) contains the package inventory, two-build comparison, transport checks, generator pins and contract verification.
- [management](management/) contains the database integration cases and their test data.

Compile on the host using the toolchain in `go.mod` and a compatible system compiler. Use `-O1` for the fixture builds below and `-O2` for production. Limit all concurrent compilation to eight jobs combined. Preserve Go optimization. Record compiler paths, flags, revision, guest image identity and artifact hashes.

## Earlier HA and donor scenarios

The remaining examples target [Debian 13 HA and donor fixtures](../labs/guest/STAGE08.md) and their [original results](../../retired/qualification/ha-parity/stage08-evidence.md). The [remote TLS exercise](../../retired/qualification/ha-parity/ubuntu-remote-postgresql-tls.md) uses separate Ubuntu and Debian guests. Use the documented historical revision where a retired installer or local identity provider was required.

## Prepare the host and image

Install Python 3.11 or newer, `qemu-system-x86_64`, `qemu-img`, OpenSSH client tools, and one of `cloud-localds`, `genisoimage` or `xorriso`. KVM is preferred when accessible. The runner supports TCG and records which accelerator was used. Host tools may be supplied through local wrappers on `PATH`.

Use the official Debian 13 amd64 cloud-init qcow2 image recorded in the [image checksum lock](../labs/qemu/debian13-amd64.image.sha256). The lock records the exact release and Debian's published SHA-512 along with the SHA-256 of the verified bytes. The runner requires the local image and the locked SHA-256. Its base image stays untouched while guests use temporary writable overlays. Guests need cloud-init, OpenSSH, Python 3 and standard Debian utilities. The combined smoke also needs `/dev/net/tun`.

For installer verification, provision PostgreSQL inside the selected disposable database guest before NetBird runs. Use the reproducible package inputs in the [loopback installer fixture](../labs/guest/STAGE03.md), or [prepare a guest with another compatible PostgreSQL 17.11+ Debian package](../labs/guest/STAGE03.md#choose-the-postgresql-guest-input). The remote TLS fixture uses the [Ubuntu cloud image lock](../labs/qemu/ubuntu26-amd64.image.sha256), the Debian image lock and separate source directories for each guest's files. The test packages and database service belong to the guest setup.

## Prepare guest inputs and build the smoke binaries

From the repository root, use a clean guest input directory that contains only guest inputs and built artifacts.

```sh
mkdir -p smoke-artifacts/guest smoke-artifacts/bin
cp tests/labs/guest/stage01.py smoke-artifacts/guest/
```

For the combined smoke, build the binaries using the exact tool paths installed on the host.

```sh
CGO_ENABLED=1 CC=gcc CXX=g++ \
  CGO_CFLAGS=-O1 CGO_CXXFLAGS=-O1 go build -p 8 -mod=readonly \
  -o smoke-artifacts/bin/netbird-server ./services/composition/combined
CGO_ENABLED=0 go build -p 8 -mod=readonly -o smoke-artifacts/bin/netbird ./client
cp examples/labs/guest/smoke.example.json smoke-artifacts/smoke.json
mkdir -p smoke-artifacts/geo
cp management/server/testdata/GeoLite2-City_20240305.mmdb \
   management/server/testdata/geonames_20240305.db smoke-artifacts/geo/
```

Host compiler flags in this example apply only to the build. Lab settings and guest service configuration use files. Use fixture credentials only in disposable guests. Keep persistent logs and shared artifacts free of credentials.

## Run one or two guests

```sh
python3 tests/labs/qemu/run.py \
  --image /path/to/verified/debian-13-genericcloud-amd64.qcow2 \
  --image-sha256 "$(awk '!/^#/ {print $1}' tests/labs/qemu/debian13-amd64.image.sha256)" \
  --topology examples/labs/qemu/self-check.example.json \
  --artifacts smoke-artifacts \
  --output /path/to/new/evidence-directory
```

Choose a fresh output path outside the artifact directory. `--accel tcg` explicitly selects software emulation. The self-check exercises the guest guard, readiness, controlled fixture failure, recovery and cleanup. Use `two-node.example.json` for the same checks on two guests plus private-link connectivity. Set distinct node SSH ports and a distinct peer-link port if the example ports are in use. The runner binds its control and peer-link ports to loopback and disables guest Internet egress. Use the [two-guest HA topology](../../examples/labs/qemu/stage08-ha.example.json) for live HA service and client assertions.

The [Combined smoke](../../examples/labs/qemu/smoke.example.json) used embedded OIDC, setup keys and SQLite. Its historical identity path is disabled. Use the [current guest fixtures](../labs/guest/README.md) for revision and issuer coverage.

Topology files contain one or two named nodes and an ordered list of actions. Each action specifies an argv array, one node, and an optional `timeout_seconds`. Actions run from the guest input tree and stop at the first failure. The two-node examples use a private, point-to-point subnet. Pass `--peer-image` and `--peer-image-sha256` to select a different image for the second node, and `--peer-artifacts` to give the second node a separate input tree. Use the [two-guest HA topology](../../examples/labs/qemu/stage08-ha.example.json) for independently stoppable application services or the [mixed Ubuntu and Debian topology](../../examples/labs/qemu/ubuntu-remote-postgresql-tls.example.json) for remote PostgreSQL. Use `--redact-from` with a protected local file containing any additional literal fixture values that need removal from evidence. Prefer emitting purpose-built, sanitized JSON from guest fixtures.

The output directory contains `run.json` with guest image and input artifact hashes, selected role topology, and per-action results and timings. It also contains redacted guest inventory, serial console, runner logs, and action output. Review evidence before sharing it. A missing required action, exit failure, or boot failure leaves the affected gate open. See the [legacy scenario coverage](../../retired/qualification/ha-parity/stage08-coverage.md) for the expected multi-replica observations.
