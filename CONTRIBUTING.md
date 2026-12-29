<!-- CONTRIBUTING.md|CONTRIBUTING.md|rev 5.0.1 -->
# Contributing to NetBranch

Use the [NetBranch fork](https://github.com/bitwisexornot/netbranch) for fork changes. NetBranch's upstream project maintains its own contribution and review process. Report upstream issues through that project.

## Code of conduct

This project and everyone participating in it are governed by the [Code of Conduct](CODE_OF_CONDUCT.md). By participating, you are expected to uphold it. Report unacceptable behavior to community@netbranch.io.

## Repository layout

| Path | Responsibility |
| --- | --- |
| `client/` | Agent, CLI, daemon IPC and desktop client |
| `management/` | REST and gRPC control plane, stores, account and policy management |
| `services/transport/signal/` | Peer registration and exchange |
| `services/transport/relay/` and `libraries/network/stun/` | Relay transport and address discovery |
| `services/composition/combined/` | Combined service composition |
| `services/edge/proxy/` | Identity-aware reverse proxy |
| `shared/` | Shared gRPC and HTTP contracts, clients and common helpers |
| `installers/` | Commissioning, native packages and release hooks |
| `examples/`, `tests/labs/` | Settings, topologies, QEMU host driver and guest fixtures |
| `libraries/`, `tools/` | Network and platform utilities, observability, security and PKI |
| `docs/`, `retired/` | Active operations and qualification guides, then historical records |
| `tests/integration/` | Fork's HA test coverage and native guest fixtures |

## Build and generate

Use the toolchain named in `go.mod`, the system's compiler and an ABI compatible with the target. Run `make check-layout` first. Follow the [native build guide](installers/native/mesh/README.md) to prepare a verified Go module cache and compile production C, C++ and CGO at `-O2`. Use `-O1` for the named QEMU test fixtures below. Share a maximum of eight simultaneous build jobs.

For optional Combined and client regression fixtures, build on the host into a guest input directory. These separate binaries do not form part of the 5.0 service packages.

```sh
mkdir -p smoke-artifacts/bin
CGO_ENABLED=1 CC=gcc CGO_CFLAGS=-O1 CGO_CXXFLAGS=-O1 \
  go build -p 8 -mod=readonly -o smoke-artifacts/bin/netbranch-server ./services/composition/combined
CGO_ENABLED=0 go build -p 8 -mod=readonly -o smoke-artifacts/bin/netbranch ./client
```

Use the recorded compiler paths and flags for qualified builds. For a protocol change, edit the `.proto` or OpenAPI source and invoke its repository generator with the pinned versions. Preserve original generator headers and check the resulting diff.

## Run tests in QEMU

Use Ubuntu 26.04 LTS amd64 by default. Verify Debian 13 Trixie amd64 separately for compatibility. Record the exact image release and SHA-256 from the official image manifest, the guest kernel, the QEMU version and acceleration, and the hashes of the guest binaries. Provision the host with Python 3, QEMU system x86_64, `qemu-img`, OpenSSH client tools, and `cloud-localds` or `xorriso`. The base image must support cloud-init, SSH and Python 3. The combined smoke also needs the guest TUN device.

Follow the [one- and two-node lab guide](tests/labs/README.md) for image tools and package prerequisites. Run the commissioning plan matrix first. Use new output directories outside the checkout.

```sh
stage=/srv/lab/netbranch-stage
mkdir -m 0700 "$stage"
cp installers/install tests/installers/guest.py "$stage/"
python3 -IB tests/labs/qemu/run.py \
  --image /verified/ubuntu-26.04-server-cloudimg-amd64.img \
  --image-sha256 "$(awk 'length($1)==64 {print $1}' tests/labs/qemu/ubuntu26-amd64.image.sha256)" \
  --topology examples/labs/qemu/installer-plans.json \
  --artifacts "$stage" --output /srv/lab/plan-evidence
```

Use the [installer cases](tests/installers/README.md) for package, service and resolver checks. See the [guest fixture guide](tests/labs/guest/README.md) for HA, external stores and numbered regression stages. Historical identity fixtures do not establish current 5.0 support.

Run project test executables inside these guests. For a unit package with no fixture setup, it is permissible to compile the test binary on the host and give it to the guest runner. Record GitHub's static metadata checks and QEMU results in separate evidence rows. Reviewers schedule project tests by invoking the QEMU entry point on a reviewer-controlled host.

## Native packaging

Use `make build-native OUTPUT=/absolute/empty-output` to build the six packages and the installer. Inspect the [native report](tests/integration/native/README.md) and verify the signed or independently pinned manifest before installing.

The GoReleaser definitions retain local native builds, archives and package
recipes. Build a local release snapshot with one GoReleaser build job at a time and up to eight Go compiler jobs. Use the
matching native operating system and SDK for Wails GUI packaging. The desktop
frontend uses the pnpm version and frozen lockfile in `client/ui/frontend`.

Run the native core package build with production compiler flags.

```sh
GOFLAGS='-p=8 -mod=readonly' CGO_CFLAGS=-O2 CGO_CXXFLAGS=-O2 \
  goreleaser release --snapshot --clean --parallelism 1 --config .goreleaser.yaml
```

## Pull requests

- Open a focused draft in this fork with its verified destination branch.
- Preserve prerequisite branches while reviewed successors depend on them. Record the actual base and head.
- Use the change summary as the PR body. Include exact source and build inputs, substantive changes, compatibility, evidence for each result, and outstanding limitations.
- Review the [workflow controls](.github/WORKFLOWS.md) before pushing. Preserve upstream notices and review the [Contributor License Agreement](CONTRIBUTOR_LICENSE_AGREEMENT.md) that accompanied the upstream work.
