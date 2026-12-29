<!-- tests/labs/guest/README.md | rev 1.0.0 -->
# Guest smoke checks and version evidence

For Ubuntu 26.04 and Debian 13 commissioning, see the [5.0 installer suite](../../installers/README.md). The [numbered installer fixtures](STAGE03.md) cover earlier deployments.

| Directory | Fixture |
| --- | --- |
| `ha_lease`, `managementha`, `signalha` | Lease, Management and Signal replica exercises. |
| `revisionpeer` | Peer behavior under the revision identity fixture. |
| `transport`, `turnprobe` | Transport and TURN checks. |
| `stage06standalone`, `stage07proxy` | Targeted standalone and proxy checks for the numbered stages. |

The Python controllers, shell helpers and `STAGE*.md` files in this directory describe setup and assertions for each scenario. The [revision guide](revision.md) identifies its own inputs.

Run these commands through [`../qemu`](../qemu) in disposable Debian 13 QEMU guests. They require Python 3.13, a root-owned guest marker created by the harness, and root inside the guest. The product smoke also needs a kernel providing `/dev/net/tun` and native Management/Signal and client binaries compiled on the host from the same fork revision.

## Harness self-check

Copy this directory as `guest/` and run `sudo python3 guest/stage01.py self-check`. The self-check verifies guest identity, an actual HTTP readiness transition, rejection of HTTP 503 with a bounded deadline, process and temporary state cleanup, and redacted evidence after a generated canary reaches a private fixture log. It reports fixture behavior only.

## Current identity and installer coverage

Use the revision fixtures with an isolated PostgreSQL cluster, a synthetic issuer and an explicitly approved principal. Provision the database and issuer first, apply the migration and only then run the admission and upgrade checks. The historical numbered suites and their original records describe older branches. Scenarios that required a local identity service, setup tokens or an authorization-code login stop with a diagnostic. Retained helpers are shared by the current guest fixtures. Do not report the older suites as passing against this fork.

## Optional package version probes

Copy [`versions.example.json`](../../../examples/labs/guest/versions.example.json) as `versions.json` and provide the corresponding pinned executables and Debian packages. Add local `.deb` dependencies to its `runtime_packages` list when the cloud image lacks their shared libraries. Run `sudo python3 guest/version_probe.py --config versions.json`. The probe extracts the PostgreSQL payload and optional runtime packages to temporary state and executes version commands as `nobody`. It reports each package separately. This checks executable loading and reported versions. Service start, protocol behavior and package activation have separate gates.
