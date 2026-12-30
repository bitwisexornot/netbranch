<!-- README.md|docs/qualification/README.md|rev 5.0.2 -->
# NetBranch qualification and evidence

Use this index for the current source checks, package reports and full-system
runs. A historical report applies only to its original revision. Keep fresh
run directories outside the checkout and attach sanitized results to the
corresponding pull request.

## Version 6 evidence

[Installer checks](../../tests/installers/README.md) cover both the C++ front end and the dispatcher. [Gateway qualification](../../tests/installers/site-lan.md) checks the actual advertised site route, allowed traffic and withdrawal. Combine these with the [coordinator tests](../../management/server/mesh/v6/) and [agent tests](../../client/internal/meshagent/v6/). Record source hashes with the test conditions. A working direct path does not establish relay fallback or an independent-host takeover. A same-version binary replacement does not prove schema downgrade compatibility.

## Reproduce the checks

| Step | Procedure | Required observation |
| --- | --- | --- |
| Source | `make check-layout` | Local Go imports resolve, license boundaries hold, Markdown links exist, role inventory agrees and QEMU plans parse. Compare the six source fingerprints to the committed inventory. |
| Contracts | [Offline regeneration](../../tests/integration/native/README.md) | Generate stable HTTP, alpha HTTP and client daemon outputs twice with pinned tools. Compare both outputs with the checkout. |
| Native artifacts | [Build](../../installers/native/mesh/README.md) and [report](../../tests/integration/native/README.md) | Inspect the six packages, package metadata, systemd units, notices, source and toolchain manifests. Two clean builds are needed for a reproducibility claim. |
| Commissioning | [One- and two-guest lab](../../tests/labs/README.md) and [installer suite](../../tests/installers/README.md) | Separate plan acceptance and negative tests from package installation, enrollment, service activation and resolver guard checks. |
| Operation | [Runbook](../operations/RUNBOOK.md), [mesh lab](../../tests/labs/meshlab/README.md) and [guest fixtures](../../tests/labs/guest/README.md) | Validate current grants, route and DNS withdrawal, service health, recovery and HA behavior with the required external stores and issuer. |

Use a fresh overlay for each operating system and dependency mode. Capture
the source commit, tool versions, package digests, exact image release and
digest, kernel version, QEMU version and accelerator, node count, network
and topology, actions and exit codes. Preserve failures alongside successful
retries. Keep private keys, credentials, session data and raw database files
out of the evidence.

## Reorganization checks

The starting revision was `72f8eb242d71ea06408e057a13b5388f6b4fb630`.
Review the [path migration](../development/LAYOUT.md) before replaying
a command from an earlier report.

- `make check-layout` verified 6,266 local imports in 3,383 active Go files,
  29 QEMU plans, the six source inventories, all archived source digests
  and local document links. Discovery of the 451 Linux packages used the
  source-only desktop entry point overlay. The desktop bundle and full
  platform-specific dependency graph are separate build steps.
- Host build on Debian 13 amd64 with Go 1.26.12, GCC 14 and C++20 at
  `-O2` produced six Debian-format packages. Native package inspection and
  the separate Signal and Relay build inspection passed. See the
  [native artifact digests](native-20261229.sha256) for the final host
  build. The offline inventory checked the six Debian archives, module
  pins and direct ELF dependencies. This does not establish license
  sufficiency or service behavior.
- The two guests used the installer and archives identified in this
  digest list. The staged build manifest had SHA-256
  `fcc764b5474a1a522dab9efb0e2cb22c006d4c17c533856948ac9a8a30898865`.
  The guest build's `SOURCES.sha256` digest was
  `8fb14b1cb63a400a67ba6ce9389aaf511fe1f3e16644e5b1e18de30d31d78bf5`.
  The final host build changed only the attribution comment in
  `tools/pki/nb-cert/pki.hpp` among the 183 source entries. File comparisons
  confirmed byte-identical installer and package payloads. These builds
  shared one source checkout.
- A subsequent documentation correction clarifies that eight installer
  roles map to six packages. Only `installers/README.md` differs from the
  final host build's 183 source entries. Its SHA-256 changed from
  `34f3a5389f0a72dfe5006e6cb7c4270f85bd304e8d804ef839f1fb6c87fa2a9b`
  to `da9a2900fc61cdc5bd228280238a7b23a3f221072758415643a3789e0d96d382`.
  The published hashes retain their original, measured values. Verify a
  new build against its own manifests.
- Offline regeneration matched the six retained HTTP and client binding
  outputs. The generated verification report matched
  [contracts-07.json](../../retired/qualification/native/contracts-07.json)
  with SHA-256 `717a4a502e556dc735c3687525a8b78e1445f1fa16671dafcc1f62f5470e5cc0`.
  The generator reports limited OpenAPI 3.1 support.
- The [Ubuntu 26.04.1 cloud image](../../tests/labs/qemu/ubuntu26-amd64.image.sha256)
  matched the release-20261212 SHA-256 manifest. Its detached signature
  verified with the Ubuntu cloud image fingerprint recorded in the lock.
  The earlier [November image pin](../../retired/qualification/labs/locks/ubuntu26-amd64-20261129.image.sha256)
  remains available for reproducing older observations.

See the pull request for the exact tested revision and guest results.
Do not infer a runtime pass from a build or a configuration plan.

## Ubuntu installer exercise on 2026-12-29

Two disposable amd64 guests ran Ubuntu 26.04.1 LTS, kernel
`7.0.0-48-generic` on QEMU 10.0.13 with TCG. Each used two virtual CPUs,
1,856 MiB RAM and a separate 12 GiB overlay. The normal boot attempts
timed out waiting for boot partitions. New overlays used the verified
[direct-boot kernel](../../tests/labs/qemu/ubuntu26-amd64.kernel.sha256),
the ext4 root on `/dev/vda1` and 600-second device and startup deadlines.
The lab skipped fstab, boot mounts, network-online waiting and scheduled APT
jobs. This run masked APT services and their timers reported failures.
The [replay procedure](../../tests/labs/README.md#direct-boot-on-a-slow-emulated-host)
masks the timers directly.

The guests ran the [installer suite](../../tests/installers/guest.py)
over SSH. Both verified the [six Ubuntu dependency packages](../../tests/installers/ENDPOINTS.sha256).
Guest A used the [preload helper](../../tests/installers/preload.py) and
`python3 -IB guest.py --packages --apt --resolver`. Guest B checked the
same manifest, installed the six prerequisites with `dpkg` and ran
`python3 -IB guest.py --packages --resolver`. The
[pair topology](../../examples/labs/qemu/installer-preload-pair.json)
is a replay recipe. The observations below came from parallel invocations
on manually prepared guest overlays.

| Observation | APT on A | Offline on B |
| --- | --- | --- |
| All 32 commissioning plans and 11 rejection cases per guest | PASS | PASS |
| Private link, two ICMP replies out of two in each direction | PASS | PASS |
| Coordinator package and version, coordinator and readers initially stopped | PASS | PASS |
| Agent package, station, human and machine identities and checkpoints | PASS | PASS |
| Unbound 1.24.2 restart and static guard for `lab.internal` | PASS | PASS |
| Station request, duplicate refusal, wrong CA rejection, synthetic leaf install and replay | PASS | PASS |
| Mobile client, device manager and fleet updater profile replay, replacement refusal, activation, status and stop | PASS | PASS |

Network checks used `192.168.71.11/24` and `192.168.71.12/24` on the
isolated private interfaces. Each package run used preloaded Ubuntu
dependencies. APT did not fetch packages from a live mirror.

The plan matrix includes single-node, HA A, HA B, control-only, mesh and
local configurations. A plan pass verifies selection and validation. Live
coordinator commissioning, external store and issuer integration, HA
failover, authorized routed endpoint activation, device assignment, rollout,
normal firmware boot and a Debian guest rerun remain **unverified**.

## Historical records

All previous [qualification files](../../retired/qualification/) are
grouped by area. Preserve the original observations and hashes.

| Area | What it records |
| --- | --- |
| [mesh5](../../retired/qualification/mesh5/) | Mesh acceptance, source inventory, checkpoint notes, verifier and measured evidence. |
| [native](../../retired/qualification/native/) | Artifact comparisons, generator provenance, contract reports and resolver checks. |
| [guest](../../retired/qualification/guest/) and [labs](../../retired/qualification/labs/) | Guest observations, lab plans and superseded image pins. |
| [ha-parity](../../retired/qualification/ha-parity/) and [releases](../../retired/qualification/releases/) | Historical HA scenarios, earlier release criteria and known limitations. |

Archived commands and relative links retain their original context. For
example, run the original mesh inventory verifier in a separate checkout
of the starting revision, where its source paths and file hashes match.

```sh
git worktree add --detach ../netbranch-before-layout 72f8eb242d71ea06408e057a13b5388f6b4fb630
(cd ../netbranch-before-layout && python3 -IB docs/mesh5/check.py)
```
