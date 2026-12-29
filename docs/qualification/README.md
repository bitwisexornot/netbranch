<!-- README.md|docs/qualification/README.md|rev 5.0.1 -->
# NetBranch qualification and evidence

Use this index for the current source checks, package reports and full-system
runs. A historical report applies only to its original revision. Keep fresh
run directories outside the checkout and attach sanitized results to the
corresponding pull request.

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
  28 QEMU plans, the six source inventories, all archived source digests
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
  The final build source manifest differs only at the attribution comment
  in `tools/pki/nb-cert/pki.hpp`. File comparisons confirmed byte-identical
  installer and package payloads. These builds shared one source checkout.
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
