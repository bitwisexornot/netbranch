<!-- LAYOUT.md|docs/development/LAYOUT.md|rev 1.0.0 -->
# Source layout and upgrade contract

The module remains `github.com/bitwisexornot/netbranch`. The 5.0 command
names, configuration locations, protocol identifiers and database schemas
are unchanged by this reorganization. Go import paths below **do change**.
Update imports, working directories, CI filters and linker variable paths
together. There is no forwarding package or duplicate source tree.

| Former root or group | Current location |
| --- | --- |
| `signal`, `relay` | `services/transport/{signal,relay}` |
| `proxy`, `upload-server` | `services/edge/{proxy,upload-server}` |
| `combined` | `services/composition/combined` |
| `dns`, `route`, `stun`, `sharedsock`, `trustedproxy` | Corresponding package in `libraries/network/` |
| `flow`, `formatter` | Corresponding package in `libraries/observability/` |
| `encryption` | `libraries/security/encryption` |
| `base62`, `monotime`, `util`, `version` | Corresponding package in `libraries/platform/` |
| `nb-cert` | `tools/pki/nb-cert`, examples in `examples/pki`, scripts in `tests/pki` |
| `infrastructure_files/native/mesh` and the 5.0 builder | `installers/native/mesh` and `installers/native/build.sh` |
| `release_files` | `installers/packaging`, with Bats cases in `tests/packaging` |
| `e2e` and `integration_tests` | `tests/e2e` and `tests/integration` |
| `proxy/tests`, `relay/test` and `relay/testec2` | `tests/services/proxy` and `tests/services/relay/{benchmark,testec2}` |
| `docs/qemu`, `integration_tests/qemu`, `integration_tests/guest`, `shared/mesh/meshlab` | `tests/labs/{qemu,guest,meshlab}` |
| QEMU examples, platform policies, proxy and dashboard samples | `examples/{labs,client,proxy,observability}` |
| `docs/mesh5` | Current input manifests and offline tools in `tests/integration/native`. Historical records in `retired/qualification/mesh5`. |
| HA, guest and native evidence, previous qualifications | `retired/qualification/{ha-parity,guest,native,releases}` |
| Earlier distribution and commissioning procedures | `retired/releases/docs`, `retired/installers/_v4` |

## Source audit

All 4,433 file entries in the starting archive have separate destinations.
The migration moved 1,008 files, including the 177 byte-preserved records
in the [archive inventory](../../retired/INVENTORY.tsv). The existing
[component notices](../governance/licenses-v0.85.1.md), package-local
fixtures and active versioned interfaces stay with their consumers. A
historical result is evidence about a previous tree. Current test drivers,
profiles and version-pinned generator inputs remain active.

## Source boundaries

- Keep `management`, `client` and `shared` at their stable domain roots.
  Protocol generator pins depend on `client/proto`, `shared/management`
  and `magefiles`. Go's `internal` rules also bind consumers to package ancestry.
- Keep fixtures referenced by `go:embed`, package-private tests and
  `testdata` beside the importing package. Standalone drivers and lab setup
  belong under `tests`. Publish a runnable topology under `examples/labs/qemu`
  for each new end-to-end guest workflow.
- The 5.0 manifest explicitly selects six packages. Optional desktop,
  storage, transport, Combined and upstream service sources continue to
  support separate builds or regression fixtures. Their presence does not
  enable an extra service or add it to the 5.0 release.
- Historical JSON, prior source digests and reports describe the old tree.
  Look up the matching revision before replay. The underscore on `_v4`
  keeps obsolete dashboard Go commands out of `go list ./...`.
- Keep component licenses with their source and refer to the original
  component terms for relocated examples. The [license inventory](../governance/licenses-v0.85.1.md)
  lists all notices. The package builder stages dependency notices from its
  verified module cache.

Use `make check-layout` before moving more files. It checks internal imports,
local links, the role roster, retained generator inputs and the lab plans.
If the local source inventory changes, inspect each changed input, rebuild
the affected packages and follow the [qualification guide](../qualification/README.md)
before recording an updated fingerprint.
