<!-- README.md|tests/integration/native/README.md|rev 5.0.2 -->

# Native packages and contracts on amd64

Run the host build twice in separate source and output directories. Keep
each build where it was created. GNU ld writes absolute object and output
names into the map. Use Go 1.26.12 and GCC 15 on Ubuntu 26.04 LTS or GCC 14 on Debian 13.
Prepare a verified module cache using the [native guide](../../../installers/native/mesh/README.md). Keep all
product execution in isolated full-system guests. The following example
uses Bash, an existing workspace and two matching clean source trees.

```bash
set -euo pipefail
work=/absolute/new-workspace
left=/absolute/first-source
right=/absolute/second-source
mkdir -m 0700 "$work"
(
    cd "$left"
    SOURCE_DATE_EPOCH=1767225600 GOCACHE="$work/cache-a" \
      bash installers/native/build.sh "$work/a"
)
(
    cd "$right"
    SOURCE_DATE_EPOCH=1767225600 GOCACHE="$work/cache-b" \
      bash installers/native/build.sh "$work/b"
)
python3 -IB "$left/tests/integration/native/report.py" "$work/a" --source "$left" \
    --compare "$work/b" --other-source "$right" > "$work/comparison.json"
```

The comparison checks all build-manifest entries and rehashes the explicit
source manifests against each source tree. It requires equal source lists,
module lists, six executables, six Debian archive digests and the staged
distribution notices. For the request helper it checks every compiler
dependency in the retained GNU Make rule, matches each archive selection
to an unambiguous member, and compares the native object and resolved
link inputs. The compiler dependency digest uses relative repository
names and resolved system names. The map and dependency files contain
local paths and stay outside the packages and public record.

Run the complementary `tests/integration/native/inventory.py` inspection on the actual
Debian archives. This report compares the build outputs and their staging
trees. It does not unpack packages, prove licensing sufficiency, check all
diagnostic binaries or qualify a running installation. Site credentials
and deployment configuration have no role in this build.

## Retained generators

Run these steps at the repository root on Linux amd64. The connected
step needs Go 1.26.12, Python 3.11 or later, curl and a **new** absolute
directory outside the checkout. Use one host build lane for preparation
and regeneration. Run the comparison unit tests in a disposable QEMU guest.

```bash
set -eu
d=tests/integration/native
tools=/srv/build/netbranch-5-bindings
python3 -IB "$d/prepare-contracts.py" "$tools"
```

Preparation fetches the [protoc 33.1 archive](https://github.com/protocolbuffers/protobuf/releases/tag/v33.1),
checks the published SHA-256 before extraction and installs four Go
commands at explicit module versions. It uses the public Go module proxy
and checksum database. A fresh module cache under `tools/mod` records the
required archives and module metadata. The alpha build selects only the
generator package, excluding runtime code that embeds the previous bundle.
Keep the entire prepared directory together. The compiler and plugins
are build tools and stay out of the six packages.

| Family | Required tools | Outputs |
| --- | --- | --- |
| Stable HTTP | [oapi-codegen v2.7.1](https://github.com/oapi-codegen/oapi-codegen/releases/tag/v2.7.1) | Go types |
| Alpha HTTP | [Mage v1.17.2](https://pkg.go.dev/github.com/magefile/mage@v1.17.2) and [libopenapi v0.41.2](https://pkg.go.dev/github.com/pb33f/libopenapi@v0.41.2) from the project module graph | YAML bundle and Go types |
| Client daemon | protoc 33.1, matching descriptor, duration and timestamp imports, [protoc-gen-go v1.36.6](https://pkg.go.dev/google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.6), [protoc-gen-go-grpc v1.6.1](https://pkg.go.dev/google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.6.1), [protoc-gen-grpc-gateway v2.26.3](https://pkg.go.dev/github.com/grpc-ecosystem/grpc-gateway/v2/protoc-gen-grpc-gateway@v2.26.3) | Protobuf, gRPC and gateway Go bindings |

The daemon's generated header uses the version string `v6.33.1` for
the upstream 33.1 compiler. Management and proxy use a [separate toolchain](../../../retired/qualification/native/generators-06.json)
with protoc 34.1, protoc-gen-go v1.26.0 and protoc-gen-go-grpc v1.1.0.
The stable generator warns about limited OpenAPI 3.1 support. The comparison
establishes reproducible bytes for this specification. Review new 3.1
features separately before relying on them.

On the offline host, use a fresh working copy of the prepared directory
and a reviewed checkout. Keep the binaries and include files unchanged.
Go needs write access to its build and module caches. Network module
lookups, VCS acquisition and automatic toolchain downloads are disabled
by the verifier. Skip legacy install scripts during verification.

```bash
set -eu
d=tests/integration/native
tools=/srv/build/netbranch-5-bindings
python3 -IB "$d/contracts.py" "$tools" --pins "$d/contract-pins-07.json" > "$tools/report.json"
cmp "$tools/report.json" retired/qualification/native/contracts-07.json
```

In the guest, stage `tests/integration/native/{contracts.py,contracts_test.py}`
and `retired/qualification/native/generators-06.json` with their relative
paths intact. Run `python3 -IB tests/integration/native/contracts_test.py`
from the staged root. The tests check comparison and digest handling using
temporary files.

The verifier generates each family in two empty trees and compares
each result with the checkout. Changed inputs, unexpected files, symlinks,
missing files and byte drift fail verification. Exit 0 indicates a match,
1 signals a failure and 2 means at least one family remains unverified.
Omitting `--pins` runs inventory only and returns 2. Never use the inventory
to approve its own hashes. Review changes to the [pins](contract-pins-07.json)
against independent sources. The [supplier inventory](../../../retired/qualification/native/contract-suppliers-07.json)
records Go module checksums, notice files and compiler provenance.

## Resolver revision

The original comparison and purge observations describe the earlier
installation. Keep that evidence with the matching archives. To verify
the resolver revision, run the two native builds above and save the new
comparison outside the source tree. Then run the following command with
the immediate predecessor build and the private purge trial directory.

```bash
python3 -IB "$left/tests/integration/native/resolver.py" \
    "$previous" "$work/a" "$work/b" "$purge" "$work/comparison.json"
```

The comparison checks the agent service units, controls, notices and
package contents separately from the resolver executable. A rebuild
comparison does not count as a new purge trial.
