<!-- README.md|tests/integration/native/README.md|rev 5.0.0 -->

# Two native builds on Debian 13 amd64

Run the host build twice in separate source and output directories. Keep
each build where it was created. GNU ld writes absolute object and output
names into the map. Use Go 1.26.12, Debian GCC 14 and a verified module
cache prepared as documented in `infrastructure_files/native`. Keep all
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
      bash infrastructure_files/native/build.sh "$work/a"
)
(
    cd "$right"
    SOURCE_DATE_EPOCH=1767225600 GOCACHE="$work/cache-b" \
      bash infrastructure_files/native/build.sh "$work/b"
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

Run the complementary `docs/mesh5/inventory.py` inspection on the actual
Debian archives. This report compares the build outputs and their staging
trees. It does not unpack packages, prove licensing sufficiency, check all
diagnostic binaries or qualify a running installation. Site credentials
and deployment configuration have no role in this build.

## Retained generators

From the checkout root, verify each retained generator family on a
disconnected build host with a complete, immutable tool directory and a
populated module cache. Keep this work in the host build lane. The legacy
shell scripts install Go tools and are unsuitable for this offline step.

```bash
d=tests/integration/native
python3 -IB "$d/contracts_test.py"
python3 -IB "$d/contracts.py" /approved/tools > /tmp/bindings-inventory.json
python3 -IB "$d/contracts.py" /approved/tools --pins /approved/reviewed.json
```

The first inventory records inputs and checks tool metadata without
generating files. Its expected exit code is 2. Run the second command
with reviewed pins when the toolchain is available. Exit 0 means all
three families reproduced their checked-in outputs twice. Exit 1 means
an error or a comparison failure. Exit 2 means at least one family
remains unverified. Review each family's status even when another fails.

The pin file is a flat JSON object mapping paths to 64 lowercase SHA-256
hex digits. Use tool-relative names from `tools` such as `bin/protoc`
and `include/google/protobuf/descriptor.proto`. Use repository-relative
names from each family's `inputs_sha256` and prefix its `outputs_sha256`
names with that family's directory, such as `client/proto/daemon.pb.go`.
Include both alpha generator source files, the module manifests and all
alpha YAML inputs. Obtain pins from a reviewed checkout and approved
toolchain. The inventory under test cannot grant approval to itself.

The stable HTTP model needs oapi-codegen v2.7.1. The alpha generator uses
Mage v1.17.2, libopenapi v0.41.2 and their transitive sources. The daemon
uses protoc 33.1, the matching standard includes, protoc-gen-go v1.36.6,
protoc-gen-go-grpc v1.6.1 and protoc-gen-grpc-gateway v2.26.3.
The separate Management plugin pair cannot regenerate the daemon family.
The comparison uses two fresh directories per family and rejects changed
inputs, unexpected files, symlinks, missing files or output drift.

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
