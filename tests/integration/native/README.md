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
