#!/usr/bin/env bash
# generate-v6.sh|shared/management/proto/generate-v6.sh|rev 4.0.0
set -euo pipefail
if [[ $# != 2 || "$1" != /* || ( "$2" != --write && "$2" != --check ) ]]; then
    echo 'usage: generate-v6.sh /absolute/offline-bindings --write|--check' >&2
    exit 2
fi
tools=$(realpath -e -- "$1")
# Linux amd64 offline bindings kit, protoc 33.1 and Go 1.26.12 plugin pair.
(
    cd "$tools"
    sha256sum --check --strict --quiet - <<'PINS'
20f95fb179a32e5a721cc2b647a3cb43cd56b748dd1dd01b8cfbf88b4dd08a7a  bin/protoc
8b2ed1626d6fb569be4dbc9f05510d8ac9ded5c62cb9f2c1bb4230fac9a7e5cb  bin/protoc-gen-go
deb85f207540ef190294b5ded5dbb9ea9f2a733876429f91ebf71bc68cdf5e64  bin/protoc-gen-go-grpc
a3f7301ff2956ec2e30c2241ece07197e4a86c752348d5607224819d4921c9fe  include/google/protobuf/duration.proto
79c9bb541fdd52214ca3d3a2c991e0dfec5bb2a9a05ba2e061e3fc68b460407d  include/google/protobuf/timestamp.proto
PINS
)
cd "$(dirname "$(realpath "$0")")"
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
# The imported v5 source uses a historical go_package. Map the import
# explicitly without generating or rewriting any of the v5 files.
mapping=Mmanagement.proto=github.com/bitwisexornot/netbranch/shared/management/proto
"$tools/bin/protoc" -I "$tools/include" -I . \
    --plugin="protoc-gen-go=$tools/bin/protoc-gen-go" \
    --plugin="protoc-gen-go-grpc=$tools/bin/protoc-gen-go-grpc" \
    --go_out="paths=source_relative,$mapping:$out" \
    --go-grpc_out="paths=source_relative,$mapping:$out" netbranch_v6.proto
for file in netbranch_v6.pb.go netbranch_v6_grpc.pb.go; do
    if [[ "$2" == --check ]]; then
        cmp "$out/$file" "v6/$file"
    else
        install -Dm0644 "$out/$file" "v6/$file"
    fi
done
