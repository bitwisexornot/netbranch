#!/usr/bin/env bash
# generate.sh|shared/management/proto/generate.sh|rev 2.1.0
set -euo pipefail

# The original pair and the Go 1.26.12 rebuild are separate toolchains.
# Match protoc-gen-go first, then require its exact protoc-gen-go-grpc.
approved_plugin_pair() {
    case "$1" in
        7ced22bdc9dc30793b712dbffc31181e0fa9a992415d9006dc7232956fce8b99)
            [[ "$2" == 3c7f1d5361b0562a3c516010ee17ae9b8cf0e6ee41fb9fa9c2557931dea553f9 ]] ;;
        824bbd5d7aea02e845a08f61c590a35ac81db4315c4495ff442779f32e02664f)
            [[ "$2" == 409117acc6763c52245e586c4a7754ae31bfe4b87bf6bfc0e8f54b84ece5b167 ]] ;;
        *) return 1 ;;
    esac
}

# The private RPC replacement is independent of the management service.
# Supply an already reviewed, immutable Linux amd64 tool directory.
if [[ $# -ne 2 || "$1" != /* || ( "$2" != --all && "$2" != --proxy-only ) ]]; then
    echo 'usage: generate.sh /absolute/protobuf-toolchain --proxy-only|--all' >&2
    exit 2
fi
tools="$(realpath -e -- "$1")"
(
    cd "$tools/bin"
    sha256sum --check --strict - <<'PIN'
3d6aef252f3851bdee5a7e7a2c8c927d4980e014d8ac0f18c8ba2d6f084a0504  protoc
PIN
    message=$(sha256sum -- protoc-gen-go)
    service=$(sha256sum -- protoc-gen-go-grpc)
    if ! approved_plugin_pair "${message%% *}" "${service%% *}"; then
        echo 'Unrecognized or mixed Go generator pair' >&2
        exit 1
    fi
)
cd "$(dirname "$(realpath "$0")")"
inputs=(proxy_service.proto)
if [[ "$2" == --all ]]; then
    inputs+=(management.proto)
fi
"$tools/bin/protoc" -I . -I "$tools/include" \
    --plugin="protoc-gen-go=$tools/bin/protoc-gen-go" \
    --plugin="protoc-gen-go-grpc=$tools/bin/protoc-gen-go-grpc" \
    --go_out=paths=source_relative:. --go-grpc_out=paths=source_relative:. "${inputs[@]}"
