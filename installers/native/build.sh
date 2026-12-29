#!/bin/bash
# build.sh|installers/native/build.sh|rev 5.0.2
# Build only on the host. The optional transport diagnostics do not ship.
set -euo pipefail
if [[ $# -lt 1 || $# -gt 2 || $1 != /* || $1 == / || -e $1 || -L $1 ||
      ( $# == 2 && $2 != --transport-checks ) ]]; then
    echo "Usage: build.sh /absolute/new-artifact-directory [--transport-checks]" >&2
    exit 2
fi
umask 077
cd -- "$(dirname -- "$0")/../.."
root=$(pwd -P)
out=$(realpath -m -- "$1")
if [[ "$out" != "$1" || "$out" == "$root" || "$out" == "$root/"* || ! "$out" =~ ^/[A-Za-z0-9_./+-]+$ ]]; then
    echo "Select a new canonical build path outside the checkout" >&2
    exit 2
fi
# These flags constrain only compilation. Product settings are file-backed.
export GOTOOLCHAIN=local GOPROXY=off GOWORK=off
export CGO_ENABLED=1 CGO_CFLAGS='-O2 -g0' CGO_CXXFLAGS='-O2 -g0' CGO_LDFLAGS='-O2 -g0'
test "$(go env GOOS)/$(go env GOARCH)" = linux/amd64
case "$(go env GOVERSION)" in
    go1.26.10|go1.26.12) ;;
    *) echo "Use Go 1.26.10 or 1.26.12" >&2; exit 2 ;;
esac
for tool in git make g++ readelf dpkg-deb sha256sum python3; do command -v "$tool" >/dev/null; done
mkdir -m 0700 -- "$out"
mkdir -m 0700 "$out/bin"
go_flags=(-mod=readonly -trimpath -buildvcs=false -p 3 -ldflags="-s -w -X github.com/bitwisexornot/netbranch/libraries/platform/version.version=5.0.0")
{
    printf '%s\n' 'netbranch-5.0 schema=5 version=5.0.0'
    git rev-parse HEAD HEAD^{tree}
    git status --short
    go version
    go env GOOS GOARCH GOAMD64 CGO_ENABLED CGO_CFLAGS CGO_CXXFLAGS CGO_LDFLAGS
    printf 'go build'; printf ' %q' "${go_flags[@]}"
    printf '\n'
    g++ --version
    dpkg-deb --version
    sha256sum go.mod go.sum installers/native/sources.lock.json tools/pki/nb-cert/Makefile
    grep '^replace ' go.mod
} > "$out/BUILD.txt"
native=installers/native/mesh
{
    find management/server/mesh management/tools/mesh shared/mesh "$native" \
        client/cmd/mesh-agent client/cmd/mesh-role client/internal/{meshagent,leaseguard,routemanager/routed} \
        libraries/platform/version shared/{leasewindow,management/endpoint,management/networkmap/routed,management/proto} -type f -print0
    printf '%s\0' go.mod go.sum tools/pki/nb-cert/Makefile tools/pki/nb-cert/vault.hpp tools/pki/nb-cert/pki.hpp installers/native/build.sh installers/install installers/README.md installers/native/sources.lock.json LICENSE management/LICENSE
} | LC_ALL=C sort -z | xargs -0 sha256sum > "$out/SOURCES.sha256"
# The offline cache must cover every selected module. Do not download in tests.
packages=(./management/tools/mesh ./client/cmd/mesh-agent ./client/cmd/mesh-role)
if [[ $# == 2 ]]; then packages+=(./services/transport/signal ./services/transport/relay); fi
go list -mod=readonly -p 3 -deps -f '{{if .Module}}{{.Module.Path}} {{.Module.Version}} {{.Module.Sum}}{{if .Module.Replace}} => {{.Module.Replace.Path}} {{.Module.Replace.Version}} {{.Module.Replace.Sum}}{{end}}{{end}}' "${packages[@]}" |
    LC_ALL=C sort -u > "$out/MODULES.txt"
go mod verify >> "$out/BUILD.txt"
go build "${go_flags[@]}" -o "$out/bin/netbranch-mesh" ./management/tools/mesh
go version -m "$out/bin/netbranch-mesh" >> "$out/BUILD.txt"
go build "${go_flags[@]}" -o "$out/bin/netbranch-mesh-agent" ./client/cmd/mesh-agent
go version -m "$out/bin/netbranch-mesh-agent" >> "$out/BUILD.txt"
make -C tools/pki/nb-cert -f Makefile -f ../../../installers/native/mesh/request.mk -j1 B="$out/bin" mesh-request >> "$out/BUILD.txt"
roles=(mobile-client device-manager fleet-updater)
for role in "${roles[@]}"; do
    go build -mod=readonly -trimpath -buildvcs=false -p 3 -ldflags="-s -w -X main.kind=$role" \
        -o "$out/bin/netbranch-$role" ./client/cmd/mesh-role
    go version -m "$out/bin/netbranch-$role" >> "$out/BUILD.txt"
done
for product in netbranch-mesh netbranch-request netbranch-mesh-agent "${roles[@]/#/netbranch-}"; do
    readelf -h -d -V "$out/bin/$product" > "$out/$product.abi"
done
if [[ $# == 2 ]]; then
    mkdir "$out/check-only"
    for service in signal relay; do
        go build -mod=readonly -trimpath -buildvcs=false -p 3 -o "$out/check-only/$service" "./services/transport/$service"
        go version -m "$out/check-only/$service" >> "$out/BUILD.txt"
    done
fi
bash "$native/package.sh" "$out"
install -m 0755 installers/install "$out/install"
cp "$native/roles.json" "$out/roles.json"
(cd "$out"; find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS)
printf 'Staged current roles in %s\n' "$out"
cat "$out/roles.json"
