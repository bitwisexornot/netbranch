#!/bin/bash
# bootstrap.sh|installers/native/netbranch-install/bootstrap.sh|rev 4.0.0
# Run from a reviewed checkout. Only Ubuntu's own package manager needs elevation.
set -euo pipefail
case "${1:-}" in
    --offline) offline=1 ;;
    "") offline=0 ;;
    *) printf '%s\n' 'Usage: bash bootstrap.sh [--offline]' >&2; exit 2 ;;
esac
if (( $# > 1 )); then
    printf '%s\n' 'Usage: bash bootstrap.sh [--offline]' >&2
    exit 2
fi
if ! grep -qx 'ID=ubuntu' /etc/os-release || ! grep -qx 'VERSION_ID="26.04"' /etc/os-release ||
   [[ $(dpkg --print-architecture) != amd64 ]]; then
    printf '%s\n' 'This source installer targets Ubuntu 26.04 amd64.' >&2
    exit 2
fi
cd -- "$(dirname -- "$0")"
needed=(ca-certificates coreutils curl git g++ make libssl-dev openssl python3)
missing=()
for pkg in "${needed[@]}"; do
    if [[ $(dpkg-query -W -f='${db:Status-Status}' "$pkg" 2>/dev/null || true) != installed ]]; then
        missing+=("$pkg")
    fi
done
if (( ${#missing[@]} )); then
    if (( offline )); then
        printf 'Missing offline Ubuntu packages: %s\n' "${missing[*]}" >&2
        exit 1
    fi
    apt=(/usr/bin/apt-get -o Acquire::ForceIPv4=true)
    if (( EUID != 0 )); then apt=(sudo "${apt[@]}"); fi
    "${apt[@]}" update
    "${apt[@]}" install --no-install-recommends --no-remove -y "${missing[@]}"
fi
if (( offline )) && [[ ! -f .build/toml.hpp ]]; then
    printf '%s\n' 'Copy the pinned toml++ header to .build/toml.hpp before an offline build.' >&2
    exit 1
fi
make -j2
printf 'Ready: %s/netbranch-install\n' "$PWD"
