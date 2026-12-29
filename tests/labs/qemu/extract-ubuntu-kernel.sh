#!/bin/bash
# extract-ubuntu-kernel.sh|tests/labs/qemu/extract-ubuntu-kernel.sh|rev 1.0.0
# Extract the direct-boot fallback from the paired, verified Ubuntu cloud image.
set -euo pipefail
umask 077
if [[ $# != 2 || ! -f "$1" || -e "$2" || -L "$2" ]]; then
    echo 'Usage: extract-ubuntu-kernel.sh IMAGE NEW_KERNEL_FILE' >&2
    exit 2
fi
lock="$(dirname "$(realpath "$0")")/ubuntu26-amd64.kernel.sha256"
image="$(realpath -e -- "$1")"
output="$(realpath -m -- "$2")"
mapfile -t pins < <(awk 'length($1)==64 { print $1 }' "$lock")
[[ ${#pins[@]} == 2 && $(sha256sum < "$image" | cut -d' ' -f1) == "${pins[1]}" ]] || {
    echo "The image must match the paired Ubuntu 26.04.1 checksum" >&2
    exit 1
}
# Keep temporary raw images private and on the destination filesystem.
work="$(mktemp -d -- "$(dirname "$output")/.ubuntu-kernel.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
cd -- "$work"
qemu-img convert -f qcow2 -O raw "$image" ubuntu.raw
# In this exact GPT, partition 13 starts at 1 MiB and occupies 1023 MiB.
dd if=ubuntu.raw of=boot.raw bs=1M skip=1 count=1023 conv=sparse status=none
debugfs -R 'dump /vmlinuz-7.0.0-48-generic linux' boot.raw
printf '%s  linux\n' "${pins[0]}" | sha256sum --check -
chmod 0600 linux
ln -T -- linux "$output"
