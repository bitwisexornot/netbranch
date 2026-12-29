<!-- README.md|tests/labs/README.md|rev 1.0.0 -->
# Full-system lab

| Directory | Contents |
| --- | --- |
| [qemu](qemu/) | `run.py` creates temporary overlays and manages verified images, SSH, private links, actions and evidence. `prepare.sh` and its two TSV inventories describe the earlier offline overlay profiles. |
| [guest](guest/README.md) | Guest marker checks, readiness, recovery, database fixtures and separate HA scenarios. |
| [meshlab](meshlab/README.md) | Linux namespace tests for routing, withdrawal and transport negotiation. |

Use the [Ubuntu 26.04 image lock](qemu/ubuntu26-amd64.image.sha256) by default.
The [Debian 13 lock](qemu/debian13-amd64.image.sha256) supports the second
platform. Supply a standalone amd64 qcow2 image whose digest matches the
selected lock. Verify the release separately before trusting a new image.
Use Python 3.11+, QEMU system x86_64 and qemu-img, SSH/SCP, ssh-keygen
and cloud-localds, genisoimage or xorriso. The driver records KVM or TCG.
Boot and SSH setup can take several minutes under emulation.

## Run the installer plans

From the checkout root choose new paths outside the source tree. Keep the
base image read-only. Use only staging files intended for this test.

```sh
set -eu
stage=/srv/lab/netbranch-input
mkdir -m 0700 "$stage"
cp installers/install tests/installers/guest.py "$stage/"
python3 -IB tests/labs/qemu/run.py \
  --image /srv/images/ubuntu-26.04-server-cloudimg-amd64.img \
  --image-sha256 "$(awk '!/^#/ {print $1}' tests/labs/qemu/ubuntu26-amd64.image.sha256)" \
  --topology examples/labs/qemu/installer-plans.json \
  --artifacts "$stage" --output /srv/lab/new-plan-results
```

Choose `installer-plans-pair.json` for two independent guests and
bidirectional private-link checks. For package installation use
`installer-packages.json` or `installer-packages-pair.json` with the
[package prerequisites](../installers/README.md). The driver disables
guest Internet access. Stage signed distribution packages or use a
separately prepared and independently pinned lab image with dependencies
preinstalled. Keep the original Ubuntu lock intact.

Inspect `run.json`, the guest inventory, logs and per-action results in each
fresh output directory. Record exact image, source, program and package
hashes, accelerator, roles and exit status. A plan result says nothing about
service activation. Recovery, HA failover under traffic, signed grants and
DNS withdrawal require their own fixtures.

See [privileged execution notes](testing-privileged.md) and the
[guest examples](../../examples/labs/guest/) for individual controls. Older
numbered stages have their own platform and identity assumptions.
