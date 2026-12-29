<!-- OFFLINE.md|tools/pki/nb-cert/OFFLINE.md|rev 1.0.0 -->
# Offline Debian 13 amd64 deployment

Use a trusted, signed-off checkout on the packaging workstation and target. The [package lock](debian-amd64.lock) names the exact Debian binaries, versions, architectures, byte lengths, archive locations and SHA-256 checksums. The native sources and local headers ship with this repository. Keep Debian binaries in the organization's package store with their original documentation, copyright files and licenses. Include the corresponding Debian source packages and comply with each package's terms when redistributing an installation kit.

The baseline is Debian 13.8 amd64 with its normal Essential packages. The lock includes the selected runtime and build dependencies, following Depends and Pre-Depends with the first available implementation when several satisfy an entry. Suggested and recommended packages are excluded. Existing systems can have additional constraints, especially development packages that match an exact libc version. Check the plan on a disposable copy of the intended target.

| Role | Direct inputs |
| --- | --- |
| `build` | g++, make, libc6-dev, libssl-dev |
| `peer` | libssl3t64 for nb-cert on the endpoint or offline issuer |
| `operator` | Python 3, openssl, postgresql-client-17 |
| `portal` | apache2-bin, libssl3t64 for a dedicated CGI listener |

The packaging workstation needs Python 3.11+, curl, archive trust roots and dpkg-deb. The offline verification host needs Python 3.11+ and dpkg-deb. Install these tools from trusted installation media if the image lacks them. A portal or endpoint running the administration script also needs the operator role. Select roles explicitly and use exactly the same selection in all three steps. Omit `--role` everywhere for a complete kit.

```sh
# Connected packaging workstation
python3 -IB tools/pki/nb-cert/packages.py fetch /srv/kit/debs --role peer --role operator
python3 -IB tools/pki/nb-cert/packages.py check /srv/kit/debs --role peer --role operator

# Offline inspection on the destination image
python3 -IB tools/pki/nb-cert/packages.py plan /srv/kit/debs --role peer --role operator
```

The dedicated destination must have a trusted parent and no group or public writes. Each download is verified before publication. A repeated fetch resumes an incomplete directory. A missing, extra, corrupted or substituted package stops verification. Protect the completed kit from writes and deliver the exact directory through an approved channel. The plan uses APT in simulation mode with downloads and removals disabled. Reject any unexpected changes or downgrade. If the plan is appropriate, recheck the kit from the trusted checkout and install from read-only media.

```sh
python3 -IB tools/pki/nb-cert/packages.py check /srv/kit/debs --role peer --role operator
sudo apt-get --no-download --no-remove --no-install-recommends install /srv/kit/debs/*.deb
```

Continue with the [build and enrollment steps](README.md#components). Review security updates before each production rollout. Refresh the whole tested dependency set when an approved package has been superseded. A missing mirror file is a reason to restore the exact cached package or perform a reviewed repin.

## Provenance

The lock uses the Debian trixie main release of November 21, 2026 and trixie-security main of December 26, 2026. The original Release signatures were checked with the distribution's trixie stable and archive automatic signing keys and the security archive automatic signing key. Both Packages.xz hashes in the lock correspond to the authenticated main/binary-amd64 indexes. The lock records an immutable dependency selection, with current deployment approval handled separately.

To review replacements, verify the current InRelease signatures against the target distribution keyring. Confirm release name, architecture, date and validity. Check each downloaded index against the corresponding signed SHA-256 entry. Resolve the full dependency set including all exact versions against those same indexes. Regenerate the lock records from Package, Version, Architecture, Size, SHA256 and Filename and preserve each role association. Rebuild and requalify the edited lock before use. The fetch command cannot update its own trust pins.
