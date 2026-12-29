<!-- ROLES.md|installers/native/mesh/ROLES.md|rev 5.0.0 -->
# Local assignment and update services

Install each role independently on a fresh Ubuntu 26.04 or Debian 13 amd64 deployment.
The package creates a dedicated non-login user and a disabled service.
It contains no credential and makes no database or network connection.

| Package | Signed operations | Local boundary |
|---|---|---|
| netbranch-mobile-client | enroll, lookup, prepare, advance, abort, revoke | One fixed device and home |
| netbranch-device-manager | Same assignment commands | All managed devices of one home |
| netbranch-fleet-updater | stage, activate, result | Coordinator releases on one site arm |

## Provisioning

Use the package suffix as the role name. Supply the following TOML fields
in a root-owned 0400 file at `/etc/netbranch/roles/<role>.toml`. Commission
a separate signing identity for each installation. Keep all private signing
keys off the target. Public keys are padded standard Base64 encodings of
32-byte Ed25519 verification keys. IDs are distinct canonical UUIDv4 values.

| Required fields | Values |
|---|---|
| All roles | `contract = "netbranch-5.0"`, `schema_version = 5`, `role`, `network_id`, `site_id`, `installation_id`, `command_key` |
| mobile-client only | `device_id` |
| fleet-updater only | `arm` as A or B, independent `release_key`, approved `contract_sha256` and `schema_sha256` in lowercase hex |

Install a reviewed profile by atomic replacement. The unit uses systemd
credentials. A changed identity, scope or verification pin refuses journal
reuse. Preserve the original files and reconcile with the authoritative
owner before any recovery. Never clear the ledger to recover a service.

```sh
role=device-manager
(cd / && sha256sum -c "/usr/share/doc/netbranch-$role/SHA256SUMS")
systemctl enable --now "netbranch-$role.service"
systemctl is-active "netbranch-$role.service"
test -S "/run/netbranch-$role/command.sock"
```

## Command boundary

The signed request, operation result and privileged adapter shapes are the
typed Go records in `client/cmd/mesh-role`. A protected local dispatcher
submits one exact Go JSON request per root-only Unix sequenced packet,
up to 32 KiB, via `netbranch-<role> submit` on standard input without a
trailing newline. The command signature covers the domain
`netbranch-5.0/service-role`, one zero byte and the canonical typed JSON
command, including scope, operation, action, Unix issue and expiration
seconds and typed assignment or lease. The lifetime limit is 60 seconds.
After a lost response, read the current assignment or exact lease result.
A successful write is logged by action and operation without media,
geolocation, identities or signing material.

The assignment signer must first authenticate the enrolled binding,
verify station path and return receipts and commit the authoritative
revision. Both local journals enforce the original epoch and revocation
floor. This package does not open a sensor, transfer media, authorize
disclosure or replace the separately provisioned IP network client.

The updater reads the exact signed manifest from
`/etc/netbranch/roles/releases/<release digest>.json` and content from
`/etc/netbranch/roles/releases/<file digest>`. Use a root-owned 0750
directory and regular 0640 files with group `nb-fleet-updater`.
The fixed root-owned Unix sequenced-packet adapter at
`/run/netbranch-fleet-authority.sock` must restrict clients to the
updater UID, validate its deployment, check the live writer lease and
current approval, enforce quiescence and standby health, restart only the
approved coordinator unit and verify application health. Every exchange
has a fresh challenge bound to the installation, lease and step. Restrict
the socket group to the updater and grant mode 0660. The updater holds
no database credential or schema authority. A production adapter and a
deployment-specific health attestation remain external requirements.
Without the adapter the service cannot activate an update.

## Withdrawal and removal

Revoke or drain assignments and reconcile pending update receipts first.
The pre-removal hook refuses an active service. Stop the drained unit,
disable it, remove the package and verify the local control socket is gone.

```sh
systemctl disable --now "netbranch-$role.service"
dpkg --remove "netbranch-$role"
test ! -e "/run/netbranch-$role/command.sock"
```

The profile, private state at `/var/lib/netbranch-<role>`, release content
and non-login account remain under operator custody. Disabling the unit
prevents an unattended restart. Preserve tombstones, locks, receipts and
trust floors through reinstallation. This procedure leaves other roles
and independent application data untouched.
