<!-- MIGRATION.md|installers/native/netbranch-install/MIGRATION.md|rev 6.2.0 -->
# Move a v5 network to a separate v6 deployment

Use the [source installer](README.md) from a verified checkout. Start with
the [inventory example](../../../examples/installers/migration.toml).
The operator provides one consistent inventory from the old installation.
The helper reads a v5 runtime profile for its network and site identifiers.
It never connects to a legacy database or follows profile references.

| Operation | Result | Effect on live access |
| --- | --- | --- |
| `migrate --plan` | Private JSON review with the source fingerprints, target origin, mappings and conflicts | None |
| `migrate --apply` | New directory of partial installer recipes and address checks | None |
| `prepare`, `install`, `reserve-site`, `enroll-site` | Normal v6 commissioning using fresh credentials | Explicit changes on the new installation |
| `migrate-coordinator` | Additive schema update for an existing v6 coordinator | Separate v6 maintenance operation |

## 1. Freeze an inventory

Keep the original services, database and identities isolated from the new
control plane. Back up both the application state and the independent
revocation ledger. Record the source inventory revision and verify that the
export describes that same revision across sites.

Run `./setup build` as an ordinary user from the reviewed checkout root.
Keep `migrate --plan` and `migrate --apply` separate. The operator must
approve the inventory between them. This example takes the
coordinator's runtime profile. Substitute a site-bound v5 profile for an
endpoint assessment. Use the private working directory on the assessment
machine only.

```bash
sudo install -d -o root -g root -m 0700 /root/branch-migration
sudo install -o root -g root -m 0400 /etc/netbranch/mesh/coordinator/runtime.toml \
    /root/branch-migration/runtime.toml
sudo install -o root -g root -m 0600 examples/installers/migration.toml \
    /root/branch-migration/inventory.toml
sudoedit /root/branch-migration/inventory.toml
```

Use an actual runtime profile with `contract = "netbranch-5.0"`,
`schema_version = 5` and `network_id`. A coordinator supplies
`bootstrap_site_id`. A site-bound profile supplies `site_id` and its
`role`. The old package recipe and reader-only profile lack sufficient
site identity. Never place a proof, token, private key, user password or
credential ID in the inventory.

The installer detects package profiles under `/etc/netbranch` for the
coordinator, readers, station agent, human client, machine client and
local service roles. A symlink or partial profile there also stops source
deployment. Leave those files intact. Commission v6 on clean hosts.

## 2. Describe the public facts

Set `schema = 1`, the absolute `profile` path, and the new public
`coordinator` HTTPS origin. Use all five collections. Enter an explicit
empty array for a collection with zero records. Copy the existing lowercase
NetBranch UUIDv4 identifiers from the inventory. They never become v6
installation IDs or grants.

| Collection | Required information | Decision |
| --- | --- | --- |
| `sites` | Unique `id`, unique `number`, unique `label` and LAN `interface`. At least one site must match the profile. | `kind = "branch"` is the default and requires 2 through 254. Use explicit `kind = "central"` for 0 or 1. |
| `allocations` | `site`, `label`, dotted IPv4 `address`, boolean `approved` | Preserve approved static LAN addresses. Use `extra = true` for additional hostnames outside WAVE's service inventory. An excluded allocation remains in the review. |
| `routes` | `site`, canonical IPv4 `prefix` | Only an exact `172.16.N.0/24` can produce a gateway recipe. Use `approved = false` to record a retired or unsupported route without publishing it. |
| `rules` | Unique `id` and `action` of `allow` or `deny` | Optional `source` and `destination` site IDs, `protocol` of `any`, `tcp` or `udp`, and a TCP or UDP `port`. Reconcile old policy explicitly before activation. |
| `principals` | Unique `id`, `site`, `kind` of `human`, `machine` or `station` and boolean `revoked` | Revoked principals remain retired. Every other principal requires a new enrollment. |

The static ranges are .2–.99 and .200–.251. PostgreSQL uses .252, the
resolver .253 and the gateway .254. Kea owns .100–.199. An approved
address outside its static LAN blocks application. Old peer addresses in
`100.64.0.0/10` belong to unproven registrations. Record those with
`approved = false`. The coordinator assigns new addresses only after
enrollment. No IPv6 inventory is accepted.

## 3. Review and stage

```bash
sudo ./setup migrate --plan \
    --config /root/branch-migration/inventory.toml \
    --output /root/branch-migration/review.json --json
sudoedit /root/branch-migration/review.json
```

Planning can return a successful exit with `state = "conflicts"` so the
operator can inspect every conflict. Require `state = "planned"` and
`conflicts = 0` before proceeding. Correct the inventory against the
authoritative records and use a new review filename for each attempt.
Check all exclusions and retired identities. Change only the top-level
`approved` in the conflict-free JSON to `true`. Changes to either input,
including comments, require another review. Approval is an explicit local
operator decision and carries no authority over the v6 network.

```bash
sudo ./setup migrate --apply \
    --config /root/branch-migration/inventory.toml \
    --review /root/branch-migration/review.json \
    --output /root/branch-migration/new --json
```

Use single-link root-owned mode 0400 or 0600 files under real, protected
directories. The profile limit is 1 MiB, inventory 4 MiB and review 16 MiB.
The [helper](../migration.py) rederives the mapping and checks both source
fingerprints, the JSON types and every field. It refuses an existing
destination. A complete tree is published by rename. All generated
directories use 0700 and files use 0600.

## 4. Commission new hosts

Transfer only the required role inputs to their intended clean hosts.
Keep the profile and review in protected custody. Preserve each branch's
absolute output path from its request.

| Staged file | Next operation |
| --- | --- |
| `migration.json` | Keep the accepted mapping with the migration receipts. Compare it to the current revocation and allocation records before cutover. |
| `central.toml` | Complete `sudo ./setup prepare central /root/central.toml` with a new WAVE link, fresh keys, an isolated PostgreSQL writer and the current HTTPS inputs. Install A first. Use the normal shared v6 identity procedure on B. |
| `sites/N/request.toml` | Branch only. Reserve the exact reviewed site with the new central recipe. The new handoff is created under `sites/N/handoff`. |
| `sites/N/hosts.json` | Expected static assignments for comparison. The actual gateway must generate the returned inventory independently. |
| `sites/N/extra-hosts.toml` | Optional assignments for non-service hosts. Append the entries to the empty `[hosts]` table in the destination's LAN copy before WAVE provisioning. Keep the original central handoff intact. |
| `workstation.toml` | Run `prepare join` and `install` with the approved recipe, then sign in as the current local user and approve that device. |
| `server.toml`, `sites/N/gateway.toml` | Complete the join recipe with a new one-use invitation. A gateway requires an invitation for N and a dedicated `172.16.N.254/24` interface. |

For example, after commissioning the new central using the completed
`/root/central.toml`, reserve branch 204.

```bash
sudo ./setup reserve-site /root/central.toml /root/branch-migration/new/sites/204/request.toml
```

The shared writer accepts the exact number under its allocator lock or
stops on a conflict. Keep the new key, request and handoff together for
retries. Complete WAVE's LAN setup. Place its returned `hosts.json` under
`sites/204/handoff`. Enroll only after the destination inventory agrees.

```bash
sudo ./setup enroll-site /root/central.toml /root/branch-migration/new/sites/204/request.toml
```

Enrollment checks the reviewed addresses while accepting additional valid
service names. Changed or missing assignments stop before the DNS write.
Central sites use the separate [central handoff procedure](README.md).
Compare their expected addresses to the generated central inventory before
running `enroll-central`.

## 5. Cut over or recover

Private enables all-to-all by default for new networks. When old rules are
present the staged recipe explicitly disables it pending policy review.
The old rule list is an inventory only. If current controls cannot express
a required restriction, keep the affected sites isolated. Verify signed
DNS, reachability, denied traffic, site withdrawal, browser sign-in and
logout on the new network before switching ingress. Never share one LAN
or overlay between two active control planes.

Before switching, reconcile new revocations and changed site reservations
against the latest authoritative state. If the inventory has changed,
discard the unused staging attempt and review a new snapshot. After
switching, roll back payloads through the [source lifecycle](README.md)
without replacing newer grant or revocation records. Returning ingress to
v5 requires fencing v6 and independently enforcing every later revocation
on the old system first. If that cannot be proven, leave access disabled.
No migration command restores a database, transfers a live session or
automatically reactivates an old service.
