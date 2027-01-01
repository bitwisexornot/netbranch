<!-- central-sites.md|docs/installation/central-sites.md|rev 4.3.0 -->
# Central site installation contract

Run the [native source installer](../../installers/native/netbranch-install/README.md)
from the root of a reviewed NetBranch checkout on Ubuntu 26.04 amd64.
Start with `./setup` and choose `central` for [guided setup](../../installers/native/netbranch-install/README.md#guided-installation).
For separate commands, use `./setup build` as an ordinary user, then `sudo ./setup prepare central /root/central.toml`.
Review the plan before `sudo ./setup install /root/central.toml`.
Verify [WAVE sign-in](../../installers/native/netbranch-install/README.md#verify-the-wave-connection)
before commissioning peers. In [Site Manager](../../management/server/mesh/v6/README.md#use-site-manager), check the gateway's site number in **Devices** after enrollment. Confirm route delivery independently.

The installer stages releases under `/netbranch-build`. The private overlay uses the complete RFC 6598 shared block `100.64.0.0/10`. The default rule allows communication in both directions between all enrolled peers. Operators can restrict this rule. It never authorizes an unenrolled peer, an administrative operation or a default route.

The optional [browser shortcuts](../../examples/installers/private-entry/README.md) open the WAVE-protected Site Manager. Use `https://nb-auth.lan/` on the configured LAN. The separate public link defaults to TCP 9443 and stays off until root opens it. The terminal installer works without either shortcut.

## Use a host master for the central recipe and site request

The [central master](../../examples/installers/install.toml) shares the
approved origin, writer, DNS and build inputs. Add `[site]` for one branch.
When setting `[site.expected_hosts]`, pin `requested_site` first. Specify only
extra approved host addresses. Expansion fills PostgreSQL, resolver and gateway
from the requested LAN number and checks the selected DNS site count. The
gateway still owns its actual inventory and any local MAC reservations.

Use `[site.hosts]` for additional static records that the gateway must
configure. For example, `archive = 204` installs `archive` at 172.16.N.204
on the assigned branch. Central copies these integer octets to `[hosts]`
in the reserved `lan.toml`. They work with requested or first-free numbers.
Use 2–99 or 200–251 and check the target WAVE checkout's
`installers/site/hosts.toml` before choosing a free name and slot. WAVE
checks collisions with its own service inventory during import. For a
standalone request, use `[hosts]` directly.

Each additional name must start with a lowercase letter, end with a lowercase
letter or digit and use 2–63 lowercase letters, digits or hyphens. Infrastructure,
DHCP and lease names are reserved. Keep the names and slots distinct from
`expected_hosts`, which checks records already managed by the gateway. A
changed request conflicts with its saved reservation. Enrollment verifies
the returned address for every extra host before writing DNS metadata.

After the [master installation](../INSTALLATION-TOML.md) and readiness checks,
reserve the site with the generated files. Return the gateway inventory through
the established handoff before enrollment.

```bash
sudo ./setup reserve-site /root/netbranch/generated/central.toml /root/netbranch/generated/site-request.toml
# After the assigned gateway returns its matching hosts.json
sudo ./setup enroll-site /root/netbranch/generated/central.toml /root/netbranch/generated/site-request.toml
```

Do not transfer the central master or `generated/` directory. Send only the
branch handoff. The flat recipes in the remaining examples remain supported.

## Addressing

| Purpose | Assignment |
| --- | --- |
| Central management | Sites 0 and 1 |
| Branches | Sites 2 through 254 |
| LAN | `172.16.N.0/24` with gateway .254 and DHCP .100 through .199 |
| PostgreSQL | `N.postgresql.wave.lan`, IPv4 .252 at every site |
| Unbound | `N.resolver.wave.lan`, IPv4 .253 at every site |
| DNS | PowerDNS Authoritative on both central .254 addresses, with one PostgreSQL writer |
| Static service names | `N.SERVICE.wave.lan.` under the operator-managed parent |
| Dynamic update zones | `dhcpN.wave.lan.` and `N.16.172.in-addr.arpa.` |
| Enrollment | Each site receives its own update key. Public HTTPS uses a separate registered hostname. |

Use separate control, overlay and LAN addresses. Resolve database and coordinator bootstrap names independently of the zones being commissioned. Never install a competing PostgreSQL primary during failover. Test site allocation, zone authorization, failover and withdrawal before release.

## Site number first

The leftmost DNS label is the decimal site number. For example,
`42.portal-cli.wave.lan.` is a static A record in `wave.lan.`. Its PTR
contains that exact name. The authoritative servers are `0.ns.wave.lan.`
and `1.ns.wave.lan.`. Reserve `ns` and every `dhcp` plus decimal number
label for infrastructure. The installer also reserves `unbound` and
`powerdns` and derives the service aliases from canonical records in
`hosts.json`. Each interface keeps exactly one PTR.

| Service | Central sites 0 and 1 | Branches 2 through 254 |
| --- | --- | --- |
| `N.unbound.wave.lan` | CNAME to `N.resolver.wave.lan`, IPv4 .253 | CNAME to `N.resolver.wave.lan`, IPv4 .253 |
| `N.powerdns.wave.lan` | CNAME to `N.gateway.wave.lan`, IPv4 .254 | Absent. The central authorities serve the branch. |

Static service MAC reservations belong in the gateway's LAN configuration.
Return its generated address inventory to the coordinator. Leave the MAC
list and service aliases out of `hosts.json`. PowerDNS publishes names
for the actual addresses. Kea keeps fixed reservations distinct from the
dynamic pool and its signed lease registrations.

Kea at site 42 prefixes lease names with `42.lease` and uses the qualifying
suffix `dhcp42.wave.lan.`. An example owner is
`42.lease-172-16-42-100.dhcp42.wave.lan.`. Only the zone
`dhcp42.wave.lan.` and the reverse zone `42.16.172.in-addr.arpa.`
receive this site's TSIG grant. The key identity `site-42.wave.lan.`
is independent of the owner name. A site key must never have update rights
on the shared parent.

Before moving an older database, back it up and prepare a new fenced writer
or a reviewed SQL migration. Seed and re-enroll in isolation, regenerate
DNS names in service configuration and certificates, verify both authorities
and refresh lease registrations. Switch only after testing. The installer
rejects old numbered forward zones and a dynamically writable parent,
preserving the old DNS data for rollback.

## Prepare the two authorities

Use [the annotated central recipe](../../examples/installers/central.toml) and
review `plan` and `render` first. The central installer invokes
[the DNS helper](../../installers/native/dns.py) during activation.
Each host needs its private .254 address before service startup. Both must
use the same writable PostgreSQL 17 endpoint, with TLS and its verified
writer name, a dedicated database, user and schema privileges.
Check that the current HA manager fences the previous writer.
The DNS helper never promotes a PostgreSQL node. A second empty database
would allocate duplicate sites.

PowerDNS Authoritative 5.1 listens on TCP and UDP 53 on the two central
addresses. Bind recursive resolvers separately. The Ubuntu package installation
uses the signed `resolute-auth-51` repository, priority 600 and the gpgsql
backend. It uses IPv4 wget or curl to obtain the repository key. When neither
is available the bootstrap installs wget and CA roots. A change in the reviewed
key digest stops the installation. With `dependencies = "offline"`, preinstall
the same 5.1 release of pdns-server and pdns-backend-pgsql and a working
PostgreSQL client. The offline path checks both versions and skips all
repository and package operations. Seed the distribution schema once. The installer generates native
forward and reverse zones for each site and two parents. The 255-site
profile yields 512 zones. Widening the default overlay peer policy never
grants permission to modify those zones.

Full activation requires the new Management and agent daemons. Until they
are available, restrict testing to the renderer and disposable test clusters.
Do not point these examples at an existing production database.

### Database identity and name resolution before DNS starts

The local static address `172.16.N.252` names the PostgreSQL host at site
N. It never by itself proves that this instance is the current writable
primary. Both central authorities require one stable `pg_host` endpoint,
backed by the existing HA writer service, not two independent databases.

Resolve that name **before** starting PowerDNS or relying on a generated
site export. An independent bootstrap resolver is sufficient. With a fixed
HA virtual IPv4 address, the host administrator can instead provision a
separate line in `/etc/hosts` on both authorities. Keep it outside any
generated site block. For example, if the approved HA service owns
`192.0.2.20` and its TLS certificate covers `pg-writer.internal`, the
illustrative mapping is as follows.

```text
192.0.2.20 pg-writer.internal
```

Replace that documentation address with the actual virtual address.
Verify with `getent ahostsv4 pg-writer.internal`. The name must follow
the fenced writer even after promotion. Do not pin a moving endpoint to
an individual server. Leave hostname verification enabled and make the
CA bundle readable by the `pdns` account.

1. The database administrator provisions a dedicated PostgreSQL 17
   database named `netbranch_dns` and a separate service login with the
   same name, on the existing HA service. Use a non-superuser with no
   cluster management privileges. The current initializer creates the
   vendor tables, indexes, metadata tables and temporary relations. Give
   it ownership only in this dedicated database. It needs authority to
   create objects in the chosen schema, create temporary tables and
   read and write those objects. Keep this role separate from WAVE users,
   the Management writer, migration owners and peer identities.
2. Configure SCRAM for the login, require TLS and restrict access to
   approved central hosts in PostgreSQL's host authentication rules.
   Provision its secret through the site's protected administrative
   process. Do not include a password in a shell command or SQL example.
   Review database audit logging for statements containing TSIG material.
3. Configure `pg_host`, `pg_port`, `pg_database`, `pg_user`, `pg_password`
   and `pg_ca` in the same root-owned 0600 central recipe on both
   nodes. The installer can prompt for missing values. The existing
   [DNS helper](../../installers/native/dns.py) uses the `psql` client and
   libpq with a temporary 0600 passfile, `sslmode=verify-full`,
   `target_session_attrs=read-write` and a five-second connection timeout.
   It passes SQL on standard input. The password is absent from command
   arguments and environment variables. The PowerDNS `gpgsql` driver
   reads its copy from `/etc/powerdns/pdns-netbranch.conf`, mode 0640,
   owner `root:pdns`, and uses the same writer and TLS parameters.
4. Seed the schema from the matching PowerDNS package on the primary.
   On recovery, inspect existing reservations and DNS records before
   re-enrolling. An earlier assignment of .1 to PostgreSQL or .254 to
   branch Unbound requires a planned database and host cutover. Reissue
   affected static records, update client resolver settings and test both
   authorities before retiring the old addresses. Do not merge old and
   new address conventions in a running site.

### Enroll the two fixed LANs

On each central authority, set `site` in its private central recipe to the
matching number 0 or 1. Prepare the LAN’s generated `hosts.json` and
`tsig.key` in one dedicated root-owned directory with mode 0700. The key
must be a root-owned regular file with mode 0600 or 0400. No allocation
or branch request is necessary. For the first site, run the following
from the repository root after schema initialization.

```bash
sudo ./setup enroll-central /root/central.toml /root/site-0
```

The native command and the named `./installers/install enroll-central` form both check the
site number against the returned inventory. Enrollment uses the same
transaction and verified export as branches. The resulting
`/root/site-0/hosts.tsv` carries the fixed names for this site only.
On central B use that host’s recipe, its separate key and the site 1
directory. Retain the original handoff on each site for idempotent replay.

## Reserve a branch

For a completed [site request](../../examples/installers/site-request.toml)
in a private directory, use the short command. The root-owned request
must have mode 0600, a stable label and the dedicated LAN interface.
The default handoff directory uses the label beside the request.

```bash
sudo ./setup reserve-site /root/central.toml /root/cedar.toml
```

For a missing or incomplete request, use this guided alternative. It asks
for the label and interface on a terminal, saves the request and reserves
the site. Keep the same request and handoff directory when retrying.

```bash
sudo ./setup reserve-site --config /root/central.toml --request /root/cedar.toml
```

Transfer `lan.toml` and `tsig.key` privately to the WAVE gateway, retaining
their absolute paths. In the WAVE checkout run
`sudo ./setup stage /root/site.toml /root/cedar/lan.toml` for this example.
Return `/root/site.lan/hosts.json` beside the protected key in the handoff folder.
Then run the following in the NetBranch checkout with the same request.

```bash
sudo ./setup enroll-site /root/central.toml /root/cedar.toml
```

### Direct helper inputs

Once the shared writer is initialized, run on either central host as root.
Use the destination gateway's dedicated interface. The label identifies this
operation across retries. Pick a fresh private directory below `/root`.

```bash
sudo python3 -IB installers/native/dns.py reserve \
    --config /root/central.toml --label cedar --interface ens18 --output /root/cedar
```

PostgreSQL serializes requests from both central sites. The first branch is 2.
The same label and key return the same assignment. Another key with the
same label, or exhausting the available sites, aborts without reuse.
The helper stores its retry fields in `request.json`. Deliver `lan.toml`
and `tsig.key` privately at the same absolute paths on the gateway, directory
0700 and files 0600. The gateway supplies its generated `hosts.json`.
Keep the TSIG private. Never share a signing key across branches.

## Enroll the returned inventory

Inspect the site number, gateway and proposed addresses on the active
coordinator. The private transfer for this example places the response
beside the original key. Do not import unknown inventory.

```bash
sudo python3 -IB installers/native/dns.py enroll \
    --config /root/central.toml --hosts /root/cedar/hosts.json --tsig /root/cedar/tsig.key
dig -4 @172.16.0.254 2.postgresql.wave.lan A +norecurse
dig -4 @172.16.1.254 -x 172.16.2.252 +norecurse
```

Substitute the assigned number for 2. Both authorities must agree.
For RFC 2136 updates use `site-N.wave.lan.` and HMAC-SHA256.
The authenticated update source must be `172.16.N.254`. Preserve this
address across the management path. The usual source NAT for other
forwarded services can otherwise prevent DDNS. Test a lease, renewal,
release and a database failover from an isolated branch before cutover.
The installer refuses implicit key replacement and conflicting A/PTR rows.
Keep working DNS during diagnosis, preserve the reservation and restore
the original key before retrying. A changed key requires an explicit,
coordinated rotation.

## Export the fallback inventory

Return one [hosts.json](../../examples/installers/generated/hosts.json)
with a decimal site number and one object mapping static labels to IPv4
addresses. Include `postgresql` .252, `resolver` .253 and `gateway` .254
at every site. Additional labels must begin with a lowercase letter and
use 2–63 ASCII letters, digits or hyphens with an alphanumeric last
character. Localhost, infrastructure aliases and DHCP lease names are
reserved. Additional services can occupy .2–.99 or .200–.251.
Only the gateway's DHCP configuration consumes service MAC addresses.

On enrollment the central writer serializes site changes under a
transaction lock. It validates the returned site and key and commits the
following records together.

| Table | Contents |
| --- | --- |
| `netbranch_lan` | Prior branch reservation and key binding. Central sites have fixed numbers. |
| `netbranch_site_inventory` | Site number, unique key digest, SHA-256 of the normalized fallback file and enrollment time. |
| `netbranch_site_host` | One row per address with immutable label, IPv4 address, canonical FQDN and optional service alias. |
| PowerDNS `records`, `tsigkeys` and `domainmetadata` | Matching A and PTR records, CNAMEs, per-site keys and scoped update permissions. |

Replaying the same input preserves the inventory. Different key material,
altered addresses, missing or added hosts or conflicting records stop the
transaction. Review the original manifest and prepare an explicit migration
for an intentional inventory change. Never delete an enrollment to make an
unreviewed update succeed.

[PowerDNS ignores disabled records](https://doc.powerdns.com/authoritative/backends/generic-sql.html#disabled-data).
A disabled SOA takes its entire zone out of service. Initialization stops
on disabled seed records. Reservation, enrollment and export each require
one enabled, authoritative SOA in both parents (`wave.lan` and
`16.172.in-addr.arpa`) and both site zones (`dhcpN.wave.lan` and
`N.16.172.in-addr.arpa`). Enrollment and export also check that the site's
static A, PTR and CNAME records are enabled and authoritative. The installer
leaves administrative disables in place. Check the affected record on the
writable primary, reconcile the operator's intent and verify the restored
answers on both authorities before retrying. Previously distributed files
remain local snapshots until each endpoint receives a reviewed update.

After commit the installer reads a consistent writer snapshot. It compares
the expected authoritative record set, validates the canonical names and
aliases and verifies the inventory digest before creating
[hosts.tsv](../../examples/installers/generated/hosts.tsv) beside the
returned file. The root-owned export uses mode 0600 and an atomic file
publication. If writing fails after commit, recover it with the following
command. A matching existing file is safe to reuse. A different file
requires a new path.

```bash
sudo ./setup export-hosts /root/central.toml 42 /root/cedar/hosts.tsv
sudo sha256sum /root/cedar/hosts.tsv
```

The Python dispatcher accepts the original named form,
`sudo ./installers/install export-hosts --config /root/central.toml --site 42 --output /root/cedar/hosts.tsv`.
Transfer only
this site's file through the approved private channel. Confirm the printed
SHA-256 at the destination, revalidate against the destination's reviewed
LAN inventory and let that host's installer manage its own `/etc/hosts`
section. Keep unrelated lines, including a separately managed stable writer
alias, outside that section. NetBranch never modifies a remote hosts file.

Use UTF-8, a first line of `# hosts.tsv|hosts.tsv|rev 4.0.0`, line-feed
terminators and literal tabs. Each remaining line has IPv4, canonical
FQDN without a trailing dot and short name, followed for service aliases
by alias FQDN and alias short name. Numeric IPv4 sorting, exactly one row
per address and the final newline are part of the digest. Nameserver glue,
lease names and dynamic addresses are intentionally absent. Short names
are local to one site. Never combine fallback files from multiple sites.

## Optional local agent on a central host

A coordinator can also participate as one local network peer. Complete central installation first. Keep a second private recipe for the agent. On a workstation, leave the invitation blank and run `netbranch up` from the active, unlocked local desktop or console after installation. On an unattended host use a distinct machine invitation. A central pair must never share a device identity.

```bash
sudo ./setup prepare join /root/local-peer.toml
# After reviewing the separate agent plan
sudo ./setup install /root/local-peer.toml --companion
sudo ./setup status --companion --json
```

The plan can report the primary installation as present. The explicit
`--companion` on `install` selects the separate agent on this host.
Use `--companion` on `resume-install`, `repair`, `upgrade` and `rollback`
to select that agent. Omit it to manage the primary installation.
For a reviewed staged join release use
`sudo ./setup install /root/local-peer.toml RELEASE --companion` with the
absolute directory from `sudo ./setup stage /root/local-peer.toml --json`.

The agent keeps a separate receipt, transition history and commissioning
journal under `/var/lib/netbranch/install/agent/`. The installer serializes
both roles under one host lock. It checks the shared license files and
refuses a different copy. Recover any interrupted central transaction
before servicing the companion. Upgrading the coordinator leaves this
peer running. An enrolled machine and an attended user require separate
hosts if both must be active at once.
