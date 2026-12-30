<!-- central-sites.md|docs/installation/central-sites.md|rev 4.0.0 -->
# Central site installation contract

The source installer targets Ubuntu 26.04. It stages releases under `/netbranch-build`. The private overlay uses the complete RFC 6598 shared block `100.64.0.0/10`. The default rule allows communication in both directions between all enrolled peers. Operators can restrict this rule. It never authorizes an unenrolled peer, an administrative operation or a default route.

## Addressing

| Purpose | Assignment |
| --- | --- |
| Central management | Sites 0 and 1 |
| Branches | Sites 2 through 254 |
| LAN | `172.16.N.0/24` with interface .254 and DHCP .100 through .199 |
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
label for infrastructure.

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

## Reserve a branch

The guided form keeps answers for retries. Start with no file or an incomplete
[site request](../../examples/installers/site-request.toml) in a root-only directory.
On a terminal the installer asks for missing label and interface values. For
automation add `--non-interactive`. It reports missing fields before allocating.
The default handoff path is a directory named after the label beside the request.

```bash
sudo ./installers/install reserve-site --config /root/central.toml --request /root/cedar.toml
```

Return the generated `hosts.json` beside the protected key in the handoff folder.
Then run the second command with the same input file.

```bash
sudo ./installers/install enroll-site --config /root/central.toml --request /root/cedar.toml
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
dig -4 @172.16.1.254 -x 172.16.2.1 +norecurse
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
