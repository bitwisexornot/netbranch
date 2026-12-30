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
| Site authority | `N.wave.lan.` and `N.16.172.in-addr.arpa.` |
| Enrollment | Each site receives its own update key. Public HTTPS uses a separate registered hostname. |

Use separate control, overlay and LAN addresses. Resolve database and coordinator bootstrap names independently of the zones being commissioned. Never install a competing PostgreSQL primary during failover. Test site allocation, zone authorization, failover and withdrawal before release.
