<!-- README.md|examples/installers/generated/README.md|rev 6.0.0 -->
# Generated files

The [source installer](../../../installers/README.md) produces these types
during rendering, staging and deployment. Inspect the actual output of
`render` for the complete, site-specific file set.

| Example | Purpose |
| --- | --- |
| [central.toml](central.toml) | Management at `/etc/netbranch/central.toml` for site 0. References its private files and generated installation ID. |
| [database.toml](database.toml) | Restricted PostgreSQL login at `/etc/netbranch/secrets/mesh/database.toml`. The service verifies the writer's hostname. |
| [owner.toml](owner.toml) | Temporary profile for `migrate-v6` when migration credentials are supplied. The installer discards it after migration. |
| [signal.toml](signal.toml), [relay.toml](relay.toml) | Local listener settings and verifier key used to generate unit arguments. |
| [agent.toml](agent.toml), [workstation.toml](workstation.toml) | Alternative generated contents of `/etc/netbranch/agent.toml`. A machine references a private invitation. A human confirms enrollment in the browser. |
| [gateway.toml](gateway.toml) | Site gateway variant of `/etc/netbranch/agent.toml`. Use a site-bound invitation and the matching directly attached `.254/24` interface. |
| [netbranch](netbranch) | Attended CLI installed in `/usr/local/bin`. Run from the local desktop session. |
| [netbranch-mesh-agent.service](netbranch-mesh-agent.service) | Linux agent and withdrawal action during service shutdown. |
| [netbranch-mesh.service](netbranch-mesh.service), [netbranch-signal.service](netbranch-signal.service), [netbranch-relay.service](netbranch-relay.service) | Management and transport service templates. Only the illustrated public verifier is included. |
| [transport.pem](transport.pem) | Deliberately invalid placeholder for a locally generated Ed25519 signing key. |
| [netbranch.Caddyfile](netbranch.Caddyfile), [netbranch-caddy.service](netbranch-caddy.service) | Managed ZeroSSL profile with a synthetic external account binding, proxy routes and dedicated unit. |
| [proxy.Caddyfile](proxy.Caddyfile) | Existing proxy alternative. Merge the routes into the active ingress configuration and preserve that owner's certificate and listener policy. |
| [firewall.nft](firewall.nft), [active.json](active.json) | Central IPv4 policy and example receipt. The [firewall helper](../../../installers/native/firewall.py) generates fresh boot-specific digests. |
| [netbranch-firewall.service](netbranch-firewall.service), [95-netbranch-firewall.conf](95-netbranch-firewall.conf) | Policy startup and [unit ordering](../../../installers/native/FIREWALL.md). |
| [pdns.list](pdns.list), [auth-51](auth-51) | PowerDNS APT source and priority. The installer obtains the signing key from the publisher. |
| [pdns-netbranch.conf](pdns-netbranch.conf), [90-netbranch.conf](90-netbranch.conf) | PostgreSQL-backed authority and systemd override. |
| [zones.sql](zones.sql) | Read-only sample rows. Use the DNS helper to generate the complete seed transaction. |
| [request.json](request.json), [lan.toml](lan.toml) | Central reservation metadata and generated site assignment. Reuse the original directory to resume a reservation. |
| [hosts.json](hosts.json), [tsig.key](tsig.key) | Independent site import sample and a public, predictable fixture. Use a real site export for deployment. |
| [hosts.tsv](hosts.tsv) | Sorted, verified [site fallback](../../../docs/installation/central-sites.md#export-the-fallback-inventory) from the central PostgreSQL inventory. Deliver only to the selected site. |
| [manifest.json](manifest.json), [receipt.json](receipt.json) | Staged machine release and activated file inventory. All IDs, revisions and digests are illustrative. |
| [transition.json](transition.json) | Original and candidate receipts during a binary replacement. A successful upgrade retains the same record as `previous.json` for rollback. |

The installer generates two independent 32-byte secret keys for a new
network, `management.key` and `wrapping.key`. For a second central member
transfer those files and `transport.pem` privately as a set. Only the
installer handles the key format. Never generate a second key set for the
same deployment. Keep the PostgreSQL migration owner separate from the
service account. Do not substitute these illustrative profiles for live
installer output.

The public key shown in the TOML examples and the example TSIG text have no
operational value. A deployment must use fresh key material. Keep the actual
private files outside Git. For the installer input and enrollment formats,
see the [parent directory](../README.md).
