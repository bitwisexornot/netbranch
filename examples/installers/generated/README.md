<!-- README.md|examples/installers/generated/README.md|rev 4.0.0 -->
# Generated files

The [source installer](../../../installers/README.md) produces these types
during rendering, staging and deployment. Inspect the actual output of
`render` for the complete, site-specific file set.

| Example | Purpose |
| --- | --- |
| [central.toml](central.toml) | Management on site 0 with a generated installation ID. |
| [signal.toml](signal.toml), [relay.toml](relay.toml) | Local listener settings and verifier key used to generate unit arguments. |
| [agent.toml](agent.toml), [netbranch-mesh-agent.service](netbranch-mesh-agent.service) | Unattended Linux endpoint and service. |
| [netbranch-mesh.service](netbranch-mesh.service), [netbranch-signal.service](netbranch-signal.service), [netbranch-relay.service](netbranch-relay.service) | Management and transport service templates. Only the illustrated public verifier is included. |
| [transport.pem](transport.pem) | Deliberately invalid placeholder for a locally generated Ed25519 signing key. |
| [netbranch.Caddyfile](netbranch.Caddyfile), [netbranch-caddy.service](netbranch-caddy.service) | Managed ZeroSSL profile with a synthetic external account binding, proxy routes and dedicated unit. |
| [firewall.nft](firewall.nft), [active.json](active.json) | Central IPv4 policy and example receipt. The [firewall helper](../../../installers/native/firewall.py) generates fresh boot-specific digests. |
| [netbranch-firewall.service](netbranch-firewall.service), [95-netbranch-firewall.conf](95-netbranch-firewall.conf) | Policy startup and [unit ordering](../../../installers/native/FIREWALL.md). |
| [pdns.list](pdns.list), [auth-51](auth-51) | PowerDNS APT source and priority. The installer obtains the signing key from the publisher. |
| [pdns-netbranch.conf](pdns-netbranch.conf), [90-netbranch.conf](90-netbranch.conf) | PostgreSQL-backed authority and systemd override. |
| [zones.sql](zones.sql) | Read-only sample rows. Use the DNS helper to generate the complete seed transaction. |
| [request.json](request.json), [lan.toml](lan.toml) | Central reservation metadata and generated site assignment. Reuse the original directory to resume a reservation. |
| [hosts.json](hosts.json), [tsig.key](tsig.key) | Independent site import sample and a public, predictable fixture. Use a real site export for deployment. |
| [hosts.tsv](hosts.tsv) | Sorted, verified [site fallback](../../../docs/installation/central-sites.md#export-the-fallback-inventory) from the central PostgreSQL inventory. Deliver only to the selected site. |
| [manifest.json](manifest.json), [receipt.json](receipt.json) | Release digest inventory and local transaction status. Illustrative abbreviated file lists. |

The public key shown in the TOML examples and the example TSIG text have no
operational value. A deployment must use fresh key material. Keep the actual
private files outside Git. For the installer input and enrollment formats,
see the [parent directory](../README.md).
