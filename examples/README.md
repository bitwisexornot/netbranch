<!-- README.md|examples/README.md|rev 1.0.0 -->
# Examples and staging inputs

Copy examples into a protected directory outside this checkout. Replace
placeholder hosts, addresses and identifiers. Supply real secrets only on the
intended system. An example cannot authorize a deployment.

| Path | Use |
| --- | --- |
| [installers](installers/) | One commissioning file per 5.0 role. See the [role and network matrix](../installers/README.md#1-select-the-host-role-and-network). |
| [labs/qemu](labs/qemu/) and [labs/guest](labs/guest/) | Host topologies and guest fixture inputs. Follow the [lab guide](../tests/labs/README.md). |
| [tests](tests/) | Artifact list for the separate end-to-end suites. |
| [pki](pki/) | Apache configuration, portal virtual host, PostgreSQL service file and machine template. |
| [client/policy](client/policy/) | Windows administrative templates and registry policy, macOS profiles and scripts. |
| [network/sharedsock](network/sharedsock/README.md) | Linux shared UDP socket example. |
| [composition](composition/), [proxy](proxy/) and [management](management/) | Standalone Combined YAML, resource and proxy profiles and the generated pricing example. These retain the licenses of the original components. |
| [observability](observability/) | Grafana dashboards for client, Management, Signal and Relay telemetry. |

Prior installer profiles stay with their archived interpreters in
[retired/installers](../retired/installers/). Their fields and services are
incompatible with the current installer.
