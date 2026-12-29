<!-- README.md|client/README.md|rev 1.0.0 -->
# Endpoint software

The [native installer](../installers/README.md) builds `cmd/mesh-agent`
and `cmd/mesh-role` for Ubuntu 26.04 and Debian 13. The desktop, mobile
and embedded application targets are separate build products.

| Area | Code and scope |
| --- | --- |
| [Commands](cmd/README.md) | Agent, device and maintenance entry points alongside the standalone client CLI and signer. |
| [Status](status/), [errors](errors/) and [anonymize](anonymize/) | Connection reports, client errors and diagnostic redaction. |
| [Mesh agent](internal/meshagent/README.md) | Station, attended and machine identities, protected profiles, approval, enrollment, renewal and withdrawal. |
| [Route installation](internal/routemanager/routed/) and [lease guard](internal/leaseguard/README.md) | Apply authenticated routes, DNS and time-limited enforcement. |
| [Network interface](iface/) and [firewall](firewall/) | WireGuard, packet filters and OS-specific backends. `net/` holds socket hooks and `netevents/` observes link state. |
| [Daemon](server/), [gRPC](grpc/), [protocols](proto/) | Standalone client RPC surface and generated local bindings. |
| [Applications](ui/) | Desktop frontend, tray assets, services, translations and updater. See also [Android](android/), [iOS](ios/), [mobile](mobile/), [WebAssembly](wasm/) and [embedded](embed/) targets. |
| [SSH](ssh/), [VNC](vnc/), [link](link/README.md) and [jobs](jobexec/) | Standalone client services. Enabling the routed endpoint does not start them. |
| [System](system/), [MDM](mdm/), [configuration](configs/) and [fixtures](testdata/) | Platform detection, policy, defaults and package-local test inputs. |

For a routed endpoint select a single role per host and follow
[endpoint setup](../installers/native/mesh/ENDPOINTS.md). An alternate
coordinator changes the control origin. An entry site, identity or
interface change requires deliberate reprovisioning.
