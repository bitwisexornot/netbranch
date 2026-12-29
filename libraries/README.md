<!-- README.md|libraries/README.md|rev 1.0.0 -->
# Reusable Go packages

Import packages under `github.com/bitwisexornot/netbranch/libraries/`
using their full domain paths. These packages ship through their callers.
The protocol and service clients live in [shared](../shared/README.md).

| Domain | Packages |
| --- | --- |
| [network](network/) | `dns` handles nameserver data, `route` models routes, `sharedsock` shares sockets, `stun` performs address discovery and `trustedproxy` handles forwarding trust. |
| [observability](observability/) | `flow` contains client and generated flow messages. `formatter` supplies log formats, severity levels and platform hooks. |
| [platform](platform/) | `base62`, `monotime`, `version` and `util` cover encoding, clock handling, build identity, configuration, roots, capture and transport helpers. |
| [security](security/encryption/) | Encryption support and local protocol fixtures for package tests. |

The [shared socket example](../examples/network/sharedsock/README.md) has a
Linux-specific setup. Keep privileged execution inside disposable guests.
