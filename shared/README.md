<!-- README.md|shared/README.md|rev 1.0.0 -->
# Shared contracts and clients

These packages implement the release boundary between endpoints and
services. Keep public field names, generated descriptors and protocol
numbers stable. See [generator verification](../tests/integration/native/README.md#retained-generators).

| Area | Responsibility |
| --- | --- |
| [mesh](mesh/) | Signed topology, route plans and demand negotiation. [Mobile](mesh/mobile/README.md) journals device ownership. [Maintenance](mesh/maintenance/README.md) handles rollout decisions. [Transport](mesh/transport/) carries negotiations. |
| [context](context/), [externalipmap](externalipmap/), [netiputil](netiputil/) | Request keys, external address map validation and prefix compaction. |
| [hash](hash/) and [llm](llm/) | Argon2id helper and language model types. |
| [management](management/) | Endpoint models, generated HTTP and gRPC contracts, clients and routed network maps. |
| [signal](signal/) and [relay](relay/) | Signaling bindings and transport clients, framing and admission helpers. |
| [auth](auth/), [machine](machine/), [peerauth](peerauth/), [sessionauth](sessionauth/) and [sshauth](sshauth/) | Separate human, machine, peer, session and host identity checks. |
| [distributed](distributed/), [leasewindow](leasewindow/), [legacyha](legacyha/) and [lifecycle](lifecycle/) | Coordination and expiry semantics. The retained HA guards still have callers. |
| [metrics](metrics/), [profiling](profiling/) and [ratelimit](ratelimit/) | Observability and resource limits. |
| [testing_helpers](testing_helpers/) | Helpers imported by package tests. Standalone routing fixtures live in [tests/labs/meshlab](../tests/labs/meshlab/README.md). |
