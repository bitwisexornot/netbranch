<!-- README.md|tests/README.md|rev 1.0.0 -->
# Test and qualification index

Run `make check-layout` from the repository root for read-only source
checks. Compile on the host. Run test programs, local services, browsers and
privileged network cases only inside isolated full-system QEMU guests.
Use the [current qualification record](../docs/qualification/README.md) to
distinguish source checks, actual guest observations and unexecuted cases.

| Directory | Scope |
| --- | --- |
| [installers](installers/README.md) | Role plans, rejected inputs, package and service checks in Ubuntu 26.04 or Debian 13. |
| [labs](labs/README.md) | Host driver, image locks, guest controls, one- and two-node examples and routing scenarios. |
| [integration](integration/README.md) | Cross-package Management database cases, generator and package verification. |
| [services](services/) | Proxy and Relay interoperability cases, throughput benchmark and fixture commands. |
| [meshcontrol](meshcontrol/) | Linux coordinator selection and failover cases. |
| [e2e](e2e/README.md) | Standalone agent network, proxy and job suites with shared guest harness. |
| [pki](pki/) | Isolated issuer, HTTPS and PostgreSQL exercises. See [PKI tests](../tools/pki/nb-cert/README.md#tests). |
| [packaging](packaging/) | Bats tests for release tag handling. |

Package-local Go files such as `*_test.go`, test data, mock implementations
and embedded SQL stay in their package to preserve private API access and
compile-time embedding. Locate them with `git ls-files '*_test.go' '*/testdata/*'`.
Compile a selected package with `go test -c -p 4 -mod=readonly -o /absolute/stage/case.test ./package`
and stage only its required inputs. Build tags, command arguments and guest
permissions vary by suite. Keep the [historical results](../retired/qualification/)
separate from each new run.
