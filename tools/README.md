<!-- README.md|tools/README.md|rev 1.0.0 -->
# Engineering and certificate utilities

| Directory | Role |
| --- | --- |
| [pki/nb-cert](pki/nb-cert/README.md) | Certificate and vault helpers used to build the station request utility. Optional issuer, portal and earlier writer commands have separate operating procedures. |
| [gotestsummary](gotestsummary/) | Go test reporting utility for developer output. |
| [idp-migrate](idp-migrate/) | Separately licensed migration utility. It cannot upgrade an old deployment into the 5.0 mesh. |

Use [installers](../installers/README.md) for production deployment. The
[PKI examples](../examples/pki/) contain sample paths and public names only.
Keep live CA keys and commissioning material outside source and lab artifacts.
