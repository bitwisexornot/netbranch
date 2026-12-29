<!-- README.md | retired/README.md | rev 1.0.0 -->
# NetBranch historical material

Current deployments start with the [installation guide](../installers/README.md). These records document prior configurations and test campaigns. Keep them out of native packages, build inputs and service activation.

| Directory | Purpose |
| --- | --- |
| [installers](installers/) | Superseded installation and packaging material. Check the recorded version before investigating an older installation. |
| [qualification](qualification/) | Original guest, mesh, high availability and release evidence. Interpret measurements and file inventories against their stated revisions. |
| [releases](releases/) | Previous release documents and development history. |

The [archive inventory](INVENTORY.tsv) maps all 177 archived source files
from revision `72f8eb242d71ea06408e057a13b5388f6b4fb630` to their current
locations with SHA-256 values. Files listed there retain the exact original
bytes, including historical README links, path labels and command lines.
Run archived instructions only in a matching historical checkout. The
[qualification index](../docs/qualification/README.md) explains how to
reproduce earlier measurements. The November Ubuntu image lock predates
the current lab image and is retained separately under `qualification/labs/locks`.

Restore a matching release, site configuration and backup together. Archived scripts can depend on obsolete paths, owners or network settings. Use the current operational checks to validate the restored service before reopening admission.
