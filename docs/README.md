# ntpgeo developer documents

These describe how ntpgeo works inside. To install, run and read ntpgeo, use
the manual: `man ntpgeo` (source: `ntpgeo.8`).

| Document | What it is for |
|---|---|
| [design.md](design.md) | How packets are admitted, counted, analysed and stored, the module map, and reference details and measurements moved out of the manual and README. |
| [privilege-separation.md](privilege-separation.md) | The capture, main and database writer processes, their sandboxes, and the channels between them. |
| [release-and-rollback.md](release-and-rollback.md) | Verifying a release candidate, promoting it and rolling back. |
| [peeringdb.md](peeringdb.md) | PeeringDB network names: the helper, the file, how names are chosen, and the acceptable use policy. |
| [packaging.md](packaging.md) | Building the OpenBSD package, the signing key, deploying a release with `pkg_delete` and `pkg_add`. |

The user-facing record of changes is [../CHANGELOG.md](../CHANGELOG.md).
