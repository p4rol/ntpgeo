# ntpgeo developer documents

These describe how ntpgeo works inside. To install, run and read ntpgeo, use
the manual: `man ntpgeo` (source: `ntpgeo.8`).

| Document | What it is for |
|---|---|
| [architecture.md](architecture.md) | Start here: how the pieces fit, the life of a packet and of a screen, and the module map. |
| [measurement.md](measurement.md) | What each number means, and what it cannot prove. |
| [storage.md](storage.md) | The database and address memory: schema, writing, retention, upgrades. |
| [security.md](security.md) | Threats, boundaries, promises, failure, and what is not defended. |
| [reference-data.md](reference-data.md) | Each source, its helper, its checks and its terms. |
| [testing.md](testing.md) | What proves what, and how to add a test. |
| [releasing.md](releasing.md) | One procedure, from a version number to a deployed package and back. |
| [writing.md](writing.md) | The rules for text operators read: one word for one meaning, short steps and sentences, and the words retired. |

The user-facing record of changes is [../CHANGELOG.md](../CHANGELOG.md).
