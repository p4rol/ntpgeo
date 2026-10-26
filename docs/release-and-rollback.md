# Release, Promotion and Rollback

This is the procedure for turning a commit into a verified ntpgeo binary,
promoting it, and rolling it back. Verification is automated; promotion and
rollback on a production host are manual and need separate authorization.

## 1. Verify a release candidate

`release.sh` never touches a production install or database. Everything it
builds, installs and runs lives in a temporary directory.

From a clean Git checkout of the commit to release:

```sh
NTPGEO_PREVIOUS_BINARY=/path/to/currently-deployed/ntpgeo \
NTPGEO_RELEASE_STAGE=/path/to/release-stage \
sh release.sh
```

On a host without a Git checkout, use an archive made with `git archive`:

```sh
git archive --format=tar --output=ntpgeo-src.tar <commit>
sha256 -q ntpgeo-src.tar          # record this value
NTPGEO_RELEASE_SOURCE_ARCHIVE=/abs/path/ntpgeo-src.tar \
NTPGEO_RELEASE_SOURCE_SHA256=<value> \
NTPGEO_RELEASE_REVISION=<full 40-digit commit ID> \
NTPGEO_PREVIOUS_BINARY=/path/to/currently-deployed/ntpgeo \
NTPGEO_RELEASE_STAGE=/path/to/release-stage \
sh release.sh
```

The script:

1. Refuses a dirty tree, untracked source files, or an archive whose SHA-256,
   paths, file types or embedded commit ID do not check out.
2. Records the revision, OpenBSD version, compiler, installed packages and
   build flags.
3. Builds from the extracted source and runs `make test` (including fault,
   fuzz and release-workflow tests) and `make test-stress`. Build warnings
   are kept in `logs/build.stderr`.
4. In a disposable install directory it runs the previous binary, then the
   candidate, then the previous binary again against a disposable database.
   It checks each checksum before running, and checks that rollback restores
   byte-identical output and leaves the database unchanged.
5. Publishes `<stage>/<version>/` atomically, with both binaries, the source
   archive, all logs, `BINARY-SHA256` and a full `SHA256` manifest. A
   directory without a `COMPLETE` file is not a verified release.

## 2. Promote (manual, authorized)

Promotion is never automated. With authorization for the target host:

1. Check the artifact: `cd <stage>/<version> && sha256 -c SHA256 && sha256 -c BINARY-SHA256`.
2. Stop the running capture with SIGTERM and wait for it to exit. It flushes
   the current minute and prints its shutdown report. Exit status 0 means
   every accepted minute was written.
3. Keep the current binary as `ntpgeo.previous` next to the install.
4. Install the new binary with `install -m 555 ntpgeo <install path>`, then
   confirm `ntpgeo -V` prints the expected version.
5. Start capture, and within a minute confirm `ntpgeo status -d <database>`
   shows new rows and the live Health page shows no capture drops.

## 3. Roll back

1. Stop the new capture with SIGTERM.
2. Reinstall `ntpgeo.previous` and check its checksum against
   `BINARY-SHA256` from the release directory (`ntpgeo.previous` entry).
3. Start capture and repeat the checks from step 5 above.

Rollback needs no database change while the schema version is unchanged
(see below). Rolling back across 3.8.0 or 3.9.0 does: restore the backup
taken before promotion. Release verification has already rehearsed it on a disposable
database for every verified release.

## Database compatibility

- The schema version is stored in `schema_version`. It is currently 4. It was
  2 for every release from 0.17.0 to 3.7.0, 3 in 3.8.0, and 4 since 3.9.0.
- Capture opens the database writable and migrates forward only (legacy and
  versions 1 to 3 to version 4). Reports open read-only and never migrate;
  they read version 2 and 3 files, and one part way through an upgrade, as
  they are.
- Version 2 to 3 (3.8.0) moves every address row to the smaller
  `source_history` table in 30-minute steps and deletes the duplicate
  `source_minute` copy first, so the file does not grow. A stopped move
  resumes at the next start.
- Version 3 to 4 (3.9.0) rebuilds the small per-run tables in one
  transaction: one run table with integer keys, no format columns. If it
  fails, the file is unchanged and capture does not start.
- Neither upgrade can be undone: rolling back needs the backup.
- A binary refuses to run against a schema newer than it understands, so a
  rollback across a schema change needs a backup taken before promotion.
  Take one with SQLite's `.backup` command while capture is stopped.
- Legacy (unversioned) databases stay readable by the population report's
  legacy fallback. `status` needs a `capture_session` table, so it fails on
  them, clearly, as documented.

## Permissions

- Capture currently needs root, or BPF device access, and writes the database
  directory, including `-wal` and `-shm` sidecars. After start it restricts
  itself with `unveil` and `pledge`; see `privilege-separation.md` for the
  planned privilege drop.
- Reports need read access to the database directory only. They promise
  `stdio rpath flock`.
- GeoIP and ASN files must be readable by the capture account. ASN downloads
  need network access and happen before the sandbox starts.

## Authorization

- Verification (`release.sh`, `make test`, validation runs) is safe anywhere:
  it uses temporary directories and disposable databases only.
- Promotion and rollback on any host that captures real traffic require
  explicit authorization from the host's operator for that change.
