# Releasing

One procedure, from a version number to a deployed package, and how to go back.
It is for whoever builds and deploys a release, and it reads as a checklist.

Test-only and documentation-only changes need no release.

## 1. Version

Set the version in `src/ntpgeo.c`, `tests/ui_test_fixture.h` and
`tests/test_cli.sh`, and add an entry to `CHANGELOG.md`. `make test` fails
without one.

## 2. Tests

On an OpenBSD host, with the tree synced:

```sh
make -k -j4 test
```

## 3. Validation

```sh
sh tests/validate_version.sh VERSION PREVIOUS_GOLDEN LABEL [DELTA_SCRIPT "FILES"]
```

`tests/validate_version.sh` builds from a clean tree, and refuses a warning.
`PREVIOUS_GOLDEN` is the previous release's `expected-golden` directory. The
script then runs, and each must pass:

1. `make test`: the suite, with the deterministic fuzzers, the differential test
   of the helpers against the parsers, and the hostile names test. The golden
   replay runs the characterization cases three times, and compares them with the
   previous release's, allowing only declared changes.
2. `make test-stress`, including the spoofed flood (`tests/test_flood.sh`).
3. `make test-ubsan`: the whole suite built with UBSan in trap mode (not its
   function check, which OpenBSD's execute-only text defeats).
4. `make test-analyze`: clang's static analyzer from the llvm package (base clang
   lacks it); a count above `tests/analyze-baseline` fails.

Not run by the script: `make coverage`, before a release that touches a parser
or the accounting. Compare it with the baseline in [testing.md](testing.md); a
function no test reaches gets a test or its reason there. Before a major
release, `tests/mutate.sh` on the files it changes.

It keeps the program, a source archive with its checksum, the logs, the new
`expected-golden` and a `BUILD.txt` in `$HOME/ntpgeo/VERSION` (`RELEASES` moves
it), and never replaces one that exists. In a Git checkout it refuses a dirty tree
and records the commit; otherwise `BUILD.txt` says `source=working-snapshot`.

### Delta files

A release that changes report output or a fixture declares it. `DELTA_SCRIPT` is
given the expected golden's `cases` directory and edits it, and `FILES` lists
every file it may change, relative to `cases`. The list must match exactly. These
scripts are one-offs, kept beside the release they belong to, and not in the
repository.

## 4. Package

```sh
make package          # ntpgeo-VERSION.tgz in the source directory
make package-check    # tests/test_package.sh on it
```

`pkg/build.sh` installs the program, manual and rc script into a temporary fake
root, runs `pkg_create`, and signs the result with `pkg_sign` when the secret key
exists. `make package-check` unpacks the package and checks the packing list, the
users, the directory annotations, that the program is this version, that the
manual and rc script match the sources, and the signature when the public key
is installed.

Copy the package into the release's directory.

## 5. Rehearsal, when the capture path changes

A root rehearsal on scratch paths: capture, `ntpgeoctl live` and a report run with
`doas`, checked for no warnings, no refused jobs, and the users each process runs
as. It uses its own `-D` and `-S`, in a directory 0700 `_ntpgeodb`, and can run
beside a production capture.

## 6. CI

Push, then wait for the GitHub workflows on the release commit, and deploy
only when they are green. "Fuzzing" runs on a push only when fuzzed code or
the fuzz harness changed (the `paths:` list in `.github/workflows/fuzz.yml`);
otherwise "OpenBSD validation" is the one to wait for.

```sh
gh run list --commit "$(git rev-parse HEAD)"
gh run watch RUN_ID --exit-status    # for each run listed
```

- "OpenBSD validation": `make test` and `make test-stress` as an ordinary
  user, then, as root, the privilege rules, the capture process's chroot and
  user, the whole pipeline and the locked descriptor.
- "Fuzzing": libFuzzer with AddressSanitizer on Linux, five minutes a target
  (ten on the weekly run, which always runs). A crash leaves its input as an artifact; add it
  to `tests/fuzz/corpus/TARGET/` with the fix.

## 7. Deploy

Deployment on a host that captures real traffic needs that host's operator's
authorisation. `tests/validate_version.sh`, `make test` and the rehearsal are safe
anywhere: they use temporary directories and disposable databases only.

1. Stop ntpgeo: quit the live display, or `rcctl stop ntpgeo`.
2. `doas sh pkg/deploy.sh ntpgeo-VERSION.tgz`. It refuses while ntpgeo runs, runs
   `pkg_delete ntpgeo` and `pkg_add`, then checks the package, the program version,
   both user ids, the directory's owner and mode, and that the database file is
   still there at the same size. It runs the setup scripts, networks first; a
   failed one is reported and does not undo the install.
3. Start ntpgeo again. Within a minute, `ntpgeo status` should show new rows and
   the Health page no capture drops.

`pkg_delete` keeps the users (it lists them as left behind) and keeps
`/var/db/ntpgeo` because it is not empty. It removes `/etc/rc.d/ntpgeo`;
`rc.conf.local` settings stay and apply again once the new package adds the
script back. Exit status 0 from a stopped capture means every accepted minute was
written.

## 8. Roll back

1. Stop the capture.
2. `doas sh pkg/deploy.sh` with the previous release's package.
3. Start capture, and repeat the checks above.

This needs no database change while the schema version is unchanged. Rolling back
across a schema change needs a backup taken before the upgrade: see below.

## Database compatibility

- The schema version is stored in `schema_version`. It is currently 5. It was 2
  for every release from 0.17.0 to 3.7.0, 3 in 3.8.0, 4 from 3.9.0, and 5 since 3.28.0.
- Capture opens the database writable and migrates forward only. Reports open
  read-only and never migrate; they read version 2 and 3 files, and one part way
  through an upgrade, as they are. What each upgrade does is in
  [storage.md](storage.md).
- No upgrade can be undone. A binary refuses to run against a schema newer than it
  understands, so a rollback across a schema change needs a backup. Take one with
  SQLite's `.backup` command while capture is stopped.
- Legacy (unversioned) databases have no minute rows: `top`, `countries`,
  `country` and `rate` still read their `traffic` table, and `stats` shows an
  empty window. `status` needs a `capture_session` table, so it fails on them,
  clearly. Since 3.94.0 no report reads their address rows (`source_minute`).

## Moving from 3.13.0 or earlier

`pkg/migrate-3.14.sh`, run once as root after the package is installed and while
ntpgeo is stopped: gives `/var/db/ntpgeo` to `_ntpgeodb`, sets the directory to
0700 and its files to 0600, and copies `/var/db/GeoIP/ip2asn-combined.tsv` to
`/var/db/ntpgeo/` keeping its date.

Rollback to 3.13.0: `pkg_delete ntpgeo`, `chown -R root:wheel /var/db/ntpgeo`, and
run the old binary. The schema is unchanged.

## What the package contains

| Entry | Installed as |
|---|---|
| `@newgroup`/`@newuser _ntpgeo:990` | The capture process and the helpers; home `/var/empty`, shell `/sbin/nologin`, class `daemon` |
| `@newgroup`/`@newuser _ntpgeodb:991` | The main process; owns the database directory |
| `@bin sbin/ntpgeo` | `/usr/local/sbin/ntpgeo`, stripped |
| `@bin sbin/ntpgeoctl` | A hard link to it, as `ntpctl` is to `ntpd` |
| `@man man/man8/ntpgeo.8` | The manual |
| `@man man/man5/ntpgeo.conf.5`, `@man man/man8/ntpgeoctl.8` | The configuration file and `ntpgeoctl` manuals |
| `share/fish/vendor_completions.d/ntpgeo.fish`, `ntpgeoctl.fish` | The completions for the fish shell, from `ntpgeo.fish` and `ntpgeoctl.fish`; fish finds them there |
| `share/examples/ntpgeo/ntpgeo.conf` | The example configuration: `capture on` set, every other setting commented out |
| `@sample ${SYSCONFDIR}/ntpgeo.conf` | Copied to `/etc/ntpgeo.conf` when there is none; kept on upgrade and removal if changed |
| `@rcscript ${RCDIR}/ntpgeo` | `/etc/rc.d/ntpgeo`, from `ntpgeo.rc` |
| `libexec/ntpgeo/ntpgeo-peeringdb` | The PeeringDB names helper (python3) |
| `libexec/ntpgeo/ntpgeo-dbip` | The DB-IP country database helper (python3, mmdblookup) |
| `libexec/ntpgeo/ntpgeo-networks` | The IPtoASN network file helper (python3) |
| `libexec/ntpgeo/ntpgeo-registry` | The registration ranges helper (python3) |
| `libexec/ntpgeo/ntpgeo-kinds` | The address kinds helper (python3) |
| `@sample /var/db/ntpgeo-peeringdb/`, `ntpgeo-dbip/`, `ntpgeo-networks/`, `ntpgeo-kinds/`, `ntpgeo-registry/` | The reference file directories, `0755 _ntpgeo` |
| `@sample /var/db/ntpgeo/` | The database directory, `0700 _ntpgeodb` |

Dependencies are sqlite3, libmaxminddb and python 3 (for the helpers), with the
versions installed on the build host as minimums. libpcap is in base. The helpers
and their setup scripts are in [reference-data.md](reference-data.md). ntpgeo warns
at startup, naming the script, when a default file is missing or older than 3 days
(45 for the country database). Package upgrades keep the files and the crontab.

The user ids come after the ports tree's registered ids, which ended at 905 in
October 2026 (`infrastructure/db/user.list`). If a future port takes 990 or 991,
`pkg_add` stops before changing anything; pick new ids in `pkg/PLIST`, the manual
and `tests/test_package.sh` together.

`pkg_create` wants `PORTSDIR` defined but does not use it here; `pkg/build.sh`
passes `/nonexistent`. `RCDIR` is `/etc/rc.d` and `SYSCONFDIR` is `/etc`.

## Signing key

Created once on the build host:

```sh
install -d -m 700 ~/.ntpgeo-signing
signify -G -n -p ~/.ntpgeo-signing/ntpgeo-local-pkg.pub \
    -s ~/.ntpgeo-signing/ntpgeo-local-pkg.sec
doas install -m 644 ~/.ntpgeo-signing/ntpgeo-local-pkg.pub /etc/signify/
```

`pkg_add` takes the signer from the key's name and looks for
`/etc/signify/ntpgeo-local-pkg.pub`; names must end in `-pkg`. The secret key is
not in git. Without it, packages are unsigned and need `pkg_add -D unsigned`
(`NTPGEO_UNSIGNED=1` for `pkg/deploy.sh`).
