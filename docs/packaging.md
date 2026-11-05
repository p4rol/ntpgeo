# Packaging and deployment

ntpgeo is installed as an OpenBSD package built with `pkg_create(1)` from
`pkg/PLIST`, without the ports tree. This note is for whoever builds and
deploys a release.

## What the package contains

| Entry | Installed as |
|---|---|
| `@newgroup`/`@newuser _ntpgeo:990` | the capture process and the download helpers; home `/var/empty`, shell `/sbin/nologin`, class `daemon` |
| `@newgroup`/`@newuser _ntpgeodb:991` | the main process; owns the database directory |
| `@bin sbin/ntpgeo` | `/usr/local/sbin/ntpgeo`, stripped |
| `@bin sbin/ntpgeoctl` | a hard link to it, as `ntpctl` is to `ntpd` |
| `@man man/man8/ntpgeo.8` | the manual |
| `@man man/man5/ntpgeo.conf.5`, `@man man/man8/ntpgeoctl.8` | the configuration file and `ntpgeoctl` manuals |
| `share/examples/ntpgeo/ntpgeo.conf` | the example configuration, every setting commented out |
| `@sample ${SYSCONFDIR}/ntpgeo.conf` | copied to `/etc/ntpgeo.conf` when there is none; kept on upgrade and removal if changed |
| `@rcscript ${RCDIR}/ntpgeo` | `/etc/rc.d/ntpgeo`, from `ntpgeo.rc` |
| `libexec/ntpgeo/ntpgeo-peeringdb` | the PeeringDB names helper (python3), `docs/peeringdb.md` |
| `libexec/ntpgeo/ntpgeo-dbip` | the DB-IP country database helper (python3, mmdblookup) |
| `libexec/ntpgeo/ntpgeo-networks` | the IPtoASN network file helper (python3) |
| `libexec/ntpgeo/ntpgeo-registry` | the registration ranges helper: the five registries' delegations (python3) |
| `libexec/ntpgeo/ntpgeo-kinds` | the address kinds helper: clouds, iCloud Private Relay, Tor (python3) |
| `@sample /var/db/ntpgeo-peeringdb/` | the PeeringDB names directory, `0755 _ntpgeo` |
| `@sample /var/db/ntpgeo-dbip/` | the DB-IP country database directory, `0755 _ntpgeo` |
| `@sample /var/db/ntpgeo-networks/` | the IPtoASN network file directory, `0755 _ntpgeo` |
| `@sample /var/db/ntpgeo-kinds/` | the address kinds directory, `0755 _ntpgeo` |
| `@sample /var/db/ntpgeo-registry/` | the registration ranges directory, `0755 _ntpgeo` |
| `@sample /var/db/ntpgeo/` | the database directory, `0700 _ntpgeodb` |

Dependencies are sqlite3, libmaxminddb and python 3 (for the helpers),
with the versions installed on the build host as minimums. libpcap is in
base. The package installs the setup scripts in
`/usr/local/share/ntpgeo/`: `setup-networks.sh` fetches the IPtoASN network
file, `setup-peeringdb.sh` the PeeringDB names, `setup-dbip.sh` the DB-IP
country database, `setup-kinds.sh` the address kinds and
`setup-registry.sh` the registration ranges; each adds its line to `_ntpgeo`'s crontab, and skips
the download while its file is fresh (`-f` forces it). `pkg/deploy.sh`
runs all five after `pkg_add`, networks first; a failed one is reported and does not undo
the install. ntpgeo warns at startup, naming the script, when a default
file is missing or older than 3 days (45 for the country database).
Package upgrades keep the files and the crontab.

The user ids come after the ports tree's registered ids, which ended at 905
in October 2026 (`infrastructure/db/user.list`). If a future port takes 990
or 991, `pkg_add` stops before changing anything; pick new ids in
`pkg/PLIST`, the manual and `tests/test_package.sh` together.

`pkg_create` wants `PORTSDIR` defined but does not use it here;
`pkg/build.sh` passes `/nonexistent`. `RCDIR` is `/etc/rc.d` and
`SYSCONFDIR` is `/etc`.

## Building

```sh
make package          # ntpgeo-VERSION.tgz in the source directory
make package-check    # tests/test_package.sh on it
```

`pkg/build.sh` installs the program, manual and rc script into a temporary
fake root, runs `pkg_create`, and signs the result with `pkg_sign` when the
secret key exists. `make package-check` unpacks the package and checks the
packing list, the users, the directory annotations, that the program is
this version, that the manual and rc script match the sources, and the
signature when the public key is installed.

## Signing key

Created once on the build host:

```sh
install -d -m 700 ~/.ntpgeo-signing
signify -G -n -p ~/.ntpgeo-signing/ntpgeo-local-pkg.pub \
    -s ~/.ntpgeo-signing/ntpgeo-local-pkg.sec
doas install -m 644 ~/.ntpgeo-signing/ntpgeo-local-pkg.pub /etc/signify/
```

`pkg_add` takes the signer from the key's name and looks for
`/etc/signify/ntpgeo-local-pkg.pub`; names must end in `-pkg`. The secret
key is not in git. Without it, packages are unsigned and need
`pkg_add -D unsigned` (`NTPGEO_UNSIGNED=1` for `pkg/deploy.sh`).

## Releasing

Every release passes, in order:

1. `make test`: the suite, with the deterministic fuzzers, the
   differential test of the helpers against the parsers, and the hostile
   names test.
2. The golden replay: `validate-version.sh VERSION PREVIOUS_GOLDEN LABEL`,
   kept in the home directory of the build host and not yet in this
   repository, which builds from a clean copy of the source,
   replays the characterization cases three times and compares them with
   the previous release's, allowing only declared changes.
3. The stress tests, `make test-stress`, including the spoofed flood
   (`tests/test_flood.sh`); `validate-version.sh` runs them.
4. `make test-ubsan`: the whole suite built with UBSan in trap mode (not
   its function check, which OpenBSD's execute-only text defeats);
   `validate-version.sh` runs it from 3.56.0.
5. `make test-analyze`: clang's static analyzer from the llvm package
   (base clang lacks it); a count above `tests/analyze-baseline` fails.
   `validate-version.sh` runs it from 3.57.0.
6. `make package package-check`.
7. A root rehearsal on scratch paths when the capture path changes:
   capture, `ntpgeoctl live` and a report run with `doas`, checked for no
   warnings, no refused jobs, and the users each process runs as.
8. The GitHub "Fuzzing" workflow green on the release commit
   (libFuzzer with AddressSanitizer on Linux).

## Deploying a release

1. Build, test and validate as usual; `make package package-check`.
2. Stop ntpgeo: quit the live display, or `rcctl stop ntpgeo`.
3. `doas sh pkg/deploy.sh ntpgeo-VERSION.tgz`. It refuses while ntpgeo runs,
   runs `pkg_delete ntpgeo` and `pkg_add`, then checks the package, the
   program version, both user ids, the directory's owner and mode, and that
   the database file is still there at the same size.
4. Start ntpgeo again.

`pkg_delete` keeps the users (it lists them as left behind) and keeps
`/var/db/ntpgeo` because it is not empty. It removes `/etc/rc.d/ntpgeo`;
`rc.conf.local` settings stay and apply again once the new package adds
the script back.

## Moving from 3.13.0 or earlier

`pkg/migrate-3.14.sh`, run once as root after the package is installed and
while ntpgeo is stopped: gives `/var/db/ntpgeo` to `_ntpgeodb`, sets the
directory to 0700 and its files to 0600, and copies
`/var/db/GeoIP/ip2asn-combined.tsv` to `/var/db/ntpgeo/` keeping its date.

Rollback to 3.13.0: `pkg_delete ntpgeo`, `chown -R root:wheel
/var/db/ntpgeo`, and run the old binary. The schema is unchanged.

## Testing the BPF lock

`tests/test_bpf_lock` needs root and opens `lo0`; `make test` runs it as a
skip. Run it with `doas ./tests/test_bpf_lock` during validation.
