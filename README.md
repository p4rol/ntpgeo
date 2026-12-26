# ntpgeo

ntpgeo shows where the clients of an NTP server come from. It watches the time
requests arriving on UDP port 123, looks up each sender's country and network,
and shows the traffic live in a six-page terminal display. It can also collect
quietly at boot and answer questions from seven days of history. It never
answers, changes or blocks traffic. It is written in C for OpenBSD.

## What it looks like

The Country page, drawn from the test data rather than real traffic. The
networks, addresses and figures are invented, and `make test` checks that
each picture matches the code.

![The Country page: countries ranked by packets, with their NTP versions, addresses and share](docs/screens/country.svg)

The other pages, from the same data:

<details>
<summary>2 Networks: the networks behind the traffic</summary>

![The Networks page: networks ranked by the addresses they send from](docs/screens/networks.svg)

</details>

<details>
<summary>3 Sources: the busiest addresses</summary>

![The Sources page: the busiest addresses, with their country and network](docs/screens/sources.svg)

</details>

<details>
<summary>4 Kinds: clouds, CDNs, relays, Tor and other kinds of address</summary>

![The Kinds page: traffic from clouds, CDNs, relays, Tor, crawlers and scanners](docs/screens/kinds.svg)

</details>

<details>
<summary>5 Protocol: the NTP versions and modes</summary>

![The Protocol page: the NTP versions and modes in the traffic](docs/screens/protocol.svg)

</details>

<details>
<summary>6 Health: whether ntpgeo is keeping up</summary>

![The Health page: capture, database, memory and lookups, all healthy](docs/screens/health.svg)

</details>

Press `?` on any page for a plain-English guide to it.

## Install

The package installs `/usr/local/sbin/ntpgeo`, its manual and the rc.d
script. It also installs completions for the fish shell, so Tab completes the
commands, options and values of `ntpgeo` and `ntpgeoctl`. It creates the users `_ntpgeo` and `_ntpgeodb` and the database
directory `/var/db/ntpgeo`. `man ntpgeo` has the full setup under GETTING
STARTED.

1. Install the libraries, and python3 for the helpers:
   ```sh
   doas pkg_add libmaxminddb sqlite3 python3
   ```
2. Build the package:
   ```sh
   make package
   ```
3. Add the package. If you sign your packages, leave out `-D unsigned`;
   [docs/releasing.md](docs/releasing.md) describes signing.
   ```sh
   doas pkg_add -D unsigned ./ntpgeo-VERSION.tgz
   ```
4. Fetch the reference data. Run each setup script once:
   ```sh
   cd /usr/local/share/ntpgeo
   doas sh setup-networks.sh
   doas sh setup-dbip.sh
   doas sh setup-peeringdb.sh
   doas sh setup-kinds.sh
   doas sh setup-registry.sh
   ```

Each script adds itself to the crontab of `_ntpgeo`, to keep its file
current. A file that is still fresh is not fetched again. `pkg/deploy.sh`
runs all five after it installs. The scripts are in `pkg/` in the source
tree.

- `setup-networks.sh`: the IPtoASN ranges, for network lookups.
- `setup-dbip.sh`: DB-IP's free country database, refreshed monthly (IP
  geolocation by [DB-IP](https://db-ip.com), CC BY 4.0). A MaxMind
  GeoLite2 file kept by `geoipupdate` also works.
- `setup-peeringdb.sh`: the network names and types from PeeringDB.
- `setup-kinds.sh`: the address kinds for the Kinds page, refreshed daily.
  These are the ranges that clouds, CDNs, relays and crawlers publish, Tor,
  Spamhaus DROP, and the networks of scanners and hosting companies.
- `setup-registry.sh`: the delegations of the regional registries. They
  show where addresses are registered, beside where they are located.

To upgrade, stop ntpgeo, then run `doas pkg_delete ntpgeo` and add the new
package. The database and the users stay.

ntpgeo is tested on OpenBSD 8.0.

## Quick start

Set `capture on` in `/etc/ntpgeo.conf` to the interface that receives your
NTP traffic; there is no default. `-i` overrides it for one run.

```sh
doas ntpgeo live -i em0            # watch the traffic now
ntpgeo live -F trace.pcap -D /tmp/t.db   # try it on a recorded file, no root
doas ntpgeo capture -i em0         # collect into the database
doas ntpgeo top -s 24 -l 10        # the ten busiest countries today
doas ntpgeo status                 # check that collection is working
ntpgeoctl live                     # the live display of the running capture (wheel)
ntpgeo kinds -s 24                 # traffic from clouds, relays, crawlers and Tor
```

## Documentation

- `man ntpgeo`: how to install, run and read ntpgeo. Start here.
- `man ntpgeo.conf`: the configuration file; `man ntpgeoctl`: showing and
  changing a running capture.
- `?` in the live display: what every page and column means.
- [CHANGELOG.md](CHANGELOG.md): what changed in each release.
- [docs/](docs/README.md): how it works inside, for developers and reviewers.

## Things to know

- The database keeps client IP addresses for seven days, or as long as
  `capture retention` in `/etc/ntpgeo.conf` says. Consider whether that
  needs to be declared or limited where you operate.
- It can grow large on a busy server: about 1.5 GB a day, or 11 GB for
  seven days, at 2,300 requests per second. FILES in the manual has the
  details; Health shows when the disk will be full.
- Individual addresses are kept in memory up to a budget (`-M`, by default
  half of the machine's memory); beyond it the least recently seen go.
  `ntpgeoctl memory SIZE` changes it while capture runs.
- Countries come from a database and are a best guess. An address is not a
  device: NAT merges many devices into one address, and addresses can be forged.

## Architecture

Packets are parsed in a separate, unprivileged capture process, and only a
separate writer process writes the database; a coordinator in the main process
does everything else. Every process is single-threaded, so there are no locks.
[docs/architecture.md](docs/architecture.md) explains how it fits together, and
[docs/README.md](docs/README.md) lists the other documents.

## Development

The program's sources are in `src/`, the tests are in `tests/` and the
package files are in `pkg/`.

- `make test-quick`: build, guards and unit tests, about 40 seconds once
  built.
- `make -j4 test`: the full suite, about 12 minutes from a clean tree and 5
  once built (on the build host, 2026-11-12); it is parallel safe.
- `make test-man`: the manual lints clean and matches options, commands, keys
  and defaults.
- `make readme-screen`: regenerate the pictures above after UI changes.
- `./tests/bench_ui --preview PAGE COLS ROWS`: draw one page from fixture data.
- `make ci-status`: recent GitHub Actions runs (needs `gh auth login`).
- [docs/testing.md](docs/testing.md) says what proves what, and
  [docs/releasing.md](docs/releasing.md) how a release is made.

## Bugs

Report bugs in [GitHub Issues](https://github.com/p4rol/ntpgeo/issues).
Report a vulnerability privately, as [SECURITY.md](SECURITY.md) describes.

## Licence

ntpgeo is free software under the ISC licence, the licence that OpenBSD
prefers for new code: see [LICENSE](LICENSE). Each source file has the same
notice, and `make test` checks it.

The reference files that ntpgeo downloads have their own terms.
[docs/reference-data.md](docs/reference-data.md) gives them, with the credits
that they ask for.
