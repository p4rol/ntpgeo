# ntpgeo

Native C/OpenBSD 7.9 CLI accounting tool for structurally admitted NTP data traffic.

## Build

Requires:

- libpcap
- libmaxminddb
- SQLite3
- libcurl
- zlib
- MaxMind GeoLite2 Country MMDB

On OpenBSD, install the required packages/ports as appropriate for your system.

```sh
make
```

## Release Verification

`sh release.sh` requires a clean tracked worktree, then builds that `git archive`
in a disposable directory and runs the
full test and stress gates, verifies the OpenBSD SHA-256 manifest, records the
version, and stages the binary without touching a production database. Set
`NTPGEO_PREVIOUS_BINARY` to verify a previous artifact can be copied back in a
disposable rollback directory. Promotion and service authorization remain
outside this script.

For fast feedback run `make test-quick` (build, ownership guards and unit-level
tests, well under a minute). The full suite is parallel safe: `make -j4 test`
takes about a minute, `make test` under three. `make ci-status` lists recent
GitHub Actions runs (OpenBSD build and tests, and the libFuzzer/ASan job); it
needs the GitHub CLI authenticated with `gh auth login`.

The OpenBSD build enables strict warnings. Run `make test` for CLI validation
smoke tests, real-parser/accounting C fixtures, capture-health layout regressions, and deterministic tests of the
capture scheduler used by the real event loop. `make test-schedule` runs only
the scheduling tests, without capture or external libraries. These cover
timer-only service, retained full batches,
idle waits, cooperative work limits, monotonic deadlines, and rate sampling
independent of navigation. `make test-parser` invokes the production `packet_cb`
with synthetic IPv4/IPv6 packets for every supported DLT, including options,
VLANs, extension headers, short control/private headers, wire/capture boundaries,
overlapping failure reasons, accounting failures, and reconciliation invariants.
Country lookup is explicitly stubbed; these tests need no capture, MMDB, database,
workers, or internet. Target-interface replay remains a separate integration test.

## Capture

For the user's PPPoE interface:

```sh
doas ./ntpgeo capture -i pppoe0
```

The PPP_ETHER decoder expects the OpenBSD 7.9 layout observed on pppoe0:

```text
0..1   PPPoE version/type + code
2..3   session ID
4..5   payload length
6..7   PPP protocol
8..    IP packet
```

The kernel BPF filter is:

```text
udp dst port 123
```

The program keeps counters in memory and hands minute snapshots to a bounded SQLite writer queue. The writer owns the capture database connection and reports backlog and commit duration on the live Capture health page. Phase 6 drains the queue on normal shutdown, with bounded cancellation and explicit unsaved-job diagnostics. Legacy UTC-minute/country/family buckets and source aggregates remain for compatibility; new session-keyed summary tables carry independently versioned metrics and explicit coverage. Retention is seven days, scheduled in the DB worker, never by blocking the capture thread. Capture performs no per-packet SQLite writes.

The admission rules, session observability, polling evidence, version and
validation tables, association scenarios and SQLite history semantics are
described in `docs/design.md`.

## Reports

```sh
./ntpgeo top -s 24
./ntpgeo top -s 1
./ntpgeo countries
./ntpgeo country US
./ntpgeo status
./ntpgeo population -s 24
./ntpgeo population -s 24 -c US -A 64500 -f 4
./ntpgeo population -s 6 -R aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
./ntpgeo live -i pppoe0
```

`status` prints the database filepath and its current size using a human-readable
binary unit, followed by the exact byte count, along with the stored row and
time-range information.

`top` accepts 1, 6, 12, 24, 48 and 72 hours.

`population` reports new session-keyed address counts, mode-3 request/source and
lifetime buckets, exact selected-data concentration, accepted polling quantiles,
source-weighted cohorts and guarded same-window association scenarios. Legacy
fallback preserves old packet/lifetime/hourly counts but explicitly lacks new
client evidence; it never reinterprets old intervals or ignores a run filter.
NAT, spoofing, outages, mixed data modes, and incomplete coverage are caveats.
Use `-c CODE`, `-A ASN`, `-f 4|6`, and optional `-R SESSION_ID`. `-n COUNT` is
accepted for legacy reporting; the new fixed bucket/cohort sections are not truncated.

`countries` prints all countries observed in the last 72 hours with the requested standard interval columns.

`rate` uses `minute_stats` for minute coverage. An incomplete interval reports unavailable average and peak-derived rates rather than treating missing minutes as zero traffic. A missing marker means that the collector did not durably report that minute; it does not prove that traffic was zero.

`live` keeps an exact, dynamically growing in-memory hash table of distinct
IPv4/IPv6 source addresses. Its display includes the total unique-source count,
the busiest source addresses with ASN (or `unknown`), packet shares, GeoIP country
and first/last-seen
times, family totals, NTP version/mode/stratum summaries, and malformed and
unknown-country counters. Source data is persisted as minute aggregates in
SQLite; detailed source records remain in memory for the live session.
Record-allocation failure means new sources cannot be retained and is reported
explicitly. Pointer-index growth failure can continue retaining exact records
in existing chains, with separate growth diagnostics. Normal operation has no
fixed source-count limit.

Capture health separates exclusive outcomes from overlapping invalid-version,
mode, data-stratum, short-wire-header, and control/private-format reasons.
Invalid/truncated packets do not enter successful country/source accounting or
valid header tables; control/private enter only version/mode tables. Non-UDP,
other ports, other link protocols, and complete fragments are ignored rather
than called malformed. No fragment reassembly is performed.

Live mode looks up each new source in an IPtoASN combined TSV database and
prints the ASN page with dynamically growing source counts, packets, share,
observed country, and organization. The page uses the latest analysis snapshot, so
all three counters advance together. Press `s` to sort by sources, `P` by
packets, `S` by share, `a` by active5, or `r` by packets/source; ties are
deterministic by ASN. ASN rows are not limited to the top 64. An ASN is marked
`multi` when the TSV range countries of observed sources differ; that column
is ASN range metadata, separate from GeoIP source country.
The default is `/var/db/GeoIP/ip2asn-combined.tsv`. When that default file is
missing or older than 24 hours, ntpgeo downloads and validates
`https://iptoasn.com/data/ip2asn-combined.tsv.gz`, then atomically replaces it.
Use `-U` to force an update or `-u URL` to select the download URL. Updates use
HTTPS verification, bounded time/decompression/output sizes, and an exclusive
lock; a failed update leaves an existing valid file untouched. `-a PATH`
selects a local database and disables automatic updates; `-a off` disables ASN
lookups. Rows with ASN 0, country `None`, and organization `Not routed` are
valid unrouted ranges; their stored country is `??` and they are reported
separately. Malformed rows are skipped with their own diagnostic counter. A
missing database remains fatal when ASN mode is enabled. Lookups use sorted in-memory
IPv4/IPv6 ranges and do not perform DNS or worker-thread I/O.

Capture and live startup report each preparation stage on stderr, then print
`startup complete; starting capture in 1 second` before entering the capture
loop. Live is a six-page interface: 1 Country (the country ranking),
2 Networks (ASN information), 3 Sources (the busiest source addresses),
4 Protocol (NTP version/mode/stratum tables), 5 Population (a session-live
source-population dashboard with activity/churn windows and bucket detail; `b`
toggles overview/detail), and 6 Health (capture health with exclusive outcomes
and reconciliation; `r` shows traffic rates). Every page header carries the
request count and latest one-second request rate and, away from Health, a
capture-loss warning.
Press `1`-`6` to select a page, Tab or Right Arrow for next, Shift-Tab or Left
Arrow for previous, and `q` or Ctrl-C to quit. Keyboard input is nonblocking
and terminal settings are restored on every exit path. All layouts remain
adaptive to terminal width and height.

The shared header shows a local clock, monotonic session uptime, and selected
Traffic/Networks/Protocol/Health/Population tabs. The footer lists only controls
that fit; `?` opens page-specific help written for newcomers (Up/Down and Page
Up/Down scroll it), Esc closes it, and `C` toggles monochrome. On pages 1 and 2,
`/` starts a search: type a word such as `china`, an address, an organization, or
an ASN, press Enter to keep the filter, and Esc to remove it. Matching ignores
case and accepts full country names as well as codes; shares and totals still
describe all accounted traffic.
Existing navigation, view, sort, and quit keys are unchanged. Foreground-only
color is disabled for `-o plain`, redirected stdout, `TERM=dumb`, or any present
`NO_COLOR` value (including empty). Keyboard teardown restores original stdin
status flags as well as terminal settings. Display aliases use ASCII: controls
and non-ASCII bytes become `?`; stored organization bytes are not changed.

Live formatting is centralized and locale-independent. Detailed integer values
use thousands separators and remain exact. Existing percentage values use one
decimal at 1% and above, two decimals below 1%, and `<0.01%` for a positive value
smaller than 0.01%; an unknown denominator is `N/A`, not zero. Timings retain
their supplied precision and switch between `us`, `ms`, seconds, and longer
durations. Byte summaries use IEC units. Shortened text has a visible marker,
and full source addresses and original organization bytes remain accessible in
detail views. No renderer changes the underlying sampling, counts, or model.

Styles use terminal foreground colors only, so the user's background and palette
remain in control. Selected navigation/sort headers use cyan/bold, known healthy
status uses green, existing warning/unavailable states use amber, and existing
capture failure states use red. No new packet-loss threshold or health predicate
is introduced. Monochrome retains literal status labels and the `*` sort marker.
The standard ANSI subset also works on 256-color terminals; plain and redirected
output contain no color or cursor-control sequences.

`make test-ui-format`, `make test-ui-layout`, and `make test-ui-bench` cover
formatting, all views, navigation, styling, and exact-value/snapshot immutability.
The layout matrix includes 80x24, 100x30, 120x40, 160x45, and 200x60; additional
40-column and 20-row cases verify complete detail and matrix-cell recovery.
`make bench-ui` measures frame construction, final clipping/styling, and a mock
write sink without capture, workers, MMDB, SQLite, or live network operations.
`./tests/bench_ui --extended` adds detail/help/sort views.
`./tests/bench_ui --preview 1 120 40` prints a single deterministic, capture-free
page for visual inspection (page, columns, rows); it is fixture data, not live
traffic. The preview is plain output and never acquires packets or opens a
database.

In an isolated OpenBSD comparison against `ae2abd2`, sampled primary-page
mean/p95/maximum redraw times were:

| Page | Baseline (ms) | Redesigned (ms) |
|---|---:|---:|
| Traffic | 0.193 / 0.421 / 0.487 | 1.516 / 1.751 / 2.105 |
| Networks | 0.928 / 1.090 / 1.491 | 2.490 / 2.738 / 2.969 |
| Protocol | 0.114 / 0.157 / 0.168 | 0.305 / 0.468 / 0.523 |
| Health | 0.116 / 0.169 / 0.171 | 0.143 / 0.153 / 0.274 |
| Population | 0.094 / 0.121 / 0.150 | 0.129 / 0.179 / 0.212 |

The comparison uses identical fixture values and harness files, including the
real copy/sort of 1,000 ASNs. Presentation is measurably heavier, despite unchanged
capture/statistical code. Small samples and a mock sink do not establish actual
terminal/network tail latency or unchanged live BPF loss. No new dependency,
packet-path formatting, statistical calculation, or database operation is added.

Page 1 ranks countries by accounted `DATA` packets, with NTPv1 to NTPv4
packet counts, sources, mode-3 requests per source and share. Count columns are exact comma-grouped integers;
share and ratio denominators are unchanged, with unavailable denominators
displayed as `N/A`. Country names use a static common-code catalog with code
fallback, not additional lookups. `d` opens detail for the top row, including a
per-version table of packets, addresses and packets per address. `v` switches to
the NTP versions table, one row per country in ranking order: addresses that used
each of NTPv1 to NTPv4 (`-` for none), `Old ver%` (the share of the country's data
packets sent as NTPv1 to NTPv3) and, on terminals at least 100 columns wide,
packets per address for each version. Pressing `v` again shows validation outcomes.
The Networks page has the same versions table, one row per network in the
selected sort order.

Page 3 lists the busiest retained source addresses full width: organization,
ASN, country, data packets, share, mode-3 requests and time since last seen.
`/` searches, Up/Down scroll, and `d` shows one address in full, preserving the
full address and reversibly escaped stored organization bytes. Narrow tables
hide lower-priority columns before shortening addresses or clipping text.

Page 2 keeps the existing descending `s/P/S/a/r` sorts and `v` views, and shows
NTPv1 to NTPv4 packet counts beside each network's data packets. The selected
column has `*` plus a trusted color span when color is enabled. `n` toggles the
small user-provided cosmetic ASN-name catalog (default on); these labels are not
ASN database facts. Off/unmapped rows use stored organization text safely clipped
for display. `d` shows the selected row's full escaped original, `[`/`]` select
ranked records, and `{`/`}` scroll long detail or oversized version groups.
Narrow version tables fold into complete per-value rows rather than clip counts.
CC/MIXED is ASN range metadata,
not physical geography. Known top-3/5/10 shares retain their original denominator.

Page 4 presents protocol outcomes separately from accounted data, with VERSION,
MODE, and STRATUM tables. Wide screens use three panels when exact fields fit;
otherwise tables stack. `[`/`]` scroll overview/diagnostics or page existing
cross-tab columns, `{`/`}` page matrix rows independently, and `d` opens full
protocol diagnostics. Row/column omission indicators keep every cell reachable,
including on 80x20 screens. Matrix membership and
cell values are unchanged, including zero columns for excluded data modes.
Version header counts include control/private; per-source ratios use tracked
data and overlapping version-source masks. Stratum 0 is context-dependent
(unspecified client / possible server KoD), not inherently an error. Reason
counters can overlap and are not summed into invalid outcomes.

Page 6 keeps the original health predicate and highwater update. `d` toggles the
complete technical view; `[`/`]` scroll, including rows that cannot fit the
overview. BPF drops/receive are raw platform counters, with NTP loss fraction
explicitly `N/A`; the delta is since the capture-stat baseline, not the last UI
frame. Performance uses supplied units: dispatch/DB integer milliseconds remain
coarse, while nanosecond peaks and measured millisecond doubles use readable
durations. Analysis completion age is wall-clock age, not monotonic snapshot age.
Source block/index/retired byte sizes are allocated-accounting values, not RSS.

Page 5 separates measured source-IP population/activity from inferred polling and
EXPERIMENTAL association scenarios. `b` toggles request/lifetime buckets, `p`
cycles observed intervals/cohorts/overview, `m` toggles the guarded model, and
`d` adds methodology/raw values. `[`/`]` scroll every view without changing its
sample or membership. Young activity windows display `N/A`; raw observations
remain in detail. Churn and all-data concentration retain their original
denominators and availability masks. Polling reports the original interval
ranges (not invented midpoint medians); source-weighted cohort means are not
retained and display `N/A`. Model brackets retain two significant figures and
are scenarios, not confidence intervals or physical-device counts.

Periodic live refresh uses monotonic time, independent of wall-clock changes
and UTC-minute database persistence. Instantaneous QPS samples accounted packets
on its own one-second monotonic timer, divided by actual elapsed sample time.
Page changes, sorting, and resize redraws display the last sample without
resetting it; `-r` changes display cadence, not the sampling interval.

Live output accepts `-o auto|compact|full|plain` (default `auto`). Auto uses a
terminal layout when stdout is a terminal and plain output otherwise. Terminal
width is read with `TIOCGWINSZ`; window changes are handled safely. The Country
and Sources tables use the full terminal width. Top source rows are
cached and refreshed less often than scalar counters; ASN rows are refreshed
on every ASN-page render. Tables truncate organizations to terminal width and
use available height. Population values are session
estimates rather than unique-client identities; NAT, spoofing, outages, and
incomplete observation windows are material caveats.

## Architecture

`ntpgeo.c` is a small coordinator: it owns one instance of each subsystem
(options, capture session, accounting, poll scheduler, session history and
database writer, analysis bridge, live terminal and view, reports), wires them
together and runs the capture loop. Each subsystem is its own module with its
own tests. `docs/design.md` has the module map and the lock map.

Three threads share state: capture (the coordinator), the analysis worker and
the SQLite writer. Locking is checked at compile time: the build uses
`-Wthread-safety -Werror=thread-safety`, guarded state is `GUARDED_BY` its lock,
and a missing lock is a build error. `make test-lock-map` keeps the documented
lock map in step with the annotations.

## Notes

The reported country is the MaxMind country associated with the observed source IP. It is not proof of physical client location, and spoofed UDP source addresses are possible.

Capture diagnostics on stderr periodically report libpcap/BPF received and
dropped packet counts, cumulative and interval BPF drops, recognized UDP123 packets,
accounted packets, active minute, flush/rollover results, and the last
parsed/accounted packet timestamps. A final snapshot is printed at shutdown.
These values should be correlated before treating historical counters as
lossless; a missing minute is not proof of zero traffic.

On OpenBSD, capture and report modes lock their filesystem view with
`unveil(2)` after initialization and apply mode-specific `pledge(2)` promises.
Live additionally promises `tty` when either stdin or stdout is a terminal.
Terminal status is cached before sandboxing; redirected stdout uses an 80x24
fallback without terminal ioctls. Fully redirected live, non-live capture,
and report modes omit the `tty` promise.
Writable capture also promises `fattr`: SQLite may call `fchown`/`fchmod` for
WAL/shared-memory sidecars after startup. Read-only reports do not request it.
Every report command, including `population`, opens the database and then
sandboxes itself before reading any rows, because stored rows are untrusted
input. Reports promise only `stdio rpath flock`; no mode promises `unix` or
`inet`, because ASN downloads and GeoIP setup finish before the sandbox.
Capture is privilege separated. An unprivileged capture process, chrooted to
`/var/empty` when started as root, holds only the BPF device and parses
packets; the main process receives validated fixed-size records over a
`socketpair(2)` and drops to the owner of the database directory. See
`docs/privilege-separation.md`. `capture -F file.pcap` replays a capture file
through the same path, which needs no root.
The ASN database refresh downloads and decompresses in its own unprivileged
process, restricted to the CA and resolver files, and the main process only
validates and installs the result.
`make test-sandbox` exercises real post-pledge file attributes and SQLite writes
on isolated databases without opening a BPF device.
The database directory must be writable by the capture account; historical
reports require only read access. Automatic ASN
provisioning additionally requires libcurl and zlib and write access to the
default ASN database directory. Capture requires
the account running the program to have access to the BPF device and read access
to the ASN TSV when ASN mode is enabled.
