# ntpgeo

Native C/OpenBSD 7.9 CLI accounting tool for public NTP requests.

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

The OpenBSD build enables strict warnings. Run `make test` for CLI validation
smoke tests; packet regression tests should be run with captured pcap fixtures
on the target OpenBSD release.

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

The program keeps counters in memory and hands copied minute snapshots to a bounded SQLite writer queue. The writer owns the capture database connection, drains queued transactions during shutdown, and reports queue backlog and commit duration on the live Capture health page. Historical data is stored as UTC-minute/country/family buckets and retained for seven days. Capture also records authoritative collector minute markers in `minute_stats` in the same transaction; existing historical gaps are not backfilled. Per-source minute aggregates are copied into `source_minute` in the same transaction, including packet counts, timestamps, interval summaries, and a logarithmic histogram; capture performs no per-packet SQLite writes.

Capture accepts `-b SIZE` to set the libpcap/BPF buffer before activation. Sizes
are bytes or use a `K`, `M`, or `G` suffix; the default is 16 MiB. Dispatch is
bounded to keep flushing and live rendering responsive.

An analysis worker copies live source state under a short mutex, computes
top-source, top-ASN, and population summaries, and publishes immutable
snapshots for rendering. The main thread remains the sole owner of keyboard
input and terminal rendering. Capture health displays analysis age/duration,
database backlog/last flush duration, and packet-batch duration.

## Reports

```sh
./ntpgeo top -s 24
./ntpgeo top -s 1
./ntpgeo countries
./ntpgeo country US
./ntpgeo status
./ntpgeo population -s 24
./ntpgeo population -s 24 -c US -A 64500 -f 4
./ntpgeo live -i pppoe0
```

`status` prints the database filepath and its current size using a human-readable
binary unit, followed by the exact byte count, along with the stored row and
time-range information.

`top` accepts 1, 6, 12, 24, 48 and 72 hours.

`population` reports source counts, request-per-source and lifetime buckets, polling interval statistics and approximate P50/P75/P90/P95/P99 intervals, top-source concentration, filters, and traffic-equivalent client scenarios. Scenarios are estimates, not unique-client identities; NAT, spoofing, outages, and incomplete coverage are caveats. Use `-c CODE`, `-A ASN`, `-f 4|6`, and `-n COUNT`.

`countries` prints all countries observed in the last 72 hours with the requested standard interval columns.

`rate` uses `minute_stats` for minute coverage. An incomplete interval reports unavailable average and peak-derived rates rather than treating missing minutes as zero traffic. A missing marker means that the collector did not durably report that minute; it does not prove that traffic was zero.

`live` keeps an exact, dynamically growing in-memory hash table of distinct
IPv4/IPv6 source addresses. Its display includes the total unique-source count,
the busiest source addresses with ASN (or `unknown`), packet shares, GeoIP country
and first/last-seen
times, family totals, NTP version/mode/stratum summaries, and malformed and
unknown-country counters. Source data is persisted as minute aggregates in SQLite; live retains its detailed hash table only in memory. If the process
cannot allocate or rehash the table, new sources cannot be retained; the display
reports those allocation failures explicitly, while normal operation has no
fixed source-count limit.

Capture health breaks NTP validation failures into invalid version, mode, and
stratum counters, plus truncated and total-invalid counters. A packet with
multiple invalid header fields increments each applicable field counter, while
the total-invalid counter increments once; every validation failure is
discarded and does not enter the valid version/mode/stratum tables.

Live mode looks up each new source in an IPtoASN combined TSV database and
prints the ASN page with dynamically growing source counts, packets, share,
observed country, and organization. The page is refreshed on every render, so
all three counters advance together. Press `s` to sort by sources, `P` by
packets, or `S` by share; ties are deterministic by ASN. ASN rows are not
limited to the top 64. An ASN is marked `multi` when observed source countries
differ.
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
loop. Live is a five-page interface: traffic/source summary with adaptive
country and source tables, ASN information, NTP version/mode/stratum tables,
capture health with parser-stage discard explanations, and a session-live
client-population dashboard.
Press `1`-`5` to select a page, Tab or Right Arrow for next, Shift-Tab or Left
Arrow for previous, and `q` or Ctrl-C to quit. Keyboard input is nonblocking
and terminal settings are restored on every exit path. All layouts remain
adaptive to terminal width and height.

Live output accepts `-o auto|compact|full|plain` (default `auto`). Auto uses a
terminal layout when stdout is a terminal and plain output otherwise. Terminal
width is read with `TIOCGWINSZ`; window changes are handled safely. Auto uses a
stacked layout whose top-row count and field widths adapt to the terminal;
`full` places the ASN and source tables side by side. Top source rows are
cached and refreshed less often than scalar counters; ASN rows are refreshed
on every ASN-page render. Tables truncate organizations to terminal width and
use available height. Population values are session
estimates rather than unique-client identities; NAT, spoofing, outages, and
incomplete observation windows are material caveats.

## Notes

The reported country is the MaxMind country associated with the observed source IP. It is not proof of physical client location, and spoofed UDP source addresses are possible.

Capture diagnostics on stderr periodically report libpcap/BPF received and
dropped packet counts, cumulative and interval BPF drops, parsed NTP packets,
accounted packets, active minute, flush/rollover results, and the last
parsed/accounted packet timestamps. A final snapshot is printed at shutdown.
These values should be correlated before treating historical counters as
lossless; a missing minute is not proof of zero traffic.

On OpenBSD, capture and report modes lock their filesystem view with
`unveil(2)` after initialization and apply mode-specific `pledge(2)` promises.
Live additionally promises `tty` so it can query terminal dimensions; non-live
capture and report modes omit that promise.
The database directory must be writable by the runtime account. Automatic ASN
provisioning additionally requires libcurl and zlib and write access to the
default ASN database directory. Capture requires
the account running the program to have access to the BPF device and read access
to the ASN TSV when ASN mode is enabled.
