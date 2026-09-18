# ntpgeo

Native C/OpenBSD 7.9 CLI accounting tool for public NTP requests.

## Build

Requires:

- libpcap
- libmaxminddb
- SQLite3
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

The program keeps counters in memory and flushes them to SQLite every 10 seconds. Historical data is stored as UTC-minute/country/family buckets and retained for seven days. Capture also records authoritative collector minute markers in `minute_stats` in the same transaction; existing historical gaps are not backfilled.

## Reports

```sh
./ntpgeo top -s 24
./ntpgeo top -s 1
./ntpgeo countries
./ntpgeo country US
./ntpgeo status
./ntpgeo live -i pppoe0
```

`status` prints the database filepath and its current size using a human-readable
binary unit, followed by the exact byte count, along with the stored row and
time-range information.

`top` accepts 1, 6, 12, 24, 48 and 72 hours.

`countries` prints all countries observed in the last 72 hours with the requested standard interval columns.

`rate` uses `minute_stats` for minute coverage. An incomplete interval reports unavailable average and peak-derived rates rather than treating missing minutes as zero traffic. A missing marker means that the collector did not durably report that minute; it does not prove that traffic was zero.

## Notes

The reported country is the MaxMind country associated with the observed source IP. It is not proof of physical client location, and spoofed UDP source addresses are possible.

Capture diagnostics on stderr periodically report libpcap/BPF received and dropped packet counts, parsed NTP packets, accounted packets, active minute, flush/rollover results, and the last parsed/accounted packet timestamps. A final snapshot is printed at shutdown. These values should be correlated before treating historical counters as lossless; a missing minute is not proof of zero traffic.

On OpenBSD, capture and report modes lock their filesystem view with
`unveil(2)` after initialization and apply mode-specific `pledge(2)` promises.
The database directory must be writable by the runtime account; the GeoIP file
is opened read-only. Capture currently requires the account running the program
to have access to the BPF device.
