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

The program keeps counters in memory and flushes them to SQLite every 10 seconds. Historical data is stored as UTC-minute/country/family buckets and retained for seven days.

## Reports

```sh
./ntpgeo top -s 24
./ntpgeo top -s 1
./ntpgeo countries
./ntpgeo country US
./ntpgeo status
./ntpgeo live -i pppoe0
```

`top` accepts 1, 6, 12, 24, 48 and 72 hours.

`countries` prints all countries observed in the last 72 hours with the requested standard interval columns.

## Notes

The reported country is the MaxMind country associated with the observed source IP. It is not proof of physical client location, and spoofed UDP source addresses are possible.

The capture statistics printed at shutdown include libpcap/BPF received and dropped packet counts. These should be monitored before treating the historical counters as lossless.
