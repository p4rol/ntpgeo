#!/bin/sh
#
# Copyright (c) 2026 p4rol
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
#
# End to end through the privilege-separated pipeline, as any user: a fixture
# capture file is read by the capture process, records cross the channel, the
# main process accounts and writes a disposable database, and the reports
# must show exactly the packets in the file.
set -eu
umask 077
prog=${1:?usage: test_capture_e2e.sh PROGRAM HELPER}
helper=${2:?usage: test_capture_e2e.sh PROGRAM HELPER}
geoip=${NTPGEO_TEST_GEOIP-}
for candidate in "$geoip" /var/db/dbip/dbip-country-lite.mmdb /var/db/GeoIP/GeoLite2-Country.mmdb; do
	if [ -n "$candidate" ] && [ -f "$candidate" ]; then geoip=$candidate; break; fi
	geoip=
done
if [ -z "$geoip" ]; then
	echo "capture end-to-end test skipped: no GeoIP database (set NTPGEO_TEST_GEOIP)"
	exit 0
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-capture-e2e.XXXXXXXX")
finish()
{
	status=$?
	trap - 0
	if [ "$status" -ne 0 ]; then
		printf 'capture end-to-end evidence retained: %s\n' "$work" >&2
	else
		rm -rf "$work"
	fi
	exit "$status"
}
trap finish 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
# As root (CI), capture refuses a directory of root's, as in use: the
# database directory belongs to _ntpgeodb, as the package makes it.
if [ "$(id -u)" = 0 ]; then
	chown _ntpgeodb:_ntpgeodb "$work"
fi

requests=1000
"$helper" --write-pcap "$work/input.pcap" "$requests"
# Names files are readable by all, as installed: as root, capture reads them
# as _ntpgeodb.
(umask 022; printf '# ntpgeo-peeringdb 1\n# fetched 2026-10-27T04:17:00Z networks 2\n64500\tExample One\t\tNSP\tGlobal\t1\n64501\tExample Two\t\tContent\tEurope\t2\n' >"$work/peeringdb.tsv")
(umask 022; printf '# ntpgeo-networks 1\n# fetched 2026-10-27T03:47:00Z ranges 2\n192.0.2.0\t192.0.2.255\t64500\tZZ\tEXAMPLE-ONE\n198.51.100.0\t198.51.100.255\t64501\tZZ\tEXAMPLE-TWO\n' >"$work/networks.tsv")
# A permissive umask here: ntpgeo itself must create owner-only files.
if ! (umask 022; exec "$prog" capture -F "$work/input.pcap" -D "$work/capture.db" -g "$geoip" -a "$work/networks.tsv" -p "$work/peeringdb.tsv") \
    >"$work/capture.stdout" 2>"$work/capture.stderr"; then
	echo "capture from file failed" >&2
	grep '^ntpgeo:' "$work/capture.stderr" | tail -5 >&2
	tail -20 "$work/capture.stderr" >&2
	exit 1
fi
grep -F 'capture process pid=' "$work/capture.stderr" >/dev/null
grep -F 'PeeringDB names: 2 networks, fetched 2026-10-27' "$work/capture.stderr" >/dev/null || {
	echo "PeeringDB names not loaded" >&2; exit 1; }
grep -F "loaded ASN database $work/networks.tsv ranges=2 unrouted=0 malformed=0" "$work/capture.stderr" >/dev/null || {
	echo "network file not loaded" >&2; grep -i asn "$work/capture.stderr" >&2; exit 1; }
# A names file given with -p must load; a broken one stops capture before it starts.
(umask 022; printf '# ntpgeo-peeringdb 1\nbroken\n' >"$work/broken.tsv")
if "$prog" capture -F "$work/input.pcap" -D "$work/broken.db" -g "$geoip" -a off -p "$work/broken.tsv" \
    >/dev/null 2>"$work/broken.stderr"; then
	echo "broken PeeringDB names file accepted" >&2; exit 1
fi
grep -F "PeeringDB names $work/broken.tsv: line 2: expected 6 tab-separated fields" "$work/broken.stderr" >/dev/null || {
	echo "unexpected message for a broken PeeringDB file:" >&2; cat "$work/broken.stderr" >&2; exit 1; }
for file in "$work/capture.db" "$work/capture.db-wal" "$work/capture.db-shm"; do
	[ -e "$file" ] || continue
	mode=$(stat -f %Lp "$file")
	[ "$mode" = 600 ] || { echo "$file has mode $mode, not 600" >&2; exit 1; }
done
grep -F 'capture file complete' "$work/capture.stderr" >/dev/null
if grep -F 'capture process exited with status' "$work/capture.stderr" >/dev/null; then
	echo "capture process did not exit cleanly" >&2
	exit 1
fi
"$prog" stats 1h -D "$work/capture.db" >"$work/stats.stdout" 2>"$work/stats.stderr"
grep -F "Observed requests: $requests" "$work/stats.stdout" >/dev/null || {
	echo "stats did not report $requests requests" >&2; cat "$work/stats.stdout" >&2; exit 1; }
grep -F "Recognised UDP123: data=$((requests + 1)) control=1 private=0 invalid=1 truncated=0" "$work/stats.stdout" >/dev/null || {
	echo "stats outcome counts differ" >&2; cat "$work/stats.stdout" >&2; exit 1; }
expect()
{
	report=$1
	needle=$2
	grep -F -- "$needle" "$work/$report.stdout" >/dev/null || {
		printf '%s: missing "%s"\n' "$report" "$needle" >&2
		cat "$work/$report.stdout" >&2
		exit 1
	}
}
run_report()
{
	name=$1
	shift
	"$prog" "$@" -D "$work/capture.db" >"$work/$name.stdout" 2>"$work/$name.stderr" || {
		printf '%s failed\n' "$name" >&2; cat "$work/$name.stderr" >&2; exit 1; }
}
# Every report reads the database written through the separated pipeline.
# The fixture holds 1000 IPv4 client requests from ten addresses, one IPv6
# server reply, one invalid and one control packet.
before=$(sha256 -q "$work/capture.db")
run_report status status
expect status 'rows:     2'
run_report top top -s 1 -l 5
expect top 'Total packets: 1001'
run_report rate rate -s 1
expect rate 'Total packets (legacy rows untyped): 1001'
expect rate 'Peak packets/min:    1001'
expect stats 'Valid structural versions v1..4: 0/0/0/1002'
expect stats 'Valid modes m1..7: 0/0/1000/1/0/1/0'
# Ten addresses of 100 requests: 99 poll intervals each, all in one bin.
expect stats 'Poll intervals: count=990 '
run_report countries countries
expect countries 'Recorded minutes:           1'
[ "$(sha256 -q "$work/capture.db")" = "$before" ] || { echo "a report modified the database" >&2; exit 1; }

# A second capture session into the same database: same addresses, two runs.
"$helper" --write-pcap "$work/second.pcap" "$requests"
"$prog" capture -F "$work/second.pcap" -D "$work/capture.db" -g "$geoip" -a off -p off \
    >"$work/second.stdout" 2>"$work/second.stderr" || {
	echo "second capture failed" >&2; tail -20 "$work/second.stderr" >&2; exit 1; }
run_report stats2 stats 1h
expect stats2 'Poll intervals: count=1980 '
printf 'capture end-to-end passed: %s requests per session through the capture process, all reports, two sessions, into %s\n' "$requests" "$(basename "$geoip")"
