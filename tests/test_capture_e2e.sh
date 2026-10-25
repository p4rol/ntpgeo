#!/bin/sh
# End to end through the privilege-separated pipeline, without root: a fixture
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

requests=1000
"$helper" --write-pcap "$work/input.pcap" "$requests"
if ! "$prog" capture -F "$work/input.pcap" -d "$work/capture.db" -g "$geoip" -a off \
    >"$work/capture.stdout" 2>"$work/capture.stderr"; then
	echo "capture from file failed" >&2
	tail -20 "$work/capture.stderr" >&2
	exit 1
fi
grep -F 'capture process pid=' "$work/capture.stderr" >/dev/null
grep -F 'capture file complete' "$work/capture.stderr" >/dev/null
if grep -F 'capture process exited with status' "$work/capture.stderr" >/dev/null; then
	echo "capture process did not exit cleanly" >&2
	exit 1
fi
"$prog" stats 1h -d "$work/capture.db" >"$work/stats.stdout" 2>"$work/stats.stderr"
grep -F "Observed mode3 requests: $requests" "$work/stats.stdout" >/dev/null || {
	echo "stats did not report $requests mode3 requests" >&2; cat "$work/stats.stdout" >&2; exit 1; }
grep -F "Recognized UDP123: data=$((requests + 1)) control=1 private=0 invalid=1 truncated=0" "$work/stats.stdout" >/dev/null || {
	echo "stats outcome counts differ" >&2; cat "$work/stats.stdout" >&2; exit 1; }
"$prog" status -d "$work/capture.db" >"$work/status.stdout" 2>&1
printf 'capture end-to-end passed: %s requests through the capture process into %s\n' "$requests" "$(basename "$geoip")"
