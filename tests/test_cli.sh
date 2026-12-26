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

set -eu
unset NTPGEO_SOURCE_LIMIT
prog=$1
# The characterization fixture creates disposable databases without capture.
fixture=${2:?usage: test_cli.sh PROGRAM FIXTURE}
case $fixture in /*) ;; *) fixture=$PWD/$fixture ;; esac
if [ ! -f README.md ]; then
	echo "CLI tests require tracked README.md" >&2
	exit 2
fi
db=$(mktemp "${TMPDIR:-/tmp}/ntpgeo-test.XXXXXX")
asn=$(mktemp "${TMPDIR:-/tmp}/ntpgeo-asn.XXXXXX")
trap 'rm -f "$db" "$db-wal" "$db-shm" "$asn"' EXIT HUP INT TERM

test "$("$prog" -V 2>/dev/null)" = "ntpgeo 3.95.2"
# Usage names every command once, in the man page's order, with no tabs, and
# lists the capture-only options on the capture lines.
usage=$("$prog" -h 2>&1 || true)
test "$(printf '%s\n' "$usage" | grep -o '^  ntpgeo [A-Za-z-]*' | awk '{print $2}' | tr '\n' ' ')" = \
    "capture live top countries country rate stats status vacuum kinds -n -V "
if printf '%s\n' "$usage" | grep -q "$(printf '\t')"; then
	echo "usage text contains a tab" >&2
	exit 1
fi
for flag in '-b size' '-o mode' '-U' '-u url'; do
	printf '%s\n' "$usage" | grep -qF -- "$flag" || { echo "usage lacks $flag" >&2; exit 1; }
done
# With no arguments, the same usage and a failure.
if "$prog" >/dev/null 2>"$asn.err" ||
    [ "$(cat "$asn.err")" != "$(printf '%s\n' "$usage" | grep -v '^ntpgeo: unknown option')" ]; then
	echo "no arguments did not give the usage" >&2; cat "$asn.err" >&2; rm -f "$asn.err"; exit 1
fi
# -M takes 16M or more; a good size is still refused outside capture and live.
if "$prog" status -M 1K >/dev/null 2>"$asn.err" ||
    ! grep -qF 'invalid address memory: 1K (use 16M or more, with K/M/G)' "$asn.err"; then
	echo "-M 1K accepted" >&2; cat "$asn.err" >&2; rm -f "$asn.err"; exit 1
fi
if "$prog" status -M 64M >/dev/null 2>"$asn.err" ||
    ! grep -qF -- '-b, -M, -N and -o apply only to capture and live' "$asn.err"; then
	echo "-M 64M not parsed" >&2; cat "$asn.err" >&2; rm -f "$asn.err"; exit 1
fi
# Every release has a changelog entry, and the README uses the glossary terms.
version=$("$prog" -V | awk '{print $2}')
grep -qxF "## $version" CHANGELOG.md || { echo "CHANGELOG.md has no entry for $version" >&2; exit 1; }
# That entry's sentences have at most 25 words (docs/writing.md), but for its
# "Tests:" bullet. Older entries stay as they were written.
long=$(awk -v want="## $version" '
	$0 == want { on = 1; next }
	on && /^## / { exit }
	on && /^- / { if (item != "") print item; item = $0; next }
	on && /^  / { sub(/^ +/, ""); item = item " " $0; next }
	on && item != "" { print item; item = "" }
	END { if (item != "") print item }' CHANGELOG.md |
    grep -v '^- Tests:' | sed 's/\*\*//g' |
    awk -v limit=25 -v name="CHANGELOG $version" -f tests/sentence_check.awk)
[ -z "$long" ] || { echo "$long" >&2; exit 1; }
if grep -nE 'DataPkts|Data pkts|Pkt/src|Pkts/src|M3/src|Data%|Src%|ACTIVE5|SOURCES \(retained\)|Phase [0-9]' README.md; then
	echo "README.md uses retired labels or development phases" >&2
	exit 1
fi
# The rc.d script backgrounds the foreground capture and never sends SIGHUP.
ksh -n ntpgeo.rc
! grep -qE 'rc_bg|daemon_logger' ntpgeo.rc && grep -qx 'rc_reload=NO' ntpgeo.rc ||
    { echo "ntpgeo.rc must set rc_reload=NO and leave detaching to ntpgeo (no rc_bg)" >&2; exit 1; }
# -d is debug (stay in the foreground); the database moved to -D, and the
# old spelling says so instead of failing with the usage text.
if "$prog" top -d /tmp/ntpgeo-old-spelling.db >/dev/null 2>"$asn.err" ||
    ! grep -qF -- '-d no longer takes the database: use -D /tmp/ntpgeo-old-spelling.db' "$asn.err"; then
	echo "old -d database spelling not explained" >&2; cat "$asn.err" >&2; rm -f "$asn.err"; exit 1
fi
if "$prog" status -d >/dev/null 2>"$asn.err" || ! grep -qF -- '-d applies only to capture and live' "$asn.err"; then
	echo "-d accepted for a report" >&2; rm -f "$asn.err"; exit 1
fi
# capture checks what it can before detaching, so this fails on the terminal.
if "$prog" capture -i ntpgeo-no-such0 >/dev/null 2>"$asn.err" ||
    ! grep -qF 'interface ntpgeo-no-such0 not found' "$asn.err"; then
	echo "capture did not report a missing interface before detaching" >&2; cat "$asn.err" >&2; rm -f "$asn.err"; exit 1
fi
rm -f "$asn.err"
# No built-in interface (3.84.0): capture and live say where to set one, the
# file's capture on is used, and -F needs none.
printf 'capture retention 2 days\n' >"$asn.conf"
chmod 600 "$asn.conf"
for cmd in capture live; do
	if "$prog" "$cmd" -f "$asn.conf" >/dev/null 2>"$asn.err" ||
	    ! grep -qF "no capture interface: set \"capture on\" in $asn.conf, or use -i" "$asn.err"; then
		echo "$cmd without an interface was not refused" >&2; cat "$asn.err" >&2; rm -f "$asn.err" "$asn.conf"; exit 1
	fi
done
"$prog" capture -f "$asn.conf" -F /no/such/capture.pcap -D /no/such/ntpgeo.db >/dev/null 2>"$asn.err" || true
if grep -qF 'no capture interface' "$asn.err"; then
	echo "capture -F asked for an interface" >&2; cat "$asn.err" >&2; rm -f "$asn.err" "$asn.conf"; exit 1
fi
printf 'capture on ntpgeo-no-such0\n' >"$asn.conf"
if "$prog" capture -f "$asn.conf" >/dev/null 2>"$asn.err" ||
    ! grep -qF 'interface ntpgeo-no-such0 not found' "$asn.err"; then
	echo "capture did not use capture on from the file" >&2; cat "$asn.err" >&2; rm -f "$asn.err" "$asn.conf"; exit 1
fi
rm -f "$asn.err" "$asn.conf"
if "$prog" rate -s nope >/dev/null 2>&1; then
	echo "invalid hours accepted" >&2
	exit 1
fi
if "$prog" live -r 0 >/dev/null 2>&1; then
	echo "zero refresh accepted" >&2
	exit 1
fi
if "$prog" live -b 0 >/dev/null 2>&1; then
	echo "zero BPF buffer accepted" >&2
	exit 1
fi
if "$prog" live -b 16X >/dev/null 2>&1; then
	echo "invalid BPF buffer suffix accepted" >&2
	exit 1
fi
if "$prog" top -o plain >/dev/null 2>&1; then
	echo "output option accepted for report mode" >&2
	exit 1
fi
if "$prog" live -i lo0 -D "$db" -a /no/such/ip2asn.tsv >/dev/null 2>&1; then
	echo "invalid ASN database path accepted" >&2
	exit 1
fi
if "$prog" top -a "$asn" >/dev/null 2>&1; then
	echo "ASN option accepted for report mode" >&2
	exit 1
fi
if "$prog" top -U >/dev/null 2>&1; then
	echo "ASN update option accepted for report mode" >&2
	exit 1
fi
if "$prog" capture -u http://example.invalid/ip2asn.tsv.gz -D /nonexistent/ntpgeo.db >/dev/null 2>"$asn.err" ||
    ! grep -qF 'must start with https://' "$asn.err"; then
	echo "plain http ASN URL accepted" >&2
	rm -f "$asn.err"
	exit 1
fi
rm -f "$asn.err"
# PeeringDB names: capture and live only; a named file must load.
if "$prog" top -p off >/dev/null 2>&1; then
	echo "PeeringDB option accepted for report mode" >&2
	exit 1
fi
if "$prog" top -u https://example.invalid/ip2asn.tsv.gz >/dev/null 2>&1; then
	echo "ASN URL option accepted for report mode" >&2
	exit 1
fi
printf '192.0.2.0\t192.0.2.255\t64500\tZZ\tTest ASN\n' >"$asn"
# Never activate capture or open the production database in this smoke test.
if "$prog" live -i lo0 -D "$db" -g /no/such/ntpgeo-test.mmdb -a "$asn" >/dev/null 2>&1; then
	echo "unavailable capture accepted" >&2
	exit 1
fi
# Capture opens first, so a failed start never creates or migrates a database.
if [ -s "$db" ]; then
	echo "failed capture start wrote the database" >&2
	exit 1
fi
if "$prog" capture -F /no/such/capture.pcap -D "$db" -g /no/such/ntpgeo-test.mmdb -a off >/dev/null 2>&1; then
	echo "missing capture file accepted" >&2
	exit 1
fi
if [ -s "$db" ]; then
	echo "failed capture-file start wrote the database" >&2
	exit 1
fi
if "$prog" top -F /tmp/capture.pcap >/dev/null 2>&1; then
	echo "capture file option accepted for report mode" >&2
	exit 1
fi
if "$prog" capture -F /tmp/capture.pcap -i em0 >/dev/null 2>&1; then
	echo "capture file combined with interface" >&2
	exit 1
fi
fixture_dir=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-cli-fixture.XXXXXX")
(cd "$fixture_dir" && "$fixture" empty >/dev/null)
cp "$fixture_dir/fixture.db" "$db"
rm -rf "$fixture_dir"
if "$prog" status -D '' >/dev/null 2>&1; then
	echo "empty database path accepted" >&2
	exit 1
fi
if "$prog" country US extra >/dev/null 2>&1; then
	echo "extra country argument accepted" >&2
	exit 1
fi
# The code may come before or after the options, as the synopsis shows.
"$prog" country US -s 24 -D "$db" >/dev/null 2>&1 || { echo "country CODE -s rejected" >&2; exit 1; }
"$prog" country -s 24 -D "$db" US >/dev/null 2>&1 || { echo "country -s CODE rejected" >&2; exit 1; }
if "$prog" country -s 24 >/dev/null 2>&1; then
	echo "country without a code accepted" >&2
	exit 1
fi
# A report that cannot read a database says why; it never exits silently.
ro_dir=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-cli-ro.XXXXXX")
cp "$db" "$ro_dir/ro.db"
chmod 555 "$ro_dir"
if ! ro_out=$("$prog" status -D "$ro_dir/ro.db" 2>&1); then
	printf '%s\n' "$ro_out" | grep -F "ntpgeo: cannot read database" >/dev/null ||
	    { chmod 755 "$ro_dir"; rm -rf "$ro_dir"; echo "status failed without saying why" >&2; exit 1; }
fi
chmod 755 "$ro_dir"
rm -rf "$ro_dir"
status=$($prog status -D "$db")
printf '%s\n' "$status" | grep -F "database: $db" >/dev/null
printf '%s\n' "$status" | grep -E '^size: +([0-9]+ bytes|[0-9]+\.[0-9] (KiB|MiB|GiB|TiB) \([0-9]+ bytes\))$' >/dev/null
for value in '' -1 +1 ' 1' 1x 18446744073709551616; do
	status=$(NTPGEO_SOURCE_LIMIT="$value" "$prog" status -D "$db" 2>&1)
	printf '%s\n' "$status" | grep -F 'ignoring invalid NTPGEO_SOURCE_LIMIT=' >/dev/null
done
for value in 0 0002; do
	status=$(NTPGEO_SOURCE_LIMIT="$value" "$prog" status -D "$db" 2>&1)
	if printf '%s\n' "$status" | grep -q 'ignoring invalid NTPGEO_SOURCE_LIMIT'; then
		echo 'valid source limit rejected' >&2
		exit 1
	fi
done
# oldest/newest only appear when rows > 0; not checking for empty database
"$prog" rate -s 1 -D "$db" >/dev/null
"$prog" top -s 1 -D "$db" >/dev/null
"$prog" countries -D "$db" >/dev/null
"$prog" country -D "$db" US >/dev/null
# population went in 3.94.0: the usual usage error, as for any unknown
# command, and -R is no option.
for removed in 'population -s 1' 'stats 1h -R aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'; do
	# shellcheck disable=SC2086
	if "$prog" $removed -D "$db" >"$db.out" 2>&1; then
		echo "ntpgeo $removed accepted" >&2
		exit 1
	fi
	grep -q '^Usage:' "$db.out" || { echo "ntpgeo $removed: no usage" >&2; exit 1; }
done
rm -f "$db.out"
if printf '%s\n' "$usage" | grep -qE '[Pp]opulation|-R '; then
	echo "usage names population or -R" >&2
	exit 1
fi
# kinds takes -l, as the manual says.
printf '%s\n' "$usage" | grep -qF 'kinds [-s hours] [-l count]' || {
	echo "usage of kinds lacks -l" >&2; exit 1; }
for window in 5m 1h 6h 24h 72h 7d; do
	"$prog" stats "$window" -D "$db" -c US -A 64500 -4 | grep -F 'Requests/sec: N/A' >/dev/null
done
if "$prog" stats 15m -D "$db" >/dev/null 2>&1; then
	echo "unsupported historical window accepted" >&2
	exit 1
fi
if "$prog" stats 1h -f 4 -D "$db" >/dev/null 2>&1; then
	echo "old -f 4 family spelling accepted" >&2
	exit 1
fi
# Source text checks ignore layout: line breaks, runs of blanks and the
# joins between adjacent string literals that 80-column wrapping adds.
source_has()
{
	tr -s ' \t\n' '   ' <"$1" | sed 's/"[[:space:]]*"//g' | grep -F -- "$2" >/dev/null
}
source_has src/ui_render.c "ntpgeo %s | runtime %s | %s\n"
source_has src/ui_help.c "Tab or the Right arrow goes to the next"
source_has src/ui_help.c "s sorts the table on the next column"
source_has src/ui_help.c "Searching a table"
source_has src/ui_page_networks.c '"Rank", "CC", "Country", "ASN",'
source_has src/ui_page_health.c "\"Backlog\""
source_has src/ui_page_health.c "\"Validation reasons\""
source_has src/ui_page_health.c "Version invalid"
source_has src/ui_page_health.c "Mode invalid"
source_has src/ui_page_health.c "Stratum invalid"
source_has src/ui_page_health.c "\"Disk free\""
if grep -F "TOP_LIVE_ASNS" src/ntpgeo.c >/dev/null; then
	echo "ASN display cache is still capped" >&2
	exit 1
fi
echo "ntpgeo CLI tests passed"
