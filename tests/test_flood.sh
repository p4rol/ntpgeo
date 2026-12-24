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
# A spoofed flood through the real capture path: 2,097,152 requests (a
# multiple of the capture's 256-record batches) from random public IPv4
# addresses, read from a FIFO kept open so the capture stays up, with the
# smallest address memory budget and a registration file covering only
# 1.0.0.0/8 and 8.0.0.0/8. The second half repeats the first half's
# addresses. After each half: every packet counted, nothing lost by the
# database writer, the address memory within its budget with addresses
# dropped as designed, and the main process's resident memory within the
# budget plus a fixed allowance. After the second: the unallocated count
# exactly the packets from outside those two blocks, resident memory no
# more than 8 MB above the first half's (nothing grows with
# addresses already seen), and analysis still quick. Needs python3 and a
# country database; skips without them. Part of make test-stress.
set -eu
prog=${1:?usage: test_flood.sh PROGRAM}
case $prog in /*) ;; *) prog=$PWD/$prog ;; esac
python=$(command -v python3 || true)
geoip=
for candidate in "${NTPGEO_TEST_GEOIP-}" /var/db/ntpgeo-dbip/dbip-country-lite.mmdb \
    /var/db/dbip/dbip-country-lite.mmdb /var/db/GeoIP/GeoLite2-Country.mmdb; do
	if [ -n "$candidate" ] && [ -f "$candidate" ]; then geoip=$candidate; break; fi
done
if [ -z "$python" ] || [ -z "$geoip" ]; then
	echo "flood test skipped: needs python3 and a country database"
	exit 0
fi
half=1048576
packets=$((half * 2))
# The main process's resident memory beyond the address budget: about
# 17 MB measured at 3.57.0 with the store full (33,432 KB in all), here
# with about 7 MB to spare.
allowance_kb=24576
work=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-flood.XXXXXXXX")
capture=
feeder=
finish()
{
	status=$?
	trap - 0
	[ -z "$capture" ] || kill "$capture" 2>/dev/null || :
	[ -z "$feeder" ] || kill "$feeder" 2>/dev/null || :
	wait 2>/dev/null || :
	if [ "$status" -ne 0 ]; then
		printf 'flood evidence retained: %s\n' "$work" >&2
		tail -20 "$work/capture.stderr" >&2 2>/dev/null || :
	else
		rm -rf "$work"
	fi
	exit "$status"
}
trap finish 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
fail() { printf 'flood test failed: %s\n' "$*" >&2; exit 1; }

# The pcap, and how many of its packets come from outside the two blocks.
expected=$("$python" - "$work/flood" "$half" <<'EOF'
import random
import struct
import sys

path, count = sys.argv[1], int(sys.argv[2])


def public():
    while True:
        a = rng.randrange(1, 224)
        b = rng.randrange(256)
        if a in (10, 127) or (a == 100 and 64 <= b < 128) or \
                (a == 169 and b == 254) or (a == 172 and 16 <= b < 32) or \
                (a == 192 and b == 168):
            continue
        return bytes([a, b, rng.randrange(256), rng.randrange(256)])


# The first half with the pcap header; the second, the same addresses
# later, without one, to follow it on the same stream.
outside = 0
ntp = bytes([0xe3]) + bytes(47)
udp = struct.pack("!HHHH", 40000, 123, 8 + len(ntp), 0) + ntp
for part in (1, 2):
    rng = random.Random(20261031)
    with open("%s%d" % (path, part), "wb") as f:
        if part == 1:
            f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i in range((part - 1) * count, part * count):
            source = public()
            if source[0] not in (1, 8):
                outside += 1
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0,
                             64, 17, 0, source, bytes([192, 0, 2, 1]))
            frame = bytes(12) + b"\x08\x00" + ip + udp
            f.write(struct.pack("<IIII", 1700000000 + i // 100000,
                                i % 100000 * 10, len(frame), len(frame)))
            f.write(frame)
print(outside)
EOF
)

conf=$work/ntpgeo.conf
cat >"$conf" <<EOF
capture database "$work/capture.db"
country database "$geoip"
network database off
network names off
kind database off
registry database "$work/registry.tsv"
address max-memory 16M
EOF
printf '# ntpgeo-registry 1\n1.0.0.0\t1.255.255.255\tAU\n8.0.0.0\t8.255.255.255\tUS\n' >"$work/registry.tsv"
sock=$work/control.sock
ctl=$work/ntpgeoctl
ln -s "$prog" "$ctl"
mkfifo "$work/input.fifo"
(cat "$work/flood1"
	until [ -e "$work/go" ]; do sleep 0.2; done
	cat "$work/flood2"
	exec sleep 600) >"$work/input.fifo" &
feeder=$!
started=$(date +%s)
"$prog" capture -f "$conf" -F "$work/input.fifo" -S "$sock" >"$work/capture.stdout" 2>"$work/capture.stderr" &
capture=$!

# Waits until $1 packets are counted, then lets analysis catch up.
counted()
{
	i=0
	while :; do
		if "$ctl" -S "$sock" -s all >"$work/status" 2>/dev/null; then
			n=$(sed -n 's/^capture .*, \([0-9,]*\) packets, .*/\1/p' "$work/status" | tr -d ,)
			[ "${n:-0}" -lt "$1" ] || break
		fi
		i=$((i + 1))
		[ "$i" -lt 1500 ] || fail "$1 packets not counted after 300 s: $(sed -n 2p "$work/status")"
		kill -0 "$capture" 2>/dev/null || fail "capture exited"
		sleep 0.2
	done
	sleep 3
	"$ctl" -S "$sock" -s all >"$work/status"
}

# The checks after each half; sets kept, budget, dropped and rss (KB).
check()
{
	grep -q ', 0 dropped by the kernel$' "$work/status" || fail "$1: packets dropped: $(grep '^capture' "$work/status")"
	grep -q ' 0 failed, 0 packets lost, ' "$work/status" || fail "$1: the writer lost packets: $(grep '^database:' "$work/status")"
	# Full, the budget evicts the oldest address or, when none can go
	# (all from this minute, as here), does not keep the new one.
	dropped=$(sed -n 's/^dropped: \([0-9,]*\) over the budget, \([0-9,]*\) not kept$/\1 \2/p' "$work/status" | tr -d ,)
	set -- "$1" $dropped
	[ $(( ${2:-0} + ${3:-0} )) -gt 0 ] || fail "$1: nothing dropped or refused over a 16M budget: $(grep '^dropped' "$work/status")"
	dropped=$(( ${2:-0} + ${3:-0} ))
	kept=$(sed -n 's/^addresses: tracking on, \([0-9,]*\) kept.*/\1/p' "$work/status" | tr -d ,)
	budget=$(sed -n 's/^address max-memory: .* (\([0-9,]*\) addresses).*/\1/p' "$work/status" | tr -d ,)
	[ -n "$kept" ] && [ -n "$budget" ] && [ "$kept" -le "$budget" ] || fail "$1: kept $kept addresses, budget $budget"
	rss=$(ps -o rss= -p "$capture" | tr -d ' ')
	[ -n "$rss" ] && [ "$rss" -le $((16384 + allowance_kb)) ] ||
	    fail "$1: resident memory ${rss} KB over the 16M budget plus ${allowance_kb} KB"
}

counted "$half"
check "first half"
rss_first=$rss
kept_first=$kept
touch "$work/go"
counted "$packets"
check "second half"
elapsed=$(($(date +%s) - started))
# The same addresses again: nothing more kept, nothing more held. A
# minute's flush between the halves takes a few MB once (seen: 5.3 MB);
# a leak of 8 bytes for each of the 1,048,576 repeats would be 8 MB.
[ "$kept" -le "$kept_first" ] || fail "the same addresses again: kept $kept_first, then $kept"
[ "$rss" -le $((rss_first + 8192)) ] ||
    fail "the same addresses again: resident memory $rss_first KB, then $rss KB"
unallocated=$(sed -n 's/^unallocated: \([0-9]*\) packets .*/\1/p' "$work/status")
[ "$unallocated" = "$expected" ] || fail "unallocated $unallocated, expected $expected"
peak=$(sed -n 's/^analysis: last [^,]*, peak \([0-9.]*\)\([mu]*s\).*/\1 \2/p' "$work/status")
case $peak in
*" s") fail "analysis peak $peak" ;;
esac

kill "$feeder"
wait "$feeder" 2>/dev/null || :
feeder=
wait "$capture" || fail "capture exited with an error"
capture=
printf 'flood test passed: %d packets in %d s, %d unallocated, %d kept of a %d-address budget, %d dropped, resident %d then %d KB, analysis peak %s\n' \
    "$packets" "$elapsed" "$unallocated" "$kept" "$budget" "$dropped" "$rss_first" "$rss" "$peak"
