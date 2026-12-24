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
# ntpgeoctl against a running capture, without root: a capture file read
# through a FIFO that stays open keeps capture running after its packets.
# The capture process sends full batches of 256 until the file ends, so the
# file holds a multiple of 256.
# The settings come from a configuration file; ntpgeoctl shows and changes
# them over the control socket named with -S. Then the reports read the
# database the file names, and -n checks files.
set -eu
umask 077
prog=${1:?usage: test_control.sh PROGRAM}
case $prog in /*) ;; *) prog=$PWD/$prog ;; esac
helper=$(dirname "$prog")/tests/test_capture_channel
geoip=${NTPGEO_TEST_GEOIP-}
for candidate in "$geoip" /var/db/dbip/dbip-country-lite.mmdb /var/db/GeoIP/GeoLite2-Country.mmdb; do
	if [ -n "$candidate" ] && [ -f "$candidate" ]; then geoip=$candidate; break; fi
	geoip=
done
if [ -z "$geoip" ] || [ ! -x "$helper" ]; then
	echo "control end-to-end test skipped: no GeoIP database or capture helper"
	exit 0
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-control.XXXXXXXX")
capture=
feeder=
attached=
standin=
finish()
{
	status=$?
	trap - 0
	[ -z "$standin" ] || kill -KILL "$standin" 2>/dev/null || :
	[ -z "$capture" ] || kill "$capture" 2>/dev/null || :
	[ -z "$feeder" ] || kill "$feeder" 2>/dev/null || :
	[ -z "$attached" ] || kill "$attached" 2>/dev/null || :
	wait 2>/dev/null || :
	if [ "$status" -ne 0 ]; then
		printf 'control end-to-end evidence retained: %s\n' "$work" >&2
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
fail() { printf 'control test failed: %s\n' "$*" >&2; exit 1; }

ctl=$work/ntpgeoctl
ln -s "$prog" "$ctl"
sock=$work/control.sock
conf=$work/ntpgeo.conf
cat >"$conf" <<EOF
# Test configuration
capture database "$work/capture.db"
capture retention 2 days
country database "$geoip"
network database off
network names "$work/networks.tsv"
cloud database "$work/clouds.tsv"
registry database "$work/registry.tsv"
address max-memory 128M
EOF

# Every IPv4 test packet comes from 192.0.2.7, the IPv6 one from 2001:db8::.
printf '# ntpgeo-clouds 1\n# fetched 2026-10-30T05:41:00Z providers 7\n192.0.2.0/24\taws\tus-test-1\n2001:db8::/32\tgoogle\ttest-2\n' >"$work/clouds.tsv"
printf '# ntpgeo-registry 1\n192.0.2.128\t192.0.2.255\tAQ\n' >"$work/registry.tsv"
printf '# ntpgeo-peeringdb 1\n64500\tTest ISP\t\tCable/DSL/ISP\tEurope\t1\n' >"$work/networks.tsv"

# -n checks the file.
"$prog" -n -f "$conf" 2>"$work/check.err" || fail "valid configuration refused"
grep -qx 'configuration OK' "$work/check.err" || fail "-n did not say configuration OK"
printf 'capture database "%s"\nwhat is this\n' "$work/x.db" >"$work/bad.conf"
if "$prog" -n -f "$work/bad.conf" 2>"$work/check.err"; then fail "bad configuration accepted"; fi
grep -qF "$work/bad.conf:2: syntax error" "$work/check.err" || fail "no line number for the error"

# Before any packet: status says the network types are not counted yet,
# rather than leaving the line out.
"$helper" --write-pcap "$work/empty.pcap" 0
mkfifo "$work/empty.fifo"
(cat "$work/empty.pcap"; exec sleep 60) >"$work/empty.fifo" &
feeder=$!
"$prog" capture -f "$conf" -F "$work/empty.fifo" -S "$sock" >"$work/capture.stdout" 2>"$work/capture.stderr" &
capture=$!
i=0
until "$ctl" -S "$sock" -s status >"$work/status" 2>/dev/null; do
	i=$((i + 1))
	[ "$i" -lt 100 ] || fail "the empty capture did not answer"
	kill -0 "$capture" 2>/dev/null || fail "the empty capture exited"
	sleep 0.2
done
grep -qx 'network types: none counted yet' "$work/status" ||
    fail "before any packet: $(grep '^network types' "$work/status" || echo 'no network types line')"
kill "$capture" "$feeder"
wait "$capture" 2>/dev/null || :
wait "$feeder" 2>/dev/null || :
capture=
feeder=
rm -f "$sock"

"$helper" --write-pcap "$work/input.pcap" 1024
mkfifo "$work/input.fifo"
(cat "$work/input.pcap"; exec sleep 60) >"$work/input.fifo" &
feeder=$!
"$prog" capture -f "$conf" -F "$work/input.fifo" -S "$sock" >"$work/capture.stdout" 2>"$work/capture.stderr" &
capture=$!

# Wait for the requests to be counted (the helper adds a few other packets).
counted()
{
	n=$(sed -n 's/^capture .*, \([0-9,]*\) packets, .*/\1/p' "$work/status" | tr -d ,)
	[ "${n:-0}" -ge 1024 ]
}
i=0
until "$ctl" -S "$sock" -s status >"$work/status" 2>/dev/null && counted; do
	i=$((i + 1))
	[ "$i" -lt 100 ] || fail "capture did not answer with 1,024 packets"
	kill -0 "$capture" 2>/dev/null || fail "capture exited"
	sleep 0.2
done
[ "$(stat -f %Lp "$sock")" = 660 ] || fail "socket mode is not 660"
grep -q '^ntpgeo [0-9.]*, up ' "$work/status" || fail "no version line"
grep -qF 'capture input.fifo: ' "$work/status" || fail "no capture line"
grep -qF 'retention: 2 days, ' "$work/status" || fail "configured retention not in force"
grep -qF 'addresses: tracking on, ' "$work/status" || fail "tracking not on"
grep -q '^kinds: [0-9.]*% of packets (AWS ' "$work/status" || fail "no kinds line"
grep -q '^registration: [0-9.]*% of located packets registered in another country$' "$work/status" || fail "no registration line"
# Without network ranges every packet is outside PeeringDB's networks; the
# figure comes from analysis, which runs once a second.
grep -q '^network types: ' "$work/status" || fail "no network types line"
i=0
until grep -q '^network types: other 100.0% (as declared in PeeringDB)$' "$work/status"; do
	i=$((i + 1))
	[ "$i" -lt 25 ] || fail "network types: $(grep '^network types' "$work/status")"
	sleep 0.2
	"$ctl" -S "$sock" -s status >"$work/status"
done
# 192.0.2.7 is global but in no registry's delegations here.
grep -q '^unallocated: [1-9][0-9]* packets ' "$work/status" || fail "no unallocated packets"

"$ctl" -S "$sock" -s memory >"$work/memory"
grep -qF 'address max-memory: 128.0 MiB' "$work/memory" || fail "configured budget not in force"

# Changes, and what is refused. Without root the data size limit may keep
# the most allowed at the starting budget, so lower it, then ask for more.
"$ctl" -S "$sock" memory 64M >"$work/budget" || fail "memory change refused"
grep -qx 'address max-memory 64.0 MiB ([0-9,]* addresses; [0-9,]* kept)' "$work/budget" ||
    fail "memory change reply: $(cat "$work/budget")"
# The boundaries: 16M exactly is the least, one byte less is refused, and
# the largest size there is is capped at the most allowed.
"$ctl" -S "$sock" memory 16M | grep -q '^address max-memory 16.0 MiB (' || fail "16M refused"
if "$ctl" -S "$sock" memory 16777215 2>/dev/null; then fail "16M less a byte accepted"; fi
"$ctl" -S "$sock" memory 9223372036854775807 | grep -qF ', the most allowed: ' || fail "the largest size not capped"
"$ctl" -S "$sock" memory 64M >/dev/null || fail "64M again"
"$ctl" -S "$sock" -s memory | grep -qF 'address max-memory: 64.0 MiB' || fail "memory change not shown"
"$ctl" -S "$sock" memory 1024G | grep -qF ', the most allowed: ' || fail "no cap reported"
if "$ctl" -S "$sock" memory 1M 2>/dev/null; then fail "1M accepted"; fi
[ "$("$ctl" -S "$sock" tracking off)" = 'address tracking off' ] || fail "tracking off"
"$ctl" -S "$sock" -s status | grep -qx 'addresses: tracking off' || fail "tracking off not shown"
[ "$("$ctl" -S "$sock" tracking on)" = 'address tracking on' ] || fail "tracking on"
"$ctl" -S "$sock" -s all >"$work/all"
grep -q '^ntpgeo ' "$work/all" && grep -q '^address max-memory: ' "$work/all" || fail "-s all"
grep -qF 'ntpgeoctl: address tracking off' "$work/capture.stderr" || fail "change not logged"

# Usage errors, and no capture at a socket.
for args in "" "-s bogus" "tracking maybe" "memory" "-s status extra"; do
	# shellcheck disable=SC2086
	if "$ctl" -S "$sock" $args >/dev/null 2>&1; then fail "ntpgeoctl $args accepted"; fi
done
if "$ctl" -S "$work/none.sock" -s status >/dev/null 2>&1; then fail "connected to nothing"; fi

# A second capture naming the same socket is refused.
if "$prog" capture -f "$conf" -F "$work/input.pcap" -D "$work/second.db" -S "$sock" \
    >/dev/null 2>"$work/second.stderr"; then
	fail "second capture on the same socket started"
fi
grep -qF "control socket $sock is in use" "$work/second.stderr" || fail "no in-use message"
# So is a second capture on the same database, and vacuum while it runs.
if "$prog" capture -f "$conf" -F "$work/input.pcap" -S "$work/other.sock" \
    >/dev/null 2>"$work/second.stderr"; then
	fail "second capture on the same database started"
fi
grep -qF 'in use by another capture or by ntpgeo vacuum' "$work/second.stderr" || fail "no database in-use message"
if "$prog" vacuum -f "$conf" >/dev/null 2>"$work/vacuum.err"; then fail "vacuum ran during capture"; fi
grep -qF 'is in use by a capture; stop it first' "$work/vacuum.err" || fail "no vacuum refusal message"

# ntpgeoctl live: the live display drawn from the capture, plain, once a
# second; SIGTERM detaches cleanly. The test's own file names its small
# tables: the default would load this host's, which take seconds to read.
"$ctl" -f "$conf" -S "$sock" live -o plain -r 1 >"$work/live.out" 2>"$work/live.err" &
attached=$!
sleep 3
kill -TERM "$attached"
wait "$attached" || fail "ntpgeoctl live exited with an error: $(cat "$work/live.err")"
[ "$(grep -c 'q Detach' "$work/live.out")" -ge 2 ] || fail "attached display not redrawn"
grep -qF 'Country ranking' "$work/live.out" || fail "attached display has no Country page"
grep -Eq '^ *1 .* 1,0[0-9][0-9] ' "$work/live.out" || fail "attached display lacks the capture's packets"
for args in "-r 0" "-r 6" "-o bogus" "extra"; do
	# shellcheck disable=SC2086
	if "$ctl" -S "$sock" live $args >/dev/null 2>&1; then fail "ntpgeoctl live $args accepted"; fi
done
if "$ctl" -f "$work/none.conf" -S "$sock" live -o plain >/dev/null 2>&1; then fail "a missing -f file accepted"; fi
# On a terminal, 4 shows the Kinds page with the providers of the kinds
# file the configuration names (3.42.0 to 3.46.0 loaded none). Needs
# python3 for the pseudo-terminal.
if command -v python3 >/dev/null; then
	cat >"$work/drive.py" <<'EOF'
import os, pty, select, sys, time
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], sys.argv[1:])
out = b""
def read(seconds):
    global out
    end = time.time() + seconds
    while time.time() < end:
        if select.select([fd], [], [], 0.2)[0]:
            try:
                out += os.read(fd, 65536)
            except OSError:
                return
read(3)
os.write(fd, b"4")
read(3)
os.write(fd, b"q")
read(2)
sys.stdout.write(out.decode("utf-8", "replace"))
EOF
	python3 "$work/drive.py" "$ctl" -f "$conf" -S "$sock" live -r 1 >"$work/kinds.out" 2>&1
	# The title's page name is coloured: compare the text without it.
	esc=$(printf '\033')
	sed "s/$esc\[[0-9;]*m//g" "$work/kinds.out" | grep -qF '| Address kinds' ||
	    fail "4 did not show the Kinds page attached"
	grep -qF 'AWS' "$work/kinds.out" || fail "the attached Kinds page lacks the configured kinds"
	if grep -qF 'setup-kinds' "$work/kinds.out"; then fail "the attached Kinds page asks for setup"; fi
fi
# Still attached when capture stops: the display ends and says so.
"$ctl" -f "$conf" -S "$sock" live -o plain -r 1 >/dev/null 2>"$work/live.err" &
attached=$!
sleep 2

# Closing the FIFO ends the capture file: capture stops by itself.
kill "$feeder"
wait "$feeder" 2>/dev/null || :
feeder=
wait "$capture" || fail "capture exited with an error"
capture=
grep -qF 'capture file complete' "$work/capture.stderr" || fail "capture did not reach the end of the file"
wait "$attached" || fail "ntpgeoctl live failed when capture stopped"
grep -qF 'ntpgeoctl: capture stopped' "$work/live.err" || fail "no capture stopped message"

# The reports take the database from the file; -D still wins.
"$prog" status -f "$conf" >"$work/report" 2>&1 || fail "status with the configuration file"
grep -qxF "database: $work/capture.db" "$work/report" || fail "status did not use the configured database"
cp "$work/capture.db" "$work/other.db"
[ ! -f "$work/capture.db-wal" ] || cp "$work/capture.db-wal" "$work/other.db-wal"
"$prog" status -f "$conf" -D "$work/other.db" 2>&1 | grep -qxF "database: $work/other.db" || fail "-D did not override"
# The clouds report: the stored addresses looked up in the ranges.
"$prog" kinds -s 1 -f "$conf" >"$work/clouds.out" 2>&1 || fail "kinds report: $(cat "$work/clouds.out")"
"$prog" clouds -s 1 -f "$conf" 2>/dev/null | grep -q '^ADDRESS KINDS' || fail "clouds no longer names the report"
grep -q '^ADDRESS KINDS - LAST 1h (ranges fetched 2026-10-30)' "$work/clouds.out" || fail "clouds report header"
# The replayed packets keep the capture file's times: which rows fall in the
# last hour depends on them, so either test range will do.
grep -qE '^(AWS +us-test-1|Google Cloud +test-2) +1 ' "$work/clouds.out" ||
    fail "clouds report region row: $(cat "$work/clouds.out")"
# A credit a file declares is printed under the figures; a kind built in has none.
printf '# ntpgeo-kinds 2\n# fetched 2026-10-30T05:41:00Z providers 1\n# kind aws\tAWS\tcloud\tAn invented credit\n192.0.2.0/24\taws\tus-test-1\n' >"$work/credit.tsv"
printf '# ntpgeo-clouds 1\n# fetched 2026-10-30T05:41:00Z providers 1\n192.0.2.0/24\tdrop\tSBL1\n' >"$work/drop.tsv"
for file in credit drop; do
	sed "s|$work/clouds.tsv|$work/$file.tsv|" "$conf" >"$work/$file.conf"
	"$prog" kinds -s 1 -f "$work/$file.conf" >"$work/$file.out" 2>&1 ||
	    fail "$file report: $(cat "$work/$file.out")"
done
grep -qx 'An invented credit' "$work/credit.out" || fail "declared credit not printed: $(cat "$work/credit.out")"
grep -qE '^abuse +Spamhaus DROP ' "$work/drop.out" || fail "no DROP row: $(cat "$work/drop.out")"
if grep -q 'Spamhaus Project' "$work/drop.out"; then fail "DROP has a credit in the report"; fi
if "$prog" clouds -s 1 -f "$conf" -C off >/dev/null 2>&1; then fail "clouds report ran with the ranges off"; fi
# More hours than are kept: a note.
"$prog" rate -s 72 -f "$conf" >/dev/null 2>"$work/rate.err" || :
grep -qF 'note: capture retention keeps 48 hours' "$work/rate.err" || fail "no retention note"

# vacuum once capture has stopped: the same minutes, an owner-only file,
# no copy or write-ahead log left behind.
"$prog" status -f "$conf" 2>/dev/null | grep -v '^size:' >"$work/before"
"$prog" vacuum -f "$conf" >"$work/vacuum.out" 2>"$work/vacuum.err" || fail "vacuum failed: $(cat "$work/vacuum.err")"
grep -qF "$work/capture.db: " "$work/vacuum.out" && grep -qF ' returned to the disk' "$work/vacuum.out" || fail "vacuum report"
"$prog" status -f "$conf" 2>/dev/null | grep -v '^size:' >"$work/after"
cmp -s "$work/before" "$work/after" || fail "vacuum changed the stored minutes"
[ "$(stat -f %Lp "$work/capture.db")" = 600 ] || fail "vacuumed database is not 600"
[ ! -e "$work/capture.db.vacuum" ] && [ ! -e "$work/capture.db-wal" ] || fail "vacuum left files behind"

# ntpgeoctl live against a stand-in capture (tests/control_standin): the
# real control socket with a 3-second idle limit, serving views of many
# networks. Until 3.92.0 the display read a little of a view each pass and
# a held key made every pass a redraw, so a large view stopped arriving,
# capture closed the connection as silent, and the display said "capture
# stopped" although capture ran on.
standin_prog=$(dirname "$prog")/tests/control_standin
version=$("$prog" -V | sed 's/^ntpgeo //')
ssock=$work/standin.sock
start_standin()
{
	rm -f "$ssock"
	"$standin_prog" "$ssock" "$1" "$version" >"$work/standin.out" 2>"$work/standin.err" &
	standin=$!
	i=0
	until [ -S "$ssock" ]; do
		i=$((i + 1))
		[ "$i" -lt 50 ] || fail "the stand-in capture did not start: $(cat "$work/standin.err")"
		sleep 0.1
	done
}
stop_standin()
{
	kill -TERM "$standin"
	wait "$standin" || fail "the stand-in capture did not stop cleanly"
	standin=
}
# Waits up to 15 s for the display to end; its exit status.
display_end()
{
	i=0
	while kill -0 "$attached" 2>/dev/null; do
		i=$((i + 1))
		[ "$i" -lt 150 ] || fail "ntpgeoctl live did not end: $(cat "$work/end.err")"
		sleep 0.1
	done
	end_status=0
	wait "$attached" || end_status=$?
	attached=
	return 0
}

# 60,000 networks, about 22 MB a view, and Page Down held for 8 seconds at
# 30 a second on a 237 by 62 terminal: still attached, and views still
# arriving (3.91.0 ended within the hold, having had none). Needs python3
# for the pseudo-terminal.
if command -v python3 >/dev/null; then
	start_standin 60000
	cat >"$work/hold.py" <<'EOF'
import fcntl, os, pty, select, struct, sys, termios, time
hold = float(sys.argv[1])
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[2], sys.argv[2:])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 62, 237, 0, 0))
alive = True
out = b""
def read(seconds):
    global alive, out
    end = time.monotonic() + seconds
    while alive and time.monotonic() < end:
        if select.select([fd], [], [], 0.05)[0]:
            try:
                data = os.read(fd, 65536)
            except OSError:
                data = b""
            if not data:
                alive = False
            out = (out + data)[-200000:]
read(3)
os.write(fd, b"2")
read(1)
start = time.monotonic()
# The keys from a process of their own, at a steady rate, as a keyboard
# repeats them however long a redraw takes.
writer = os.fork()
if writer == 0:
    sent = 0
    try:
        while time.monotonic() - start < hold:
            while sent < int((time.monotonic() - start) * 30):
                os.write(fd, b"\033[6~")
                sent += 1
            time.sleep(0.01)
    except OSError:
        pass
    os._exit(0)
read(hold)
end = time.monotonic()
os.waitpid(writer, 0)
print("hold %.3f %.3f %s" % (start, end, "attached" if alive else "ended"))
if alive:
    os.write(fd, b"q")
    read(2)
sys.stdout.write(out.decode("utf-8", "replace"))
EOF
	python3 "$work/hold.py" 8 "$ctl" -f "$conf" -S "$ssock" live -r 1 >"$work/hold.out" 2>&1
	held=$(awk '$1 == "hold" { print $4; exit }' "$work/hold.out")
	[ "$held" = attached ] ||
	    fail "held Page Down ended the display: $(grep -a 'ntpgeoctl:' "$work/hold.out" | tail -1)"
	views=$(awk -v s="$(awk '$1 == "hold" { print $2; exit }' "$work/hold.out")" \
	    -v e="$(awk '$1 == "hold" { print $3; exit }' "$work/hold.out")" \
	    '$1 == "view" && $3 >= s && $3 <= e { n++ } END { print n + 0 }' "$work/standin.out")
	[ "$views" -ge 2 ] || fail "held Page Down: $views views in 8 seconds"
	esc=$(printf '\033')
	sed "s/$esc\[[0-9;?]*[A-Za-z]//g" "$work/hold.out" | grep -qF 'Network ranking' ||
	    fail "held Page Down: not on the Networks page"
	stop_standin
fi

# How the display ends, each saying so. Capture stopping: status 0.
start_standin 100
"$ctl" -f "$conf" -S "$ssock" live -o plain -r 1 >/dev/null 2>"$work/end.err" &
attached=$!
sleep 2
stop_standin
display_end
[ "$end_status" -eq 0 ] || fail "capture stopping: status $end_status: $(cat "$work/end.err")"
grep -qx 'ntpgeoctl: capture stopped' "$work/end.err" || fail "capture stopping: $(cat "$work/end.err")"
# Capture gone without a word: status 1.
start_standin 100
"$ctl" -f "$conf" -S "$ssock" live -o plain -r 1 >/dev/null 2>"$work/end.err" &
attached=$!
sleep 2
kill -KILL "$standin"
wait "$standin" 2>/dev/null || :
standin=
display_end
[ "$end_status" -ne 0 ] || fail "capture gone: status 0"
grep -qx 'ntpgeoctl: connection to the capture lost' "$work/end.err" || fail "capture gone: $(cat "$work/end.err")"
# A display asking every 5 seconds is silent for longer than the stand-in's
# 3: closed, told why, status 1.
start_standin 100
"$ctl" -f "$conf" -S "$ssock" live -o plain -r 5 >/dev/null 2>"$work/end.err" &
attached=$!
display_end
[ "$end_status" -ne 0 ] || fail "closed as idle: status 0"
grep -qx 'ntpgeoctl: capture closed the connection: nothing asked or taken for 3 seconds' "$work/end.err" ||
    fail "closed as idle: $(cat "$work/end.err")"
stop_standin

printf 'control end-to-end tests passed: configuration, status, memory, tracking, refusals, socket, live attach, a held key on a large view, how the display ends, reports, lock, vacuum\n'
