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

script=$(cd "$(dirname "$0")" && pwd)/test_stress.sh
tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-stress-runner.XXXXXXXX")
trap 'rm -rf "$tmpdir"' 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
unset NTPGEO_STRESS_MIN_CALLBACKS_S NTPGEO_STRESS_MAX_RSS_KIB
mkdir -p "$tmpdir/work/tests" "$tmpdir/logs"

printf '%s\n' \
    'replay=unpaced throughput_callbacks_s=200000.5' \
    'source_store_final growth_backlog=0 index_bytes=2097152 retired_bytes=0 migration_incomplete=0' \
    'db_loss jobs=0 packets=0 queue_rejections=0 write_failures=0' \
    'complete peak_rss_kib=168040' >"$tmpdir/fixture.log"
printf '%s\n' '#!/bin/sh' \
    'printf "growth\n" >>"$CALLS_FILE"' \
    'printf "growth diagnostic\n" >&2' \
    'exit "${GROWTH_EXIT:-0}"' >"$tmpdir/work/tests/test_source_growth"
printf '%s\n' '#!/bin/sh' \
    'printf "replay\n" >>"$CALLS_FILE"' \
    'cat "$STRESS_FIXTURE"' \
    'printf "replay diagnostic\n" >&2' \
    'exit "${REPLAY_EXIT:-0}"' >"$tmpdir/work/tests/bench_replay"
chmod +x "$tmpdir/work/tests/test_source_growth" "$tmpdir/work/tests/bench_replay"

run()
{
	(cd "$tmpdir/work" && env TMPDIR="$tmpdir/logs" \
	    CALLS_FILE="$tmpdir/calls.log" STRESS_FIXTURE="$tmpdir/fixture.log" \
	    "$@" sh "$script") >"$tmpdir/result.log" 2>&1
}
failed_run()
{
	expected=$1
	shift
	status=0
	run "$@" || status=$?
	if [ "$status" -ne "$expected" ]; then
		cat "$tmpdir/result.log" >&2
		printf 'Expected exit %s, got %s\n' "$expected" "$status" >&2
		exit 1
	fi
}
retained_logs()
{
	set -- "$tmpdir/logs"/ntpgeo-stress.*
	[ "$#" -eq 1 ] && [ -d "$1" ]
	retained=$1
	grep -q 'logs retained in' "$tmpdir/result.log"
	grep -q 'growth diagnostic' "$tmpdir/result.log"
	grep -q 'growth diagnostic' "$retained/growth.log"
}

# Invalid configuration must fail before invoking either executable.
failed_run 1 NTPGEO_STRESS_MAX_RSS_KIB=invalid
[ ! -f "$tmpdir/calls.log" ]

run
grep -q 'stress validation passed:' "$tmpdir/result.log"
[ "$(wc -l <"$tmpdir/calls.log" | tr -d ' ')" -eq 2 ]
set -- "$tmpdir/logs"/ntpgeo-stress.*
[ ! -e "$1" ]
rm "$tmpdir/calls.log"

failed_run 7 GROWTH_EXIT=7
retained_logs
[ ! -f "$retained/replay.log" ]
[ "$(wc -l <"$tmpdir/calls.log" | tr -d ' ')" -eq 1 ]
rm -rf "$retained"
rm "$tmpdir/calls.log"

failed_run 9 REPLAY_EXIT=9
retained_logs
grep -q 'replay diagnostic' "$tmpdir/result.log"
grep -q 'replay diagnostic' "$retained/replay.log"
rm -rf "$retained"
rm "$tmpdir/calls.log"

# A successful producer with insufficient throughput must still retain its logs.
failed_run 1 NTPGEO_STRESS_MIN_CALLBACKS_S=999999
retained_logs
grep -q 'below minimum' "$tmpdir/result.log"
grep -q '^complete peak_rss_kib=' "$retained/replay.log"
printf 'stress runner tests passed: early validation, cleanup, producer status, retained failure logs\n'
