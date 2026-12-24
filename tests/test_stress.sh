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

validator=$(dirname "$0")/stress_validate.awk
min_callbacks=${NTPGEO_STRESS_MIN_CALLBACKS_S-100000}
max_rss=${NTPGEO_STRESS_MAX_RSS_KIB-524288}

validate()
{
	awk -v minimum="$min_callbacks" -v maximum="$max_rss" \
	    -f "$validator"
}

case $# in
0) ;;
2)
	if [ "$1" = --check ]; then
		validate <"$2"
		exit 0
	fi
	printf 'usage: %s [--check replay-log]\n' "$0" >&2
	exit 2
	;;
*)
	printf 'usage: %s [--check replay-log]\n' "$0" >&2
	exit 2
	;;
esac

# Reject invalid thresholds before starting either benchmark.
awk -v minimum="$min_callbacks" -v maximum="$max_rss" \
    -v config_only=1 -f "$validator" /dev/null
tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-stress.XXXXXXXX")
finish()
{
	status=$?
	trap - 0
	if [ "$status" -eq 0 ]; then
		rm -f "$tmpdir/growth.log" "$tmpdir/replay.log"
		rmdir "$tmpdir"
	else
		printf 'Stress validation failed; logs retained in %s\n' "$tmpdir" >&2
		for log in "$tmpdir/growth.log" "$tmpdir/replay.log"; do
			if [ -f "$log" ]; then
				printf '\n--- %s ---\n' "$log" >&2
				cat "$log" >&2
			fi
		done
	fi
	exit "$status"
}
trap finish 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

./tests/test_source_growth >"$tmpdir/growth.log" 2>&1
./tests/bench_replay >"$tmpdir/replay.log" 2>&1
validate <"$tmpdir/replay.log"
