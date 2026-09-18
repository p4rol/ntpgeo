#!/bin/sh

set -eu
prog=$1
db=$(mktemp "${TMPDIR:-/tmp}/ntpgeo-test.XXXXXX")
trap 'rm -f "$db" "$db-wal" "$db-shm"' EXIT HUP INT TERM

test "$("$prog" -V 2>/dev/null)" = "ntpgeo 0.2.0"
if "$prog" rate -s nope >/dev/null 2>&1; then
	echo "invalid hours accepted" >&2
	exit 1
fi
if "$prog" live -r 0 >/dev/null 2>&1; then
	echo "zero refresh accepted" >&2
	exit 1
fi
if "$prog" status -d '' >/dev/null 2>&1; then
	echo "empty database path accepted" >&2
	exit 1
fi
if "$prog" country US extra >/dev/null 2>&1; then
	echo "extra country argument accepted" >&2
	exit 1
fi
"$prog" status -d "$db" >/dev/null
"$prog" rate -s 1 -d "$db" >/dev/null
"$prog" top -s 1 -d "$db" >/dev/null
"$prog" countries -d "$db" >/dev/null
"$prog" country -d "$db" US >/dev/null
echo "ntpgeo CLI tests passed"
