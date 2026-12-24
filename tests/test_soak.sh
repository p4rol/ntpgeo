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

directory=$(dirname "$0")
minimum=${NTPGEO_STRESS_MIN_CALLBACKS_S-100000}
maximum=${NTPGEO_STRESS_MAX_RSS_KIB-524288}
rounds=${NTPGEO_SOAK_ROUNDS-3}

validate()
{
	awk -v minimum="$minimum" -v maximum="$maximum" \
	    -v rounds="$rounds" -v config_only="$1" \
	    -f "$directory/stress_validate.awk" -f "$directory/soak_validate.awk"
}

case $# in
0) ;;
2)
	if [ "$1" = --check ]; then validate 0 <"$2"; exit 0; fi
	printf 'usage: %s [--check combined-log]\n' "$0" >&2; exit 2;;
*) printf 'usage: %s [--check combined-log]\n' "$0" >&2; exit 2;;
esac

# Thresholds are checked before any workload or output directory is created.
validate 1 </dev/null
compiler=${CC-cc}
[ -n "${CFLAGS-}" ] || { printf '%s\n' 'CFLAGS must identify the measured build' >&2; exit 2; }
command -v "$compiler" >/dev/null 2>&1 || { printf 'missing compiler: %s\n' "$compiler" >&2; exit 2; }
for program in ./ntpgeo ./tests/test_characterization ./tests/bench_replay; do
	[ -x "$program" ] || { printf 'missing soak executable: %s\n' "$program" >&2; exit 2; }
done
durable=${NTPGEO_SOAK_OUTPUT-}
if [ -n "$durable" ]; then
	case "$durable" in /*) ;; *) printf '%s\n' 'NTPGEO_SOAK_OUTPUT must be absolute' >&2; exit 2;; esac
	[ ! -e "$durable" ] && [ ! -L "$durable" ] || { printf '%s\n' 'soak destination already exists' >&2; exit 2; }
	mkdir "$durable"
	output=$durable
else
	output=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-soak.XXXXXXXX")
fi
finish()
{
	status=$?
	trap - 0
	if [ "$status" -ne 0 ]; then
		printf 'Soak validation failed; evidence retained in %s\n' "$output" >&2
	elif [ -z "$durable" ]; then
		rm -rf "$output"
	else
		printf 'Soak evidence retained in %s\n' "$output"
	fi
	exit "$status"
}
trap finish 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

{
	uname -a
	printf '%s\n' "CC=$compiler" "CFLAGS=$CFLAGS" "CPPFLAGS=${CPPFLAGS-}" "LDADD=${LDADD-}"
	"$compiler" --version
	pkg_info
	./ntpgeo -V
	sha256 ./ntpgeo ./tests/bench_replay
} >"$output/environment.txt"
printf 'round\tcallbacks_s\treplay_rss_kib\n' >"$output/baselines.tsv"
round=1
while [ "$round" -le "$rounds" ]; do
	./tests/test_characterization --exec ./tests/bench_replay >"$output/replay-$round.log" 2>&1
	validate 0 <"$output/replay-$round.log" >"$output/validation-$round.log" 2>&1
	cat "$output/validation-$round.log"
	awk -v round="$round" '
	function value(key, first,   i, part) { for(i=first;i<=NF;i++) { split($i,part,"="); if(part[1]==key) return part[2] } }
	/^replay=/ { speed=value("throughput_callbacks_s",1) }
	/^complete / { rss=value("peak_rss_kib",2) }
	END { printf "%s\t%s\t%s\n",round,speed,rss }
	' "$output/replay-$round.log" >>"$output/baselines.tsv"
	round=$((round + 1))
done
(
	cd "$output"
	sha256 ./*.log environment.txt baselines.tsv >SHA256
)
printf 'soak rounds=%s passed\n' "$rounds"
