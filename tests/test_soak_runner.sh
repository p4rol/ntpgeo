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
# Workflow fixtures only. Real replay measurements use test_soak.sh.
scripts=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
temporary=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-soak-runner.XXXXXXXX")
trap 'rm -rf "$temporary"' 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
work="$temporary/work space"
mkdir "$work" "$work/tests"
cat >"$temporary/replay.log" <<'EOF'
replay=unpaced traffic=mixed target_callbacks_s=0 packets=200000 wall_s=1.0 throughput_callbacks_s=200000 user_s=1 sys_s=0 poll_ms=1 pace_lateness_max_ms=0 peak_rss_kib=10000
db_loss jobs=0 packets=0 queue_rejections=0 write_failures=0
source_store_final growth_backlog=0 index_bytes=8192 retired_bytes=0 migration_incomplete=0
complete peak_rss_kib=10000 measured_bpf_receive=unavailable measured_bpf_drops=unavailable synthetic_pcap_stats=zero
EOF
cat >"$work/ntpgeo" <<'EOF'
#!/bin/sh
printf '%s\n' 'ntpgeo 0.0.1'
EOF
cat >"$work/tests/test_characterization" <<'EOF'
#!/bin/sh
[ "$1" = --exec ] || exit 2
shift
exec "$@"
EOF
cat >"$work/tests/bench_replay" <<'EOF'
#!/bin/sh
printf '%s\n' replay >>"$CASE_MARKER"
if [ "${SOAK_FAULT-}" = replay ]; then printf '%s\n' 'injected replay failure' >&2; exit 7; fi
if [ "${SOAK_FAULT-}" = metric ]; then sed 's/throughput_callbacks_s=200000 /throughput_callbacks_s=nan /' "$REPLAY_LOG"; else cat "$REPLAY_LOG"; fi
EOF
chmod +x "$work/ntpgeo" "$work/tests/test_characterization" "$work/tests/bench_replay"
run_case()
{
	mode=$1; destination=$2
	(
		cd "$work"
		CC=cc CFLAGS=fixture-only SOAK_FAULT="$mode" \
		    REPLAY_LOG="$temporary/replay.log" \
		    CASE_MARKER="$temporary/started" NTPGEO_SOAK_OUTPUT="$destination" \
		    sh "$scripts/test_soak.sh"
	) >"$temporary/case.log" 2>&1
}
run_case none "$temporary/success"
[ "$(wc -l <"$temporary/success/baselines.tsv")" -eq 4 ]
[ "$(wc -l <"$temporary/started")" -eq 3 ]
grep -q 'soak rounds=3 passed' "$temporary/case.log"
(
	cd "$temporary/success"
	sha256 -c SHA256 >/dev/null
)
rm "$temporary/started"
if run_case none "$temporary/success"; then exit 1; fi
[ ! -e "$temporary/started" ]
if NTPGEO_SOAK_ROUNDS=2 run_case none "$temporary/bad-rounds"; then exit 1; fi
[ ! -e "$temporary/started" ] && [ ! -e "$temporary/bad-rounds" ]
if NTPGEO_STRESS_MAX_RSS_KIB=nan run_case none "$temporary/bad-threshold"; then exit 1; fi
[ ! -e "$temporary/started" ] && [ ! -e "$temporary/bad-threshold" ]
if run_case replay "$temporary/replay-failed"; then exit 1; else [ "$?" -eq 7 ]; fi
grep -q 'injected replay failure' "$temporary/replay-failed/replay-1.log"
grep -q 'evidence retained' "$temporary/case.log"
[ ! -e "$temporary/replay-failed/replay-2.log" ]
if run_case metric "$temporary/metric-failed"; then exit 1; fi
grep -q 'invalid throughput_callbacks_s=nan' "$temporary/metric-failed/validation-1.log"
[ ! -e "$temporary/metric-failed/replay-2.log" ]
rm -f "$temporary/started"
if run_case none relative-output; then exit 1; fi
[ ! -e "$temporary/started" ] && [ ! -e "$work/relative-output" ]
mv "$work/tests/bench_replay" "$work/tests/bench_replay.saved"
if run_case none "$temporary/missing-program"; then exit 1; fi
[ ! -e "$temporary/started" ] && [ ! -e "$temporary/missing-program" ]
printf '%s\n' 'soak runner tests passed: three rounds, relocatable checksums, configuration, overwrite, replay and metric failures and retained evidence'
