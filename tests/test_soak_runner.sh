#!/bin/sh
set -eu
# Workflow fixtures only. Real concurrent/replay measurements use test_soak.sh.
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
state_lock acquisitions=200000 contended=3 wait_max_ms=0.100 hold_max_ms=0.010
complete peak_rss_kib=10000 measured_bpf_receive=unavailable measured_bpf_drops=unavailable synthetic_pcap_stats=zero
EOF
cat >"$temporary/backend.log" <<'EOF'
backend queue_age_ms=10.0 analysis_peak_ms=1.0 input_lock_wait_ms=0.01 input_lock_hold_ms=0.02 lock_samples=216 reads=16 commits=16 output_blocked=100 output_replaced=97 payload_peak=240256 rss_kib=7000
backend_scope=real-writer+readonly-snapshots+analysis-runtime+synthetic-output-pressure lock_scope=benchmark-input-copy no-live-capture=1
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
cat "$REPLAY_LOG"
EOF
cat >"$work/tests/bench_backend" <<'EOF'
#!/bin/sh
printf '%s\n' backend >>"$CASE_MARKER"
if [ "${SOAK_FAULT-}" = backend ]; then printf '%s\n' 'injected backend failure' >&2; exit 9; fi
if [ "${SOAK_FAULT-}" = metric ]; then sed 's/queue_age_ms=10.0/queue_age_ms=nan/' "$BACKEND_LOG"; else cat "$BACKEND_LOG"; fi
EOF
chmod +x "$work/ntpgeo" "$work/tests/test_characterization" "$work/tests/bench_replay" "$work/tests/bench_backend"
run_case()
{
	mode=$1; destination=$2
	(
		cd "$work"
		CC=cc CFLAGS=fixture-only SOAK_FAULT="$mode" \
		    REPLAY_LOG="$temporary/replay.log" BACKEND_LOG="$temporary/backend.log" \
		    CASE_MARKER="$temporary/started" NTPGEO_SOAK_OUTPUT="$destination" \
		    sh "$scripts/test_soak.sh"
	) >"$temporary/case.log" 2>&1
}
run_case none "$temporary/success"
[ "$(wc -l <"$temporary/success/baselines.tsv")" -eq 4 ]
[ "$(wc -l <"$temporary/started")" -eq 6 ]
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
if NTPGEO_SOAK_MAX_QUEUE_AGE_MS=nan run_case none "$temporary/bad-threshold"; then exit 1; fi
[ ! -e "$temporary/started" ] && [ ! -e "$temporary/bad-threshold" ]
if run_case replay "$temporary/replay-failed"; then exit 1; else [ "$?" -eq 7 ]; fi
grep -q 'injected replay failure' "$temporary/replay-failed/replay-1.log"
grep -q 'evidence retained' "$temporary/case.log"
[ ! -e "$temporary/replay-failed/backend-1.log" ]
if run_case backend "$temporary/backend-failed"; then exit 1; else [ "$?" -eq 9 ]; fi
grep -q 'injected backend failure' "$temporary/backend-failed/backend-1.log"
grep -q 'evidence retained' "$temporary/case.log"
if run_case metric "$temporary/metric-failed"; then exit 1; fi
grep -q 'invalid queue_age_ms=nan' "$temporary/metric-failed/validation-1.log"
[ ! -e "$temporary/metric-failed/replay-2.log" ]
rm -f "$temporary/started"
if run_case none relative-output; then exit 1; fi
[ ! -e "$temporary/started" ] && [ ! -e "$work/relative-output" ]
mv "$work/tests/bench_backend" "$work/tests/bench_backend.saved"
if run_case none "$temporary/missing-program"; then exit 1; fi
[ ! -e "$temporary/started" ] && [ ! -e "$temporary/missing-program" ]
printf '%s\n' 'soak runner tests passed: three rounds, relocatable checksums, configuration, overwrite, producer/metric failures and retained evidence'
