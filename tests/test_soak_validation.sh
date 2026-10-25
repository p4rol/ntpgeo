#!/bin/sh
set -eu
directory=$(dirname "$0")
temporary=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-soak-validator.XXXXXXXX")
trap 'rm -rf "$temporary"' 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

cat >"$temporary/valid.log" <<'EOF'
replay=unpaced traffic=mixed target_callbacks_s=0 packets=200000 wall_s=1.0 throughput_callbacks_s=200000 user_s=1 sys_s=0 poll_ms=1 pace_lateness_max_ms=0 peak_rss_kib=10000
db_loss jobs=0 packets=0 queue_rejections=0 write_failures=0
source_store_final growth_backlog=0 index_bytes=8192 retired_bytes=0 migration_incomplete=0
state_lock acquisitions=200000 contended=3 wait_max_ms=0.100 hold_max_ms=0.010
complete peak_rss_kib=10000 measured_bpf_receive=unavailable measured_bpf_drops=unavailable synthetic_pcap_stats=zero
backend queue_age_ms=10.0 analysis_peak_ms=1.0 input_lock_wait_ms=0.01 input_lock_hold_ms=0.02 lock_samples=216 reads=16 commits=16 output_blocked=100 output_replaced=97 payload_peak=240256 rss_kib=7000
backend_scope=real-writer+readonly-snapshots+analysis-runtime+synthetic-output-pressure lock_scope=benchmark-input-copy no-live-capture=1
EOF

check() { sh "$directory/test_soak.sh" --check "$1" >"$temporary/result" 2>&1; }
check "$temporary/valid.log"
rejected=0
reject()
{
	if check "$temporary/bad.log"; then
		printf 'soak validator accepted invalid fixture: %s\n' "$1" >&2
		exit 1
	fi
	rejected=$((rejected + 1))
}
for key in queue_age_ms analysis_peak_ms input_lock_wait_ms input_lock_hold_ms lock_samples reads commits output_blocked output_replaced payload_peak rss_kib; do
	sed "s/ $key=[^ ]*//" "$temporary/valid.log" >"$temporary/bad.log"
	reject "missing $key"
	for bad in -1 nan inf 1e3 18446744073709551616; do
		sed "s/ $key=[^ ]*/ $key=$bad/" "$temporary/valid.log" >"$temporary/bad.log"
		reject "invalid $key=$bad"
	done
done
for replacement in queue_age_ms=5001 analysis_peak_ms=1001 input_lock_wait_ms=1001 input_lock_hold_ms=1001 lock_samples=0 commits=15 reads=0 output_blocked=0 output_replaced=100 payload_peak=268435457 rss_kib=524289; do
	key=${replacement%%=*}
	sed "s/ $key=[^ ]*/ $replacement/" "$temporary/valid.log" >"$temporary/bad.log"
	reject "$replacement"
done
for section in backend backend_scope; do
	sed "/^$section[ =]/d" "$temporary/valid.log" >"$temporary/bad.log"; reject "missing $section"
	cat "$temporary/valid.log" >"$temporary/bad.log"
	grep "^$section[ =]" "$temporary/valid.log" >>"$temporary/bad.log"; reject "duplicate $section"
done
sed 's/lock_scope=benchmark-input-copy/lock_scope=live-capture/' "$temporary/valid.log" >"$temporary/bad.log"; reject 'false measurement scope'
for variable in NTPGEO_SOAK_MAX_QUEUE_AGE_MS NTPGEO_SOAK_MAX_ANALYSIS_MS NTPGEO_SOAK_MAX_INPUT_LOCK_WAIT_MS NTPGEO_SOAK_MAX_INPUT_LOCK_HOLD_MS; do
	if env "$variable=0" sh "$directory/test_soak.sh" --check "$temporary/valid.log" >"$temporary/result" 2>&1; then exit 1; fi
	rejected=$((rejected + 1))
done
for rounds in 0 1 2 21 999999999999999999999999 1e3 nan; do
	if NTPGEO_SOAK_ROUNDS="$rounds" check "$temporary/valid.log"; then exit 1; fi
	rejected=$((rejected + 1))
done
printf 'soak validator tests passed: 1 accepted, %s rejected\n' "$rejected"
