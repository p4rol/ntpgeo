#!/bin/sh
set -eu

tmp=$(mktemp /tmp/ntpgeo-stress.XXXXXX)
trap 'rm -f "$tmp"' EXIT

./tests/test_source_growth >/dev/null
./tests/bench_replay >"$tmp" 2>&1
grep -q '^db_loss jobs=0 packets=0 ' "$tmp"
grep -q '^source_store_final .*migration_incomplete=0$' "$tmp"
grep -q '^complete peak_rss_kib=' "$tmp"

min_callbacks=${NTPGEO_STRESS_MIN_CALLBACKS_S:-100000}
max_rss=${NTPGEO_STRESS_MAX_RSS_KIB:-524288}
throughput=$(awk '/^replay=/{for (i = 1; i <= NF; i++) if ($i ~ /^throughput_callbacks_s=/) { split($i, a, "="); print a[2]; exit }}' "$tmp")
peak_rss=$(awk '/^complete peak_rss_kib=/{for (i = 1; i <= NF; i++) if ($i ~ /^peak_rss_kib=/) { split($i, a, "="); print a[2]; exit }}' "$tmp")
awk -v actual="$throughput" -v minimum="$min_callbacks" 'BEGIN { exit !(actual >= minimum) }'
awk -v actual="$peak_rss" -v maximum="$max_rss" 'BEGIN { exit !(actual <= maximum) }'
