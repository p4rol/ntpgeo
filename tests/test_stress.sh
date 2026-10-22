#!/bin/sh
set -eu

tmp=$(mktemp /tmp/ntpgeo-stress.XXXXXX)
trap 'rm -f "$tmp"' EXIT

./tests/test_source_growth >/dev/null
./tests/bench_replay >"$tmp" 2>&1
grep -q '^db_loss jobs=0 packets=0 ' "$tmp"
grep -q '^source_store_final .*migration_incomplete=0$' "$tmp"
grep -q '^complete peak_rss_kib=' "$tmp"
