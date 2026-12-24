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
temporary=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-soak-validator.XXXXXXXX")
trap 'rm -rf "$temporary"' 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

cat >"$temporary/valid.log" <<'EOF'
replay=unpaced traffic=mixed target_callbacks_s=0 packets=200000 wall_s=1.0 throughput_callbacks_s=200000 user_s=1 sys_s=0 poll_ms=1 pace_lateness_max_ms=0 peak_rss_kib=10000
db_loss jobs=0 packets=0 queue_rejections=0 write_failures=0
source_store_final growth_backlog=0 index_bytes=8192 retired_bytes=0 migration_incomplete=0
complete peak_rss_kib=10000 measured_bpf_receive=unavailable measured_bpf_drops=unavailable synthetic_pcap_stats=zero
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
# Each round is a stress run: its rows and fields are required.
for section in replay db_loss source_store_final complete; do
	sed "/^$section[ =]/d" "$temporary/valid.log" >"$temporary/bad.log"; reject "missing $section"
	cat "$temporary/valid.log" >"$temporary/bad.log"
	grep "^$section[ =]" "$temporary/valid.log" >>"$temporary/bad.log"; reject "duplicate $section"
done
for bad in -1 nan inf 1e3; do
	sed "s/ throughput_callbacks_s=[^ ]*/ throughput_callbacks_s=$bad/" "$temporary/valid.log" >"$temporary/bad.log"
	reject "invalid throughput_callbacks_s=$bad"
done
for rounds in 0 1 2 21 999999999999999999999999 1e3 nan; do
	if NTPGEO_SOAK_ROUNDS="$rounds" check "$temporary/valid.log"; then exit 1; fi
	rejected=$((rejected + 1))
done
printf 'soak validator tests passed: 1 accepted, %s rejected\n' "$rejected"
