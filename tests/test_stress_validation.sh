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
tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-stress-validation.XXXXXXXX")
trap 'rm -rf "$tmpdir"' 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
unset NTPGEO_STRESS_MIN_CALLBACKS_S NTPGEO_STRESS_MAX_RSS_KIB

printf '%s\n' \
    'replay=unpaced packets=250000 throughput_callbacks_s=200000.5' \
    'source_store_final growth_backlog=0 index_bytes=2097152 retired_bytes=0 migration_incomplete=0' \
    'db_loss jobs=0 packets=0 queue_rejections=0 write_failures=0' \
    'complete peak_rss_kib=168040 measured_bpf_receive=unavailable' >"$tmpdir/valid.log"

accepted=0
rejected=0
check_good()
{
	fixture=$1
	shift
	if ! env "$@" sh "$script" --check "$fixture" >"$tmpdir/result.log" 2>&1; then
		cat "$tmpdir/result.log" >&2
		exit 1
	fi
	accepted=$((accepted + 1))
}
check_bad()
{
	fixture=$1
	shift
	if env "$@" sh "$script" --check "$fixture" >"$tmpdir/result.log" 2>&1; then
		printf 'Accepted invalid stress fixture: %s\n' "$fixture" >&2
		exit 1
	fi
	grep -q 'stress validation:' "$tmpdir/result.log"
	rejected=$((rejected + 1))
}

check_good "$tmpdir/valid.log"
for row in replay source_store_final db_loss complete; do
	awk -v row="$row" '$1 !~ ("^" row "(=|$)")' "$tmpdir/valid.log" >"$tmpdir/missing.log"
	check_bad "$tmpdir/missing.log"
	awk -v row="$row" '{ print; if ($1 ~ ("^" row "(=|$)")) print }' "$tmpdir/valid.log" >"$tmpdir/duplicate.log"
	check_bad "$tmpdir/duplicate.log"
done

for field in throughput_callbacks_s peak_rss_kib jobs packets queue_rejections \
    write_failures growth_backlog retired_bytes migration_incomplete index_bytes; do
	# The replay packet count is incidental; the database packet loss is required.
	awk -v field="$field" '{
		for (i = 1; i <= NF; i++)
			if ($i ~ ("^" field "=")) {
				if (field == "packets" && $1 != "db_loss") continue
				$i = ""
			}
		print
	}' "$tmpdir/valid.log" >"$tmpdir/field.log"
	check_bad "$tmpdir/field.log"
	awk -v field="$field" '{
		for (i = 1; i <= NF; i++)
			if ($i ~ ("^" field "=") && (field != "packets" || $1 == "db_loss")) {
				$0 = $0 " " $i
				break
			}
		print
	}' "$tmpdir/valid.log" >"$tmpdir/duplicate.log"
	check_bad "$tmpdir/duplicate.log"
	for value in '' -1 NaN inf text 1e300 18446744073709551616 9999999999999999999999999999999999999999; do
		awk -v field="$field" -v value="$value" '{
			for (i = 1; i <= NF; i++)
				if ($i ~ ("^" field "=")) {
					if (field == "packets" && $1 != "db_loss") continue
					$i = field "=" value
				}
			print
		}' "$tmpdir/valid.log" >"$tmpdir/field.log"
		check_bad "$tmpdir/field.log"
	done
done

for field in jobs packets queue_rejections write_failures growth_backlog retired_bytes migration_incomplete; do
	awk -v field="$field" '{
		for (i = 1; i <= NF; i++)
			if ($i ~ ("^" field "=") && (field != "packets" || $1 == "db_loss"))
				$i = field "=1"
		print
	}' "$tmpdir/valid.log" >"$tmpdir/loss.log"
	check_bad "$tmpdir/loss.log"
done

for field in throughput_callbacks_s peak_rss_kib; do
	awk -v field="$field" '{
		for (i = 1; i <= NF; i++)
			if ($i ~ ("^" field "=")) $i = field "=0"
		print
	}' "$tmpdir/valid.log" >"$tmpdir/zero.log"
	check_bad "$tmpdir/zero.log"
done

for variable in NTPGEO_STRESS_MIN_CALLBACKS_S NTPGEO_STRESS_MAX_RSS_KIB; do
	for value in '' 0 -1 NaN text 1e300 18446744073709551616 9999999999999999999999999999999999999999; do
		if env "$variable=$value" sh "$script" --check "$tmpdir/valid.log" >"$tmpdir/result.log" 2>&1; then
			printf 'Accepted invalid threshold: %s=%s\n' "$variable" "$value" >&2
			exit 1
		fi
		grep -q 'stress validation:' "$tmpdir/result.log"
		rejected=$((rejected + 1))
	done
done

check_good "$tmpdir/valid.log" NTPGEO_STRESS_MIN_CALLBACKS_S=200000.5 NTPGEO_STRESS_MAX_RSS_KIB=168040
check_bad "$tmpdir/valid.log" NTPGEO_STRESS_MIN_CALLBACKS_S=200001
check_bad "$tmpdir/valid.log" NTPGEO_STRESS_MAX_RSS_KIB=168039
check_bad "$tmpdir/valid.log" NTPGEO_STRESS_MAX_RSS_KIB=168040.5
check_good "$tmpdir/valid.log" NTPGEO_STRESS_MAX_RSS_KIB=18446744073709551615
check_bad "$tmpdir/valid.log" NTPGEO_STRESS_MIN_CALLBACKS_S=18446744073709551615.1
check_bad "$tmpdir/valid.log" NTPGEO_STRESS_MAX_RSS_KIB=00018446744073709551616
awk '{ sub(/index_bytes=2097152/, "index_bytes=18446744073709551615"); print }' \
    "$tmpdir/valid.log" >"$tmpdir/boundary.log"
check_good "$tmpdir/boundary.log"

# These names must be opened as files, never interpreted as awk assignments.
for name in config_only=1 -vconfig_only=1 -; do
	(cd "$tmpdir"
	    printf 'invalid summary\n' >"$name"
	    if sh "$script" --check "$name" </dev/null >result.log 2>&1; then
		printf 'Accepted invalid argv-looking filename: %s\n' "$name" >&2
		exit 1
	    fi
	    grep -q 'stress validation:' result.log
	    cp valid.log "./$name"
	    sh "$script" --check "$name" </dev/null >result.log 2>&1)
	accepted=$((accepted + 1))
	rejected=$((rejected + 1))
done
printf 'stress validator tests passed: %s accepted, %s rejected\n' "$accepted" "$rejected"
