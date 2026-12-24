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
umask 077

# Deterministic fault-injection suite. Every case runs under a hard deadline;
# a case that exceeds it fails (timeout exit 124) and all logs are retained.
# Cases use disposable temporary databases only; no production state is used.
deadline=${NTPGEO_FAULT_DEADLINE_S-120}
repeat=${NTPGEO_FAULT_REPEAT-3}
case $deadline in ''|*[!0-9]*) echo 'NTPGEO_FAULT_DEADLINE_S must be a positive integer' >&2; exit 2;; esac
case $repeat in ''|*[!0-9]*) echo 'NTPGEO_FAULT_REPEAT must be a positive integer' >&2; exit 2;; esac
[ "$deadline" -gt 0 ] && [ "$repeat" -gt 0 ] && [ "$repeat" -le 20 ] || { echo 'invalid deadline or repeat count' >&2; exit 2; }
command -v timeout >/dev/null 2>&1 || { echo 'missing required tool: timeout' >&2; exit 2; }

# name|command: SQLite prepare/bind/step/commit/rollback/busy/locked/cancel,
# slow-commit readers, output short/zero/EINTR/EAGAIN/EPIPE writes, allocation
# failure, snapshot publication/active-reader lifetime, shutdown signals,
# lifecycle restarts, and high-cardinality source churn byte accounting.
cases='sql-faults|./tests/test_db_faults
slow-writer-readers|./tests/test_db_slow_writer
writer-recovery|./tests/test_db_writer_sql
writer-queue|./tests/test_db_writer_context
output-writes|./tests/test_ui_output
output-pty|./tests/test_ui_output_pty
ui-io|./tests/test_ui_io
ui-allocation|./tests/test_ui_alloc
analysis-runtime|./tests/test_analysis_runtime
analysis-allocation|env MALLOC_OPTIONS=CFGJS ./tests/test_analysis_runtime_alloc
snapshot-store|./tests/test_snapshot_store
shutdown-signals|./tests/test_shutdown
shutdown-report|./tests/test_shutdown_report
lifecycle-restarts|sh tests/test_lifecycle.sh
source-churn|./tests/test_source_growth'

logs=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-faults.XXXXXXXX")
finish()
{
	status=$?
	trap - 0
	if [ "$status" -ne 0 ]; then
		printf 'fault suite failed; logs retained in %s\n' "$logs" >&2
	elif [ -n "${NTPGEO_FAULT_OUTPUT-}" ]; then
		printf 'fault logs retained in %s\n' "$logs"
	else
		rm -rf "$logs"
	fi
	exit "$status"
}
trap finish 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

printf '%s\n' "$cases" | while IFS='|' read -r name command; do
	program=${command##* }
	[ -x "$program" ] || [ "${command%% *}" = sh ] || { printf 'missing fault executable: %s\n' "$program" >&2; exit 2; }
done

total=0
round=1
while [ "$round" -le "$repeat" ]; do
	printf '%s\n' "$cases" | while IFS='|' read -r name command; do
		log="$logs/$name-$round.log"
		start=$(date +%s)
		set +e
		# shellcheck disable=SC2086
		timeout -s KILL "$deadline" $command >"$log" 2>&1
		code=$?
		set -e
		elapsed=$(( $(date +%s) - start ))
		printf '%s\t%s\t%s\t%s\n' "$round" "$name" "$code" "$elapsed" >>"$logs/results.tsv"
		if [ "$code" -ne 0 ]; then
			if [ "$code" -eq 124 ] || [ "$code" -eq 137 ]; then
				printf 'fault case %s exceeded its %ss deadline (round %s)\n' "$name" "$deadline" "$round" >&2
			else
				printf 'fault case %s failed with exit %s (round %s)\n' "$name" "$code" "$round" >&2
			fi
			tail -20 "$log" >&2
			exit 1
		fi
	done
	round=$((round + 1))
done
total=$(wc -l <"$logs/results.tsv" | tr -d ' ')
expected=$(( $(printf '%s\n' "$cases" | wc -l) * repeat ))
[ "$total" -eq "$expected" ] || { printf 'fault suite ran %s of %s cases\n' "$total" "$expected" >&2; exit 1; }
slowest=$(sort -t '	' -k4,4n "$logs/results.tsv" | tail -1 | cut -f2,4)
printf 'fault suite passed: %s cases x %s rounds within %ss deadlines (slowest %s s)\n' \
    "$(printf '%s\n' "$cases" | wc -l | tr -d ' ')" "$repeat" "$deadline" "$slowest"
