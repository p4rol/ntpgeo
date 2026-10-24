#!/bin/sh
set -eu

# Source-level ownership guards for the coordinator. Each migrated concern
# has exactly one owning module; ntpgeo.c may only format typed results.
fail=0
guard()
{
	label=$1
	pattern=$2
	shift 2
	if grep -nE "$pattern" "$@"; then
		printf 'ownership guard failed: %s\n' "$label" >&2
		fail=1
	fi
}

guard 'legacy source_minute reads belong to history_query.c' \
    'FROM (main\.)?source_minute|pop_source|pop_minute' ntpgeo.c
guard 'legacy query helpers belong to history_query.c' \
    'history_query_legacy_prepare|_legacy\(' ntpgeo.c history_query.h

[ "$fail" -eq 0 ] || exit 1
printf 'Coordinator ownership guards passed\n'
