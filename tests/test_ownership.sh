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

# Ownership guards for the coordinator. Each migrated concern has exactly one
# owning module; ntpgeo.c may only orchestrate and format typed results.
# Source checks catch intent; the object check catches anything spelled around them.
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

guard 'SQL text belongs to src/database.c, src/db_writer_sql.c, or src/history_query.c' \
    '"[[:space:]]*(SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|WITH|PRAGMA|BEGIN|COMMIT|ROLLBACK|VACUUM)[[:space:]]' src/ntpgeo.c
guard 'legacy source_minute reads belong to src/history_query.c' \
    'source_minute|pop_source|pop_minute' src/ntpgeo.c
guard 'nothing writes the legacy source_minute table (one copy of each address row)' \
    '(INSERT|UPDATE|REPLACE)[^"]*source_minute' src/database.c src/db_writer_sql.c src/history_query.c src/reports.c
guard 'readers use the *_rows views; stored tables appear only as main.* inside compatibility views' \
    '(FROM|JOIN)[[:space:]]+(source_history|capture_session|capture_minute|capture_dimension|capture_interval|capture_source|capture_run)\b' src/history_query.c src/reports.c
guard 'legacy query helpers belong to src/history_query.c' \
    'history_query_legacy_prepare|_legacy\(' src/ntpgeo.c src/history_query.h
guard 'unused migration remnants must be deleted, not silenced' \
    '__attribute__\(\(unused\)\)' src/ntpgeo.c
guard 'test-only helpers live in tests/coordinator_fixture.h' \
    '^(db_write_job|db_open_readonly|purge_old|db_source_history|db_exec|analysis_result_free)\(' src/ntpgeo.c
guard 'packet decoding belongs to src/packet_parse.c' \
    '^(parse_ntp_header|parse_ipv4|parse_ipv6|parse_packet)\(' src/ntpgeo.c
guard 'command-line parsing belongs to src/options.c' \
    '\b(getopt|optarg|optind)\b' src/ntpgeo.c
guard 'the main-process sandbox belongs to src/sandbox.c' \
    '\b(pledge|unveil)\(' src/ntpgeo.c
guard 'report commands belong to src/reports.c' \
    '^(report_(top|countries|country|rate|status|stats|historical)|query_rows)\(' src/ntpgeo.c
guard 'per-packet accounting belongs to src/accounting.c' \
    '^(account_packet|track_source|attribute_udp123|attribute_nondata|country_slot(_live)?|live_top_[a-z_]+|live_asn_[a-z_]+|asn_index_[a-z_]+|cached_source|packet_apply_result)\(' src/ntpgeo.c
guard 'accounting reaches the rest of the program only through its hooks' \
    'options\.|session_history|flush_counters|capture_io\b|MMDB_|asn_table\b|history_record' src/accounting.c
guard 'poll scheduling belongs to src/poll_scheduler.c' \
    '^(poll_enqueue_source|poll_record_source|poll_find|poll_copy_work|poll_take_work|poll_apply_work|poll_analyze_bounded)\(' src/ntpgeo.c
guard 'the poll scheduler sees sources only through accounting' \
    'options\.|session_history|capture_io\b|polls\.|\baccounting\.' src/poll_scheduler.c
guard 'session history and the database flush belong to src/session_flush.c' \
    '^(history_record|history_begin|history_advance|history_discard_current|history_totals_current|enqueue_flush|flush_counters|db_writer_process_adapter|db_writer_ensure_prepared|db_loss_snapshot)\(' src/ntpgeo.c
guard 'src/session_flush.c reaches live state only through its wiring' \
    'options\.|capture_io\b|terminal\.|\baccounting\.|\bpolls\.|history_session' src/session_flush.c
guard 'the capture process, its channel and the privilege drop belong to src/capture_session.c' \
    '^(capture_separate|capture_sync_stats|capture_final_stats|capture_end_child|drop_main_privileges|packet_lag)\(|capture_child_spawn|setresuid|capture_channel_request_stats' src/ntpgeo.c
guard 'src/capture_session.c works on the capture alone' \
    'options\.|\baccounting\.|\bpolls\.|history_session|ui_context' src/capture_session.c
guard 'the analysis adapters belong to src/analysis_bridge.c' \
    '^analysis_[a-z_]+_adapter\(|analysis_runtime_init\(' src/ntpgeo.c
guard 'src/analysis_bridge.c reaches live state only through its wiring' \
    'options\.|capture_state|terminal\.|history_session|analysis_state' src/analysis_bridge.c
guard 'ASN downloads and table files belong to src/asn_source.c' \
    'asn_fetch_spawn|asn_table_parse|ip2asn\.lock' src/ntpgeo.c
guard 'GeoIP lookups belong to src/geoip.c' \
    '\bMMDB_[a-z_]+\(' src/ntpgeo.c src/accounting.c
guard 'terminal control belongs to src/live_terminal.c' \
    '\b(tcsetattr|tcgetattr|cfmakeraw|TIOCGWINSZ)\b' src/ntpgeo.c src/live_view.c
guard 'frames are composed in src/live_view.c' \
    '\b(ui_page_dispatch|live_frame_finish)\(' src/ntpgeo.c
guard 'the live terminal and view never touch live state' \
    'packet_counts|session_history|live_mem\b|live_source_store' src/live_terminal.c src/live_view.c
guard 'reports read the database only, never live state' \
    'live_[a-z_]+|packet_counts|session_history' src/reports.c

# The compiled coordinator must not run SQL itself, however it is spelled.
if [ -f ntpgeo.o ]; then
	if nm -u ntpgeo.o | grep -E 'sqlite3_(prepare|step|exec|bind|column|reset|finalize|get_table)'; then
		printf 'ownership guard failed: ntpgeo.o imports SQL execution symbols\n' >&2
		fail=1
	fi
	# Privilege separation: untrusted packets are read and parsed only in the
	# capture process; the main process consumes validated records.
	if nm -u ntpgeo.o | grep -E '(pcap_(dispatch|loop|next|next_ex)|packet_parse(_ntp)?)$'; then
		printf 'ownership guard failed: ntpgeo.o reads or parses packets itself\n' >&2
		fail=1
	fi
	# Internet downloads and decompression run only in the ASN fetch child.
	if nm -u ntpgeo.o | grep -E '(curl_[a-z_]+|inflate[A-Za-z0-9_]*|gz(open|read|close))$'; then
		printf 'ownership guard failed: ntpgeo.o downloads or decompresses data itself\n' >&2
		fail=1
	fi
else
	printf 'ownership guard failed: ntpgeo.o is missing; build before testing\n' >&2
	fail=1
fi

# Tests build against interfaces: no test includes a .c file. The coordinator's
# own tests link it as tests/coordinator.o through coordinator.h.
if grep -nE '^[[:space:]]*#[[:space:]]*include[[:space:]]+"[^"]*\.c"' tests/*.c tests/*.h tests/fuzz/*.c; then
	printf 'ownership guard failed: a test includes a .c file\n' >&2
	fail=1
fi

# Every process is single-threaded (3.59.0): processes and imsg, no threads
# or locks, in the program and its tests.
guard 'no threads or mutexes: separate processes talk over imsg' \
    '\bpthread_[a-z_]+\(|<pthread\.h>' src/*.c src/*.h tests/*.c tests/*.h
# Nor atomics (3.87.0): nothing in the program is shared, so plain types say
# so. Two tests keep their own, for memory shared between their processes.
guard 'no atomics in the program: one thread per process, nothing shared' \
    '<stdatomic\.h>|\b_Atomic\b|\batomic_(load|store|init|int|uint|fetch)' \
    src/*.c src/*.h
if grep -nE '(^|[[:space:]])-pthread([[:space:]]|$)|thread-safety' Makefile; then
	printf 'ownership guard failed: the Makefile builds with threads\n' >&2
	fail=1
fi
# UI code names pages (enum ui_page) instead of numbering them, so reordering
# the pages is a change to the enum alone. 0 and 1 stay legal as bounds.
guard 'UI code must name pages with enum ui_page, not page numbers' \
    'ui_context_search\([^,]*,[[:space:]]*[0-9]|search\[[0-9]\]|(page|search_editing)[[:space:]]*(==|!=|<=|>=|<|>|=)[[:space:]]*[2-9]([^0-9]|$)|%[[:space:]]*[56]([^0-9]|$)|1-[56] Pages|/[56] \|' \
    src/ui_*.c src/ui_*.h src/live_*.c src/ntpgeo.c
# One vocabulary on screen (see the glossary in ui_help.c): retired labels
# must not come back in UI strings.
guard 'UI text must use the glossary terms (Packets, Addresses, Pkts/addr, Share)' \
    '"[^"]*(DataPkts|Data pkts|Pkt/src|Pkts/src|PKT/SRC|M3/src|Data%|Src%|ACTIVE5|5m packets|SOURCES \(retained\)|NETWORK TRAFFIC|NTP PROTOCOL|EXPERIMENTAL ASSOCIATIONS|DistSrc|UNATTR|"Ctrl"|"Priv"|"Trunc"|UDP123|Allocated blocks)' \
    src/ui_*.c src/ui_*.h
# The coordinator stays small: wiring, the capture loop and report dispatch.
# 1,200 lines before the 80-column KNF reformat of 3.21.0, which lengthened
# every file by about a third. 1,650 then, and 15 more for the licence
# notice of 3.95.1.
if [ "$(wc -l < src/ntpgeo.c)" -gt 1665 ]; then
	printf 'ownership guard failed: src/ntpgeo.c has grown past 1665 lines\n' >&2
	fail=1
fi

[ "$fail" -eq 0 ] || exit 1
printf 'Coordinator ownership guards passed (source and object)\n'
