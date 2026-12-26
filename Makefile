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

PROG=		ntpgeo
# The sources are in src; objects and programs are built here.
.PATH:		${.CURDIR}/src
# make install matches ntpgeo.rc and the man page's GETTING STARTED.
BINDIR?=	/usr/local/sbin
MANDIR?=	/usr/local/man/man
SRCS=		ntpgeo.c capture_io.c shutdown_report.c ui_output.c diagnostics.c log_events.c db_writer.c db_sql_context.c db_writer_sql.c history_query.c snapshot_store.c ui_page_dispatch.c ui_page_country.c ui_page_sources.c ui_page_networks.c ui_page_protocol.c ui_page_health.c ui_context.c ui_sort.c ui_frame.c ui_help.c ui_render.c peeringdb.c log.c

CFLAGS+=	-Wall -Wextra -O2
CFLAGS+=	-Wshadow -Wconversion -Wpointer-arith -Wstrict-prototypes
# Formats are literals or checked through their function's attribute, and
# no variable-length arrays.
CFLAGS+=	-Wformat=2 -Wvla
CFLAGS+=	-I/usr/local/include
# Compile-time lock checking (clang): a missing lock is a build error.
# test-ubsan builds everything again with the undefined behaviour checks.
.if defined(EXTRA_CFLAGS)
CFLAGS+=	${EXTRA_CFLAGS}
.endif
# Tests that fake MaxMind replace geoip.o's calls at link time.
GEOIP_WRAPS= -Wl,--wrap=MMDB_lookup_sockaddr -Wl,--wrap=MMDB_get_value

LDADD+=		-L/usr/local/lib -lpcap -lmaxminddb -lsqlite3 -lutil

MAN=		ntpgeo.8 ntpgeo.conf.5 ntpgeoctl.8
# ntpgeoctl is the same program, as ntpctl is ntpd.
LINKS=		${BINDIR}/ntpgeo ${BINDIR}/ntpgeoctl

APPLICATION_HEADERS= src/log_events.h src/capture_schedule.h src/capture_io.h src/db_writer.h src/db_value_types.h src/db_sql_context.h src/db_writer_sql.h src/history_query.h src/observability_stats.h src/polling_stats.h src/association_model.h src/historical_stats.h src/source_store.h src/source_persist.h src/source_capacity.h src/analysis_types.h src/analysis_snapshot.h src/snapshot_store.h src/ui_view_input.h src/shutdown_result.h src/shutdown_report.h src/ui_output.h src/diagnostics.h src/ui_context.h src/ui_sort.h src/ui_frame.h src/ui_help.h src/ui_format.h src/ui_presentation.h src/ui_catalog.h src/ui_render.h src/ui_row.h
APPLICATION_OBJECTS= capture_io.o shutdown_report.o ui_output.o diagnostics.o log_events.o db_writer.o db_sql_context.o db_writer_sql.o history_query.o snapshot_store.o ui_page_dispatch.o ui_page_country.o ui_page_sources.o ui_page_networks.o ui_page_protocol.o ui_page_health.o ui_context.o ui_sort.o ui_frame.o ui_help.o ui_render.o peeringdb.o log.o
APPLICATION_TESTS= tests/test_privileges tests/test_ui_io tests/test_ui_acquisition tests/test_parser tests/test_stats tests/test_polling tests/test_versions tests/test_history tests/test_source_history tests/test_source_growth tests/bench_replay tests/test_shutdown tests/test_characterization
UI_OBJECTS= ui_page_dispatch.o ui_page_country.o ui_page_sources.o ui_page_networks.o ui_page_protocol.o ui_page_health.o ui_page_kinds.o ui_context.o ui_sort.o ui_frame.o ui_help.o ui_render.o peeringdb.o cloud_table.o filecheck.o
UI_HEADERS= src/peeringdb.h src/cloud_table.h src/fetched.h src/ui_view_input.h src/ui_context.h src/ui_frame.h src/ui_help.h src/ui_render.h src/ui_row.h src/ui_format.h src/ui_presentation.h src/ui_catalog.h src/analysis_snapshot.h src/analysis_types.h src/db_value_types.h src/observability_stats.h src/polling_stats.h src/association_model.h
STANDALONE_HEADERS= src/log_events.h src/capture_schedule.h src/observability_stats.h src/polling_stats.h src/association_model.h src/historical_stats.h src/source_capacity.h src/analysis_types.h src/analysis_snapshot.h src/snapshot_store.h src/db_writer_sql.h src/ui_view_input.h src/shutdown_result.h src/shutdown_report.h src/history_query.h src/ui_format.h src/ui_presentation.h src/ui_catalog.h

SRCS+= database.c analysis.c packet_parse.c capture_record.c capture_channel.c capture_child.c asn_table.c packet_counters.c options.c sandbox.c reports.c live_terminal.c live_view.c accounting.c geoip.c poll_scheduler.c session_flush.c asn_source.c capture_session.c analysis_bridge.c db_proc.c db_job.c seen_store.c
APPLICATION_HEADERS+= src/db_proc.h src/db_job.h src/disk_trend.h src/seen_store.h src/log.h src/peeringdb.h src/database.h src/source_persist_types.h src/analysis.h src/packet_parse.h src/capture_record.h src/capture_channel.h src/capture_child.h src/asn_table.h src/packet_counters.h src/options.h src/sandbox.h src/reports.h src/live_terminal.h src/live_view.h src/accounting.h src/geoip.h src/poll_scheduler.h src/session_flush.h src/asn_source.h src/capture_session.h src/analysis_bridge.h src/coordinator.h
APPLICATION_HEADERS+= tests/ui_application_fixture.h tests/source_store_faults.h
APPLICATION_OBJECTS+= database.o analysis.o packet_parse.o capture_record.o capture_channel.o capture_child.o asn_table.o packet_counters.o options.o sandbox.o reports.o live_terminal.o live_view.o accounting.o geoip.o poll_scheduler.o session_flush.o asn_source.o capture_session.o analysis_bridge.o db_proc.o db_job.o seen_store.o
# The configuration file (yacc) and the control socket with ntpgeoctl.
SRCS+= parse.y control.c ntpgeoctl.c settings.c vacuum.c control_view.c attach.c cloud_table.c ui_page_kinds.c registry_table.c reference.c filecheck.c
APPLICATION_HEADERS+= src/control.h src/vacuum.h src/hll.h src/control_view.h src/cloud_table.h src/registry_table.h src/reference.h src/filecheck.h src/fetched.h
APPLICATION_OBJECTS+= parse.o control.o ntpgeoctl.o settings.o vacuum.o control_view.o attach.o cloud_table.o ui_page_kinds.o registry_table.o reference.o filecheck.o
STANDALONE_HEADERS+= src/control.h src/vacuum.h src/hll.h src/control_view.h src/cloud_table.h src/registry_table.h src/reference.h src/filecheck.h src/fetched.h
# parse.c is made here from src/parse.y, and includes headers from src.
PARSE_INCLUDES=	-I${.CURDIR}/src
# yacc's skeleton keeps parser states in shorts.
parse.o: parse.c src/options.h src/log.h
	${CC} ${CFLAGS} ${CPPFLAGS} ${PARSE_INCLUDES} -Wno-implicit-int-conversion -c -o ${.TARGET} parse.c
STANDALONE_HEADERS+= src/db_proc.h src/db_job.h src/disk_trend.h src/seen_store.h src/log.h src/peeringdb.h src/database.h src/source_persist_types.h src/analysis.h src/packet_parse.h src/capture_record.h src/capture_channel.h src/capture_child.h src/asn_table.h src/packet_counters.h src/options.h src/sandbox.h src/reports.h src/live_terminal.h src/live_view.h src/accounting.h src/geoip.h src/poll_scheduler.h src/session_flush.h src/asn_source.h src/capture_session.h src/analysis_bridge.h

ntpgeo.o ${APPLICATION_TESTS}: ${APPLICATION_HEADERS}
# The coordinator's own tests link src/ntpgeo.c built with main renamed.
tests/coordinator.o: src/ntpgeo.c ${APPLICATION_HEADERS}
	${CC} ${CFLAGS} ${CPPFLAGS} -Dmain=ntpgeo_main -c -o ${.TARGET} src/ntpgeo.c
CLEANFILES+= tests/coordinator.o
${APPLICATION_TESTS}: tests/coordinator.o ${APPLICATION_OBJECTS}
shutdown_report.o: src/shutdown_report.h src/shutdown_result.h
ui_output.o: src/ui_output.h
diagnostics.o: src/diagnostics.h
log_events.o: src/log_events.h src/ui_view_input.h src/ui_format.h
capture_io.o: src/capture_io.h
db_writer.o: src/db_writer.h src/historical_stats.h
db_sql_context.o: src/db_sql_context.h
database.o: src/database.c src/database.h src/db_sql_context.h src/historical_stats.h src/polling_stats.h src/observability_stats.h
db_writer_sql.o: src/db_writer_sql.c src/db_writer_sql.h src/db_sql_context.h src/db_writer.h src/db_value_types.h src/source_persist_types.h src/historical_stats.h src/polling_stats.h src/observability_stats.h
history_query.o: src/history_query.h src/historical_stats.h src/polling_stats.h src/db_value_types.h
snapshot_store.o: src/snapshot_store.c src/snapshot_store.h src/analysis_snapshot.h src/analysis_types.h src/db_value_types.h
analysis.o tests/test_analysis_runtime tests/test_analysis_runtime_alloc: src/analysis.h src/analysis_snapshot.h src/analysis_types.h src/snapshot_store.h src/source_capacity.h src/db_value_types.h src/observability_stats.h src/polling_stats.h
ui_page_dispatch.o: src/ui_page_dispatch.c src/ui_view_input.h
ui_page_country.o ui_page_sources.o ui_page_networks.o ui_page_protocol.o ui_page_health.o ui_page_kinds.o: src/ui_view_input.h src/ui_context.h src/ui_frame.h src/analysis_snapshot.h
ui_context.o: src/ui_context.h src/ui_sort.h
ui_sort.o: src/ui_sort.h src/analysis_types.h
ui_frame.o: src/ui_frame.h
ui_help.o: src/ui_help.h src/ui_frame.h

CLEANFILES+=	tests/test_capture_schedule tests/test_health_layout tests/test_parser tests/test_observability tests/test_stats
CLEANFILES+=	tests/test_polling
CLEANFILES+=	tests/test_versions
CLEANFILES+=	tests/test_model
CLEANFILES+=	tests/test_history
CLEANFILES+=	tests/test_shutdown
CLEANFILES+=	tests/test_shutdown_report
CLEANFILES+=	tests/test_log
CLEANFILES+=	tests/test_log_events
CLEANFILES+=	tests/test_ui_output
CLEANFILES+=	tests/test_ui_output_pty
CLEANFILES+=	tests/test_diagnostics
CLEANFILES+=	tests/test_capture_io
CLEANFILES+=	tests/test_history_query
CLEANFILES+=	tests/test_history_status
CLEANFILES+=	tests/test_history_rank
CLEANFILES+=	tests/test_db_sql_context
CLEANFILES+=	tests/test_source_capacity
CLEANFILES+=	tests/test_source_history
CLEANFILES+=	tests/test_source_growth
CLEANFILES+=	tests/bench_replay
CLEANFILES+=	tests/test_sandbox
CLEANFILES+=	tests/test_ui_format
CLEANFILES+=	tests/test_ui_layout
CLEANFILES+=	tests/bench_ui
CLEANFILES+=	tests/test_snapshot_store
CLEANFILES+=	tests/test_ui_pages tests/test_ui_sort
CLEANFILES+=	tests/test_characterization
CLEANFILES+=	tests/test_db_writer_sql
CLEANFILES+=	tests/test_analysis_runtime tests/test_analysis_runtime_alloc

tests/test_analysis_runtime: tests/test_analysis_runtime.c analysis.o snapshot_store.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_analysis_runtime.c analysis.o snapshot_store.o

tests/test_analysis_runtime_alloc: tests/test_analysis_runtime.c src/analysis.c src/snapshot_store.c
	${CC} ${CFLAGS} ${CPPFLAGS} -DANALYSIS_TEST_WRAP_ALLOCATIONS -o ${.TARGET} tests/test_analysis_runtime.c src/analysis.c src/snapshot_store.c -Wl,--wrap=calloc -Wl,--wrap=free

test-analysis-runtime: tests/test_analysis_runtime tests/test_analysis_runtime_alloc
	@./tests/test_analysis_runtime
	@MALLOC_OPTIONS=CFGJS ./tests/test_analysis_runtime_alloc

test: test-analysis-runtime
.PHONY: test-analysis-runtime

tests/test_db_writer_sql: tests/test_db_writer_sql.c database.o db_writer_sql.o db_sql_context.o src/source_persist_types.h src/source_persist.h src/analysis_types.h log.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_db_writer_sql.c database.o db_writer_sql.o db_sql_context.o log.o -L/usr/local/lib -lsqlite3

test-db-writer-sql: tests/test_db_writer_sql
	@./tests/test_db_writer_sql

test: test-db-writer-sql
.PHONY: test-db-writer-sql

tests/test_characterization: tests/test_characterization.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_characterization.c tests/coordinator.o ${APPLICATION_OBJECTS} ${LDADD}

record-characterization: ${PROG} tests/test_characterization tests/test_characterization.sh
	@CC="${CC}" CFLAGS="${CFLAGS}" CPPFLAGS="${CPPFLAGS}" LDADD="${LDADD}" sh tests/test_characterization.sh --record "${NTPGEO_CHARACTERIZATION_GOLDEN}" ./${PROG} ./tests/test_characterization

test-characterization: ${PROG} tests/test_characterization tests/test_characterization.sh
	@CC="${CC}" CFLAGS="${CFLAGS}" CPPFLAGS="${CPPFLAGS}" LDADD="${LDADD}" sh tests/test_characterization.sh --compare "${NTPGEO_CHARACTERIZATION_GOLDEN}" ./${PROG} ./tests/test_characterization

.PHONY: record-characterization test-characterization

tests/test_ui_layout: tests/test_ui_layout.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_ui_layout.c ${UI_OBJECTS}

test-ui-layout: tests/test_ui_layout
	@./tests/test_ui_layout

tests/test_ui_format: tests/test_ui_format.c src/ui_format.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_ui_format.c

test-ui-format: tests/test_ui_format
	@./tests/test_ui_format

tests/bench_ui: tests/bench_ui.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/bench_ui.c ${UI_OBJECTS} -Wl,--wrap=qsort

# Layout rules every frame keeps, for generated data at many sizes.
tests/test_ui_properties: tests/test_ui_properties.c ${UI_OBJECTS} ${UI_HEADERS}
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_ui_properties.c ${UI_OBJECTS}

test-ui-properties: tests/test_ui_properties
	@./tests/test_ui_properties

CLEANFILES+= tests/test_ui_properties
test: test-ui-properties
.PHONY: test-ui-properties

test-ui-bench: tests/bench_ui
	@./tests/bench_ui --self-test

bench-ui: tests/bench_ui
	@./tests/bench_ui

tests/test_capture_schedule: tests/test_capture_schedule.c src/capture_schedule.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_capture_schedule.c

test-schedule: tests/test_capture_schedule
	@./tests/test_capture_schedule

tests/test_health_layout: tests/test_health_layout.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_health_layout.c ${UI_OBJECTS}

tests/test_ui_peeringdb: tests/test_ui_peeringdb.c ${UI_OBJECTS} ${UI_HEADERS} tests/ui_test_fixture.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_ui_peeringdb.c ${UI_OBJECTS}

test-ui-peeringdb: tests/test_ui_peeringdb
	@./tests/test_ui_peeringdb

CLEANFILES+= tests/test_ui_peeringdb
test: test-ui-peeringdb
.PHONY: test-ui-peeringdb

test-health: tests/test_health_layout
	@./tests/test_health_layout

tests/test_parser: tests/test_parser.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_parser.c tests/coordinator.o ${APPLICATION_OBJECTS} ${LDADD} ${GEOIP_WRAPS}

test-parser: tests/test_parser
	@./tests/test_parser

tests/test_observability: tests/test_observability.c src/observability_stats.h src/day_ring.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_observability.c

tests/test_stats: tests/test_stats.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_stats.c tests/coordinator.o ${APPLICATION_OBJECTS} ${LDADD} ${GEOIP_WRAPS}

test-stats: tests/test_observability tests/test_stats
	@./tests/test_observability
	@./tests/test_stats

tests/test_polling: tests/test_polling.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_polling.c tests/coordinator.o ${APPLICATION_OBJECTS} ${LDADD} ${GEOIP_WRAPS}

test-polling: tests/test_polling
	@./tests/test_polling

tests/test_versions: tests/test_versions.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_versions.c tests/coordinator.o ${APPLICATION_OBJECTS} ${LDADD} ${GEOIP_WRAPS}

test-versions: tests/test_versions
	@./tests/test_versions

tests/test_model: tests/test_model.c src/association_model.h src/polling_stats.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_model.c

test-model: tests/test_model tests/test_polling
	@./tests/test_model
	@./tests/test_polling --model

tests/test_history: tests/test_history.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_history.c tests/coordinator.o ${APPLICATION_OBJECTS} ${LDADD}

test-history: tests/test_history
	@./tests/test_history

tests/test_privileges: tests/test_privileges.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_privileges.c tests/coordinator.o ${APPLICATION_OBJECTS} ${LDADD}

test-privileges: tests/test_privileges
	@./tests/test_privileges

CLEANFILES+= tests/test_privileges
test: test-privileges
.PHONY: test-privileges

# Needs root to do anything (doas make test-bpf-lock); skips otherwise.
tests/test_bpf_lock: tests/test_bpf_lock.c capture_io.o src/capture_io.h log.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_bpf_lock.c capture_io.o log.o -lpcap

test-bpf-lock: tests/test_bpf_lock
	@./tests/test_bpf_lock

CLEANFILES+= tests/test_bpf_lock
test: test-bpf-lock
.PHONY: test-bpf-lock

# The OpenBSD package (pkg/build.sh, docs/releasing.md): signed when the
# secret key exists, checked against the public key when that exists.
PKG_KEY?=	${HOME}/.ntpgeo-signing/ntpgeo-local-pkg.sec
PKG_PUB?=	/etc/signify/ntpgeo-local-pkg.pub

package: ${PROG}
	@sh pkg/build.sh ./${PROG} ${PKG_KEY}

package-check: package
	@pub=; [ -f ${PKG_PUB} ] && [ -f ${PKG_KEY} ] && pub=${PKG_PUB}; 	    sh tests/test_package.sh ntpgeo-$$(./${PROG} -V | awk '{print $$2}').tgz ./${PROG} $$pub

.PHONY: package package-check

# style(9) ratchet: counts per file may only go down (tests/style-baseline).
test-style:
	@sh tests/test_style.sh

test: test-docs
test-docs:
	@sh tests/test_docs.sh

# Every source file carries the notice in LICENSE (ISC).
test: test-licence
test-licence:
	@sh tests/test_licence.sh
.PHONY: test-licence

style-baseline:
	@sh tests/test_style.sh baseline

# Clang's static analyzer (llvm package); validate-version.sh runs it.
test-analyze:
	@sh tests/test_analyze.sh

analyze-baseline:
	@sh tests/test_analyze.sh baseline

test: test-style
.PHONY: test-style style-baseline

tests/test_shutdown: tests/test_shutdown.c
	${CC} ${CFLAGS} -o ${.TARGET} tests/test_shutdown.c tests/coordinator.o ${APPLICATION_OBJECTS} ${LDADD}

test-shutdown: tests/test_shutdown
	@./tests/test_shutdown

tests/test_log_events: tests/test_log_events.c src/log_events.h log_events.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_log_events.c log_events.o

test: test-log-events
test-log-events: tests/test_log_events
	@./tests/test_log_events

tests/test_log: tests/test_log.c tests/check.h src/log.h log.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_log.c log.o -Wl,--wrap=syslog -Wl,--wrap=vsyslog

test: test-log
test-log: tests/test_log
	@./tests/test_log

tests/test_shutdown_report: tests/test_shutdown_report.c src/shutdown_report.h src/shutdown_result.h shutdown_report.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_shutdown_report.c shutdown_report.o -lutil

test-shutdown-report: tests/test_shutdown_report
	@./tests/test_shutdown_report

tests/test_ui_output: tests/test_ui_output.c src/ui_output.h ui_output.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_ui_output.c ui_output.o

test-ui-output: tests/test_ui_output
	@./tests/test_ui_output

tests/test_ui_output_pty: tests/test_ui_output_pty.c ui_output.o src/ui_output.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_ui_output_pty.c ui_output.o -lutil

test-ui-output-pty: tests/test_ui_output_pty
	@./tests/test_ui_output_pty

tests/test_diagnostics: tests/test_diagnostics.c diagnostics.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_diagnostics.c diagnostics.o

test-diagnostics: tests/test_diagnostics
	@./tests/test_diagnostics

tests/test_capture_io: tests/test_capture_io.c capture_io.o src/capture_io.h log.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_capture_io.c capture_io.o log.o -lpcap

test-capture-io: tests/test_capture_io
	@./tests/test_capture_io

tests/test_history_query: tests/test_history_query.c history_query.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_history_query.c history_query.o ${LDADD}

test-history-query: tests/test_history_query
	@./tests/test_history_query

tests/test_history_status: tests/test_history_status.c history_query.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_history_status.c history_query.o ${LDADD}

test-history-status: tests/test_history_status
	@./tests/test_history_status

tests/test_history_rank: tests/test_history_rank.c history_query.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_history_rank.c history_query.o ${LDADD}

test-history-rank: tests/test_history_rank
	@./tests/test_history_rank


DB_FAULT_WRAPS= -Wl,--wrap=sqlite3_prepare_v2 -Wl,--wrap=sqlite3_bind_int -Wl,--wrap=sqlite3_bind_int64 -Wl,--wrap=sqlite3_bind_double -Wl,--wrap=sqlite3_bind_text -Wl,--wrap=sqlite3_bind_blob -Wl,--wrap=sqlite3_step -Wl,--wrap=sqlite3_exec
DB_STANDALONE_SOURCES= src/database.c src/db_writer_sql.c src/db_sql_context.c src/log.c
DB_STANDALONE_HEADERS= src/database.h src/db_writer_sql.h src/db_writer.h src/db_sql_context.h src/source_persist_types.h src/historical_stats.h

tests/test_db_faults: tests/test_db_faults.c ${DB_STANDALONE_SOURCES} ${DB_STANDALONE_HEADERS}
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_db_faults.c ${DB_STANDALONE_SOURCES} ${DB_FAULT_WRAPS} -L/usr/local/lib -lsqlite3

tests/test_db_slow_writer: tests/test_db_slow_writer.c database.o db_writer_sql.o db_sql_context.o history_query.o ${DB_STANDALONE_HEADERS} src/history_query.h log.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_db_slow_writer.c database.o db_writer_sql.o db_sql_context.o history_query.o log.o -L/usr/local/lib -lsqlite3


FAULT_TESTS= tests/test_db_faults tests/test_db_slow_writer tests/test_db_writer_sql tests/test_db_writer_context tests/test_ui_output tests/test_ui_output_pty tests/test_ui_io tests/test_ui_alloc tests/test_analysis_runtime tests/test_analysis_runtime_alloc tests/test_snapshot_store tests/test_shutdown tests/test_shutdown_report tests/test_ui_pages tests/test_source_growth

test-faults: ${FAULT_TESTS} tests/test_faults.sh tests/test_lifecycle.sh
	@sh tests/test_faults.sh

test-soak-validation: tests/test_soak.sh tests/test_soak_validation.sh tests/test_soak_runner.sh tests/soak_validate.awk tests/stress_validate.awk
	@sh tests/test_soak_validation.sh
	@sh tests/test_soak_runner.sh

test-soak: ${PROG} tests/test_characterization tests/bench_replay test-soak-validation
	@CC="${CC}" CFLAGS="${CFLAGS}" CPPFLAGS="${CPPFLAGS}" LDADD="${LDADD}" sh tests/test_soak.sh

CLEANFILES+= tests/test_db_faults tests/test_db_slow_writer
test: test-faults test-soak-validation
.PHONY: test-faults test-soak test-soak-validation

# Deterministic mutation fuzzing. OpenBSD base clang ships no libFuzzer or
# ASan runtime; UBSan in trap mode plus guard-page malloc is the supported mix.
# Without the function check, as in test-ubsan: it reads the bytes before an
# indirect call's target, and program text here is execute-only. Removed
# address store records are junk-filled and checked (src/source_store.h).
FUZZ_CFLAGS= -fsanitize=undefined -fsanitize-trap=undefined -fno-sanitize=function -fno-sanitize-recover=all -fstack-protector-all -DSOURCE_STORE_POISON
FUZZ_ITERATIONS?= 200000
FUZZ_ROW_ITERATIONS?= 300
packet_parse.o: src/packet_parse.c src/packet_parse.h

# The packet fuzzer links only the parser module: no application, no runtime.
tests/fuzz_packet: tests/fuzz_packet.c src/packet_parse.c src/packet_parse.h src/packet_counters.c src/packet_counters.h
	${CC} ${CFLAGS} ${CPPFLAGS} ${FUZZ_CFLAGS} -o ${.TARGET} tests/fuzz_packet.c src/packet_parse.c src/packet_counters.c

# Decoder, GeoIP validation and accounting together, without the coordinator.
FUZZ_ACCOUNTING_SOURCES= src/accounting.c src/seen_store.c src/geoip.c src/filecheck.c src/packet_parse.c src/packet_counters.c src/log.c
tests/fuzz_parsers: tests/fuzz_parsers.c ${FUZZ_ACCOUNTING_SOURCES} src/accounting.h src/geoip.h src/packet_parse.h src/packet_counters.h
	${CC} ${CFLAGS} ${CPPFLAGS} ${FUZZ_CFLAGS} -o ${.TARGET} tests/fuzz_parsers.c ${FUZZ_ACCOUNTING_SOURCES} -L/usr/local/lib -lmaxminddb ${GEOIP_WRAPS}

tests/fuzz_asn: tests/fuzz_asn.c src/asn_table.c src/asn_table.h
	${CC} ${CFLAGS} ${CPPFLAGS} ${FUZZ_CFLAGS} -o ${.TARGET} tests/fuzz_asn.c src/asn_table.c

tests/fuzz_peeringdb: tests/fuzz_peeringdb.c src/peeringdb.c src/peeringdb.h
	${CC} ${CFLAGS} ${CPPFLAGS} ${FUZZ_CFLAGS} -o ${.TARGET} tests/fuzz_peeringdb.c src/peeringdb.c src/filecheck.c

tests/test_peeringdb: tests/test_peeringdb.c peeringdb.o src/peeringdb.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_peeringdb.c peeringdb.o filecheck.o

test-peeringdb: tests/test_peeringdb
	@./tests/test_peeringdb
	@sh tests/test_peeringdb_helper.sh pkg/ntpgeo-peeringdb
	@sh tests/test_dbip_helper.sh pkg/ntpgeo-dbip

CLEANFILES+= tests/fuzz_peeringdb tests/test_peeringdb
test: test-peeringdb

# The cloud providers' ranges: the table, and the helper on saved lists.
tests/test_cloud_table: tests/test_cloud_table.c cloud_table.o src/cloud_table.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_cloud_table.c cloud_table.o filecheck.o

test-clouds: tests/test_cloud_table ${PROG}
	@./tests/test_cloud_table
	@sh tests/test_kinds_helper.sh pkg/ntpgeo-kinds ./${PROG}

CLEANFILES+= tests/test_cloud_table
test: test-clouds
.PHONY: test-clouds

# The IPtoASN helper on saved downloads.
test-networks-helper: tests/differential_parse ${PROG}
	@sh tests/test_networks_helper.sh pkg/ntpgeo-networks ./${PROG}

test: test-networks-helper
.PHONY: test-networks-helper

# Every helper refuses redirects off HTTPS.
test-helper-redirects:
	@sh tests/test_helper_redirects.sh

test: test-helper-redirects
.PHONY: test-helper-redirects

# Mutated downloads through the helpers: no traceback, an accepted file or
# the old one kept. CI runs more (fuzz.yml). Skips without python3.
test-helper-fuzz: tests/differential_parse tests/fuzz_helpers.py
	@if command -v python3 >/dev/null; then \
		python3 tests/fuzz_helpers.py ./tests/differential_parse 20; \
	else echo "helper fuzzing skipped: needs python3"; fi

test: test-helper-fuzz
.PHONY: test-helper-fuzz

# Line, function and branch coverage of the suite, in a copy of the tree,
# with the functions no test reaches: docs/testing.md. Before releases that
# touch parsers or accounting, and monthly; not part of make test.
coverage:
	@sh tests/coverage.sh
.PHONY: coverage

# Mutation testing a file at a time: sh tests/mutate.sh FILE TARGET ...
# (docs/testing.md). make test checks what it would change.
test-mutate: tests/mutate.sh tests/fixtures/mutate.c
	@sh tests/test_mutate.sh
test: test-mutate
.PHONY: test-mutate

# The whole suite, program and tests, built with UBSan in trap mode and
# run with guard-page malloc, in a copy of the tree so the normal build is
# untouched. Before each release; not part of make test (it doubles the
# build). OpenBSD maps program text execute-only, and UBSan's function
# check reads the bytes before each indirect call's target, so that one
# check is left out.
test-ubsan:
	@d=$$(mktemp -d $${TMPDIR:-/tmp}/ntpgeo-ubsan.XXXXXXXX) && \
	{ git ls-files 2>/dev/null || find . -type f ! -path './.git/*'; } | \
	    tar -cf - -I - | (cd "$$d" && tar -xf -) && \
	cd "$$d" && MALLOC_OPTIONS=CFGJS ${MAKE} -j4 -k \
	    EXTRA_CFLAGS="-fsanitize=undefined -fsanitize-trap=undefined -fno-sanitize=function -DSOURCE_STORE_POISON" \
	    test >"$$d/ubsan.log" 2>&1; status=$$?; \
	if [ $$status -ne 0 ] || grep -nE 'Illegal instruction|Abort trap|\*\*\* Error' "$$d/ubsan.log" >&2; then \
		echo "UBSan suite failed; see $$d/ubsan.log" >&2; exit 1; fi; \
	rm -rf "$$d"; echo "UBSan suite passed"
.PHONY: test-ubsan

# The helpers write only lines ntpgeo's parsers accept.
tests/differential_parse: tests/differential_parse.c asn_table.o cloud_table.o registry_table.o peeringdb.o filecheck.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/differential_parse.c asn_table.o cloud_table.o registry_table.o peeringdb.o filecheck.o

test-differential: tests/differential_parse
	@sh tests/test_differential.sh ./tests/differential_parse

CLEANFILES+= tests/differential_parse
test: test-differential
.PHONY: test-differential

# The registration ranges: the table, and the helper on saved files.
tests/test_registry_table: tests/test_registry_table.c registry_table.o src/registry_table.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_registry_table.c registry_table.o filecheck.o

test-registry: tests/test_registry_table
	@./tests/test_registry_table
	@sh tests/test_registry_helper.sh pkg/ntpgeo-registry

CLEANFILES+= tests/test_registry_table
test: test-registry
.PHONY: test-registry

# The reference files' startup warnings.
tests/test_reference: tests/test_reference.c reference.o cloud_table.o registry_table.o accounting.o seen_store.o packet_counters.o log.o src/reference.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_reference.c reference.o cloud_table.o registry_table.o filecheck.o accounting.o seen_store.o packet_counters.o log.o

test-reference: tests/test_reference
	@./tests/test_reference

CLEANFILES+= tests/test_reference
test: test-reference
.PHONY: test-reference

# Files others can change are refused.
tests/test_filecheck: tests/test_filecheck.c tests/check.h filecheck.o src/filecheck.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_filecheck.c filecheck.o

test-filecheck: tests/test_filecheck
	@./tests/test_filecheck

CLEANFILES+= tests/test_filecheck
test: test-filecheck
.PHONY: test-filecheck

# The setup scripts, with stand-ins for root's commands.
test-setup-scripts:
	@sh tests/test_setup_scripts.sh

test: test-setup-scripts
.PHONY: test-setup-scripts
.PHONY: test-peeringdb

tests/fuzz_history_rows: tests/fuzz_history_rows.c src/history_query.c src/history_query.h src/historical_stats.h
	${CC} ${CFLAGS} ${CPPFLAGS} ${FUZZ_CFLAGS} -o ${.TARGET} tests/fuzz_history_rows.c src/history_query.c -L/usr/local/lib -lsqlite3

test-packet-parse: packet_parse.o
	@if nm -u packet_parse.o | awk '{print $$NF}' | grep -vxE 'memcpy|memset|__stack_smash_handler|__guard_local|__stack_chk_fail|__stack_chk_guard'; then \
		echo 'packet_parse.o imports a runtime dependency' >&2; exit 1; fi
	@echo 'packet parser links standalone (memcpy/memset only)'

# The reference files, the configuration and the ntpgeoctl view decoder.
tests/fuzz_mmdb: tests/fuzz_mmdb.c src/geoip.c src/geoip.h src/filecheck.c src/filecheck.h
	${CC} ${CFLAGS} ${CPPFLAGS} ${FUZZ_CFLAGS} -o ${.TARGET} tests/fuzz_mmdb.c src/geoip.c src/filecheck.c -L/usr/local/lib -lmaxminddb

tests/fuzz_cloud_table: tests/fuzz_cloud_table.c src/cloud_table.c src/cloud_table.h src/filecheck.c
	${CC} ${CFLAGS} ${CPPFLAGS} ${FUZZ_CFLAGS} -o ${.TARGET} tests/fuzz_cloud_table.c src/cloud_table.c src/filecheck.c

tests/fuzz_registry_table: tests/fuzz_registry_table.c src/registry_table.c src/registry_table.h src/filecheck.c
	${CC} ${CFLAGS} ${CPPFLAGS} ${FUZZ_CFLAGS} -o ${.TARGET} tests/fuzz_registry_table.c src/registry_table.c src/filecheck.c

tests/fuzz_conf: tests/fuzz_conf.c parse.c src/options.c src/options.h src/filecheck.c src/log.c
	${CC} ${CFLAGS} ${CPPFLAGS} ${FUZZ_CFLAGS} ${PARSE_INCLUDES} -Wno-implicit-int-conversion -o ${.TARGET} tests/fuzz_conf.c parse.c src/options.c src/filecheck.c src/log.c

tests/fuzz_control_view: tests/fuzz_control_view.c src/control_view.c src/control_view.h src/cloud_table.c src/cloud_table.h
	${CC} ${CFLAGS} ${CPPFLAGS} ${FUZZ_CFLAGS} -o ${.TARGET} tests/fuzz_control_view.c src/control_view.c src/cloud_table.c src/filecheck.c

# The two parsers of input from outside a process: the control socket's
# requests (from wheel) and the database writer's jobs (from main).
tests/fuzz_control: tests/fuzz_control.c src/control.c src/control.h src/log.c
	${CC} ${CFLAGS} ${CPPFLAGS} ${FUZZ_CFLAGS} -o ${.TARGET} tests/fuzz_control.c src/control.c src/log.c -lutil

tests/fuzz_db_proc: tests/fuzz_db_proc.c src/db_job.c src/db_job.h src/db_proc.h
	${CC} ${CFLAGS} ${CPPFLAGS} ${FUZZ_CFLAGS} -o ${.TARGET} tests/fuzz_db_proc.c src/db_job.c -lutil

test-fuzz: tests/fuzz_packet tests/fuzz_parsers tests/fuzz_asn tests/fuzz_mmdb tests/fuzz_peeringdb tests/fuzz_history_rows tests/fuzz_cloud_table tests/fuzz_registry_table tests/fuzz_conf tests/fuzz_control_view tests/fuzz_control tests/fuzz_db_proc test-packet-parse
	@MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_asn 4000
	@MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_peeringdb 4000
	@MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_cloud_table 4000
	@MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_mmdb 2000
	@MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_registry_table 4000
	@MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_conf 4000
	@MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_control_view 4000
	@MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_control 1000
	@MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_db_proc 4000
	@MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_packet ${FUZZ_ITERATIONS}
	@MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_parsers ${FUZZ_ITERATIONS}
	@MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_history_rows ${FUZZ_ROW_ITERATIONS}

CLEANFILES+= tests/fuzz_packet tests/fuzz_parsers tests/fuzz_asn tests/fuzz_mmdb tests/fuzz_history_rows
CLEANFILES+= tests/fuzz_cloud_table tests/fuzz_registry_table tests/fuzz_conf tests/fuzz_control_view tests/fuzz_control tests/fuzz_db_proc
test: test-fuzz
.PHONY: test-fuzz test-packet-parse

# The release script, against a stand-in tree: never a real release.
test-validate-version: tests/test_validate_version.sh tests/validate_version.sh
	@sh tests/test_validate_version.sh

test: test-validate-version
.PHONY: test-validate-version

test-docs-broken: tests/test_docs_broken.sh tests/test_docs.sh
	@sh tests/test_docs_broken.sh

test: test-docs-broken
.PHONY: test-docs-broken

test-help: tests/test_help.sh tests/sentence_check.awk src/ui_help.c
	@sh tests/test_help.sh

test: test-help
.PHONY: test-help

capture_record.o: src/capture_record.c src/capture_record.h src/packet_parse.h
capture_channel.o: src/capture_channel.c src/capture_channel.h src/capture_record.h src/packet_parse.h
capture_child.o: src/capture_child.c src/capture_child.h src/capture_channel.h src/capture_record.h src/capture_io.h src/packet_parse.h

# Privilege-separated capture: channel validation and a real capture process
# reading a generated capture file. Needs no root and no capture device.
tests/test_capture_channel: tests/test_capture_channel.c capture_record.o capture_channel.o capture_child.o capture_io.o packet_parse.o log.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_capture_channel.c capture_record.o capture_channel.o capture_child.o capture_io.o packet_parse.o log.o -lpcap -lutil

test-capture-channel: tests/test_capture_channel
	@./tests/test_capture_channel

CLEANFILES+= tests/test_capture_channel
test: test-capture-channel
.PHONY: test-capture-channel

test-capture-e2e: ${PROG} tests/test_capture_channel tests/test_capture_e2e.sh
	@sh tests/test_capture_e2e.sh ./${PROG} ./tests/test_capture_channel

test: test-capture-e2e
.PHONY: test-capture-e2e

asn_table.o: src/asn_table.c src/asn_table.h

# libFuzzer entry points (tests/fuzz). Linux CI builds them with libFuzzer
# and AddressSanitizer; here a deterministic driver runs the same entry
# points over generated seeds under UBSan trap mode.
FUZZ_TARGET_SOURCES= tests/fuzz/fuzz_targets.c tests/fuzz/driver.c tests/fuzz/compat.c src/packet_parse.c src/capture_record.c src/asn_table.c
# What each target links beyond the shared sources.
FUZZ_EXTRA_packet=
FUZZ_EXTRA_asn=
FUZZ_EXTRA_channel=
FUZZ_EXTRA_kinds= src/cloud_table.c src/filecheck.c
FUZZ_EXTRA_registry= src/registry_table.c src/filecheck.c
FUZZ_EXTRA_peeringdb= src/peeringdb.c src/filecheck.c
FUZZ_EXTRA_view= src/control_view.c src/cloud_table.c src/filecheck.c
FUZZ_EXTRA_conf= parse.c src/options.c src/filecheck.c src/log.c
FUZZ_EXTRA_dbproc= src/db_job.c
FUZZ_EXTRA_control= src/control.c src/log.c
FUZZ_EXTRA_history= src/history_query.c
FUZZ_EXTRA_mmdb= src/geoip.c src/filecheck.c
FUZZ_EXTRA_accounting= src/accounting.c src/seen_store.c src/packet_counters.c src/log.c
# Libraries and headers a target needs beyond those.
FUZZ_LIBS_history= -L/usr/local/lib -lsqlite3
FUZZ_LIBS_mmdb= -L/usr/local/lib -lmaxminddb
FUZZ_HEADERS_history= src/history_query.h src/historical_stats.h tests/history_v2_schema.h
FUZZ_HEADERS_mmdb= src/geoip.h src/country_code.h src/filecheck.h
FUZZ_HEADERS_accounting= src/accounting.h src/seen_store.h src/source_store.h src/analysis_types.h
FUZZ_TARGETS= packet asn channel kinds registry peeringdb view conf dbproc control history mmdb accounting
tests/fuzz_seeds: tests/fuzz/make_seeds.c tests/fuzz/mmdb_write.h tests/fuzz/compat.c src/packet_parse.c src/capture_record.c src/control_view.c src/cloud_table.c src/packet_parse.h src/capture_record.h src/control_view.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/fuzz/make_seeds.c tests/fuzz/compat.c src/packet_parse.c src/capture_record.c src/control_view.c src/cloud_table.c src/filecheck.c -lutil
.for target in ${FUZZ_TARGETS}
tests/fuzz_driver_${target}: ${FUZZ_TARGET_SOURCES} ${FUZZ_EXTRA_${target}} ${FUZZ_HEADERS_${target}} src/packet_parse.h src/capture_record.h src/asn_table.h
	${CC} ${CFLAGS} ${CPPFLAGS} ${FUZZ_CFLAGS} ${PARSE_INCLUDES} -Wno-implicit-int-conversion -DFUZZ_TARGET_${target:U} -o ${.TARGET} ${FUZZ_TARGET_SOURCES} ${FUZZ_EXTRA_${target}} ${FUZZ_LIBS_${target}} -lutil
.endfor
# The history seeds, through the same entry point, reach every query.
tests/test_history_seeds: tests/test_history_seeds.c tests/fuzz/fuzz_targets.c tests/fuzz/compat.c src/packet_parse.c src/capture_record.c src/asn_table.c ${FUZZ_EXTRA_history} ${FUZZ_HEADERS_history}
	${CC} ${CFLAGS} ${CPPFLAGS} ${FUZZ_CFLAGS} -Wno-implicit-int-conversion -DFUZZ_TARGET_HISTORY -o ${.TARGET} tests/test_history_seeds.c tests/fuzz/fuzz_targets.c tests/fuzz/compat.c src/packet_parse.c src/capture_record.c src/asn_table.c ${FUZZ_EXTRA_history} ${FUZZ_LIBS_history}
# The mmdb seeds are the databases they mean to be, to the installed library.
tests/test_mmdb_seeds: tests/test_mmdb_seeds.c tests/check.h ${FUZZ_EXTRA_mmdb} ${FUZZ_HEADERS_mmdb}
	${CC} ${CFLAGS} ${CPPFLAGS} ${FUZZ_CFLAGS} -o ${.TARGET} tests/test_mmdb_seeds.c ${FUZZ_EXTRA_mmdb} ${FUZZ_LIBS_mmdb}

test-fuzz-drivers: tests/fuzz_seeds tests/test_history_seeds tests/test_mmdb_seeds ${FUZZ_TARGETS:S/^/tests\/fuzz_driver_/}
	@seeds=$$(mktemp -d $${TMPDIR:-/tmp}/ntpgeo-fuzz-seeds.XXXXXXXX) && \
	./tests/fuzz_seeds "$$seeds" >/dev/null && \
	MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_driver_packet -runs 20000 "$$seeds"/packet/* && \
	MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_driver_asn -runs 5000 "$$seeds"/asn/* tests/fuzz/corpus/asn/* && \
	MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_driver_channel -runs 20000 "$$seeds"/channel/* && \
	MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_driver_kinds -runs 5000 "$$seeds"/kinds/* tests/fuzz/corpus/kinds/* && \
	MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_driver_registry -runs 5000 "$$seeds"/registry/* tests/fuzz/corpus/registry/* && \
	MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_driver_peeringdb -runs 5000 "$$seeds"/peeringdb/* tests/fuzz/corpus/peeringdb/* && \
	MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_driver_view -runs 5000 "$$seeds"/view/* && \
	MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_driver_conf -runs 3000 "$$seeds"/conf/* && \
	MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_driver_dbproc -runs 3000 "$$seeds"/dbproc/* tests/fuzz/corpus/dbproc/* && \
	MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_driver_control -runs 2000 "$$seeds"/control/* && \
	MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/test_history_seeds "$$seeds"/history/* && \
	MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_driver_history -runs 300 "$$seeds"/history/* && \
	MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/test_mmdb_seeds "$$seeds"/mmdb && \
	MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_driver_mmdb -runs 1000 "$$seeds"/mmdb/* && \
	MALLOC_OPTIONS=CFGJS timeout -s KILL 600 ./tests/fuzz_driver_accounting -runs 1000 "$$seeds"/accounting/* && \
	rm -rf "$$seeds"

CLEANFILES+= tests/fuzz_seeds tests/test_history_seeds tests/test_mmdb_seeds ${FUZZ_TARGETS:S/^/tests\/fuzz_driver_/}
test: test-fuzz-drivers
.PHONY: test-fuzz-drivers

# Fast feedback: build, guards and unit-level tests in well under a minute.
# The full suite takes about a minute with `make -j4 test` (it is parallel
# safe) and under three sequentially; validation adds golden replay and stress.
QUICK_TESTS= test-docs test-conf test-control test-control-e2e test-man test-ownership test-headers test-ui-contracts test-ui-pages test-ui-layout test-ui-page-link test-capture-channel test-packet-parse test-history-query test-history-status test-history-rank test-db-sql-context test-db-writer-sql test-analysis-runtime test-snapshot-store test-parser test-cli test-fish test-reports test-accounting test-poll-scheduler test-session-flush test-session-pump test-db-proc test-disk-trend test-source-store test-live-terminal test-sandbox test-capture-e2e
test-quick: ${PROG} ${QUICK_TESTS}
	@echo "quick tests passed"

# Latest GitHub Actions results (needs an authenticated gh).
ci-status:
	@sh tests/ci_status.sh

.PHONY: test-quick ci-status

test-ownership: ${PROG} tests/test_ownership.sh
	@sh tests/test_ownership.sh

test: test-ownership
.PHONY: test-ownership

tests/test_db_sql_context: tests/test_db_sql_context.c db_sql_context.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_db_sql_context.c db_sql_context.o ${LDADD}

test-db-sql-context: tests/test_db_sql_context
	@./tests/test_db_sql_context

tests/test_snapshot_store: tests/test_snapshot_store.c snapshot_store.o src/analysis_snapshot.h src/analysis_types.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_snapshot_store.c snapshot_store.o

test-snapshot-store: tests/test_snapshot_store
	@./tests/test_snapshot_store

${UI_OBJECTS}: ${UI_HEADERS}
tests/test_ui_layout tests/test_health_layout tests/bench_ui tests/test_ui_pages: ${UI_OBJECTS} ${UI_HEADERS} tests/ui_test_fixture.h

tests/test_ui_pages: tests/test_ui_pages.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_ui_pages.c ${UI_OBJECTS}
tests/test_ui_sort: tests/test_ui_sort.c ${UI_OBJECTS} ${UI_HEADERS}
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_ui_sort.c ${UI_OBJECTS}

tests/test_ui_io: tests/test_ui_io.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_ui_io.c tests/coordinator.o ${APPLICATION_OBJECTS} ${LDADD} -Wl,--wrap=write -Wl,--wrap=poll

tests/test_ui_acquisition: tests/test_ui_acquisition.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_ui_acquisition.c tests/coordinator.o ${APPLICATION_OBJECTS} ${LDADD} -Wl,--wrap=write -Wl,--wrap=ioctl -Wl,--wrap=isatty

# The live terminal on its own; terminal system calls are wrapped at link time.
LIVE_TERMINAL_WRAPS= -Wl,--wrap=read -Wl,--wrap=write -Wl,--wrap=fcntl -Wl,--wrap=tcgetattr -Wl,--wrap=tcsetattr
tests/test_live_terminal: tests/test_live_terminal.c live_terminal.o src/live_terminal.h ui_output.o diagnostics.o ${UI_OBJECTS}
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_live_terminal.c live_terminal.o ui_output.o diagnostics.o ${UI_OBJECTS} ${LIVE_TERMINAL_WRAPS}

test-live-terminal: tests/test_live_terminal
	@./tests/test_live_terminal

CLEANFILES+= tests/test_live_terminal
test: test-live-terminal
.PHONY: test-live-terminal

test-ui-integration: tests/test_ui_io tests/test_ui_acquisition
	@./tests/test_ui_io
	@./tests/test_ui_acquisition

CLEANFILES+= tests/test_ui_io tests/test_ui_acquisition
test: test-ui-integration
.PHONY: test-ui-integration

tests/test_ui_alloc: tests/test_ui_alloc.c ${UI_OBJECTS} ${UI_HEADERS}
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_ui_alloc.c ${UI_OBJECTS} -Wl,--wrap=malloc -Wl,--wrap=realloc -Wl,--wrap=reallocarray -Wl,--wrap=free

tests/ui_byte_compare: tests/ui_byte_compare.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/ui_byte_compare.c

test-ui-contracts: tests/test_ui_alloc ${UI_OBJECTS} tests/test_ui_dependencies.sh
	@./tests/test_ui_alloc
	@sh tests/test_ui_dependencies.sh

CLEANFILES+= tests/test_ui_alloc tests/ui_byte_compare
test: test-ui-contracts
.PHONY: test-ui-contracts

UI_PAGE_SHARED_OBJECTS= ui_render.o ui_context.o ui_sort.o ui_frame.o ui_help.o peeringdb.o cloud_table.o filecheck.o
UI_PAGE_LINK_TESTS= tests/test_ui_link_country tests/test_ui_link_networks tests/test_ui_link_sources tests/test_ui_link_protocol tests/test_ui_link_health tests/test_ui_link_kinds
${UI_PAGE_LINK_TESTS}: tests/test_ui_page_link.c ${UI_PAGE_SHARED_OBJECTS} ${UI_HEADERS}
.for page in country networks sources protocol health kinds
tests/test_ui_link_${page}: ui_page_${page}.o
	${CC} ${CFLAGS} ${CPPFLAGS} -DUI_PAGE_RENDER=ui_page_${page}_render -o ${.TARGET} tests/test_ui_page_link.c ui_page_${page}.o ${UI_PAGE_SHARED_OBJECTS}
.endfor

test-ui-page-link: ${UI_PAGE_LINK_TESTS}
.for t in ${UI_PAGE_LINK_TESTS}
	@./${t}
.endfor

CLEANFILES+= ${UI_PAGE_LINK_TESTS}
test: test-ui-page-link
.PHONY: test-ui-page-link

test-ui-pages: tests/test_ui_pages
	@./tests/test_ui_pages
test-ui-sort: tests/test_ui_sort
	@./tests/test_ui_sort
test: test-ui-sort
.PHONY: test-ui-sort

tests/test_db_writer_context: tests/test_db_writer_context.c db_writer.o src/db_writer.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_db_writer_context.c db_writer.o

test-db-writer-context: tests/test_db_writer_context
	@./tests/test_db_writer_context

tests/test_source_capacity: tests/test_source_capacity.c src/source_capacity.h
	${CC} ${CFLAGS} -o ${.TARGET} tests/test_source_capacity.c

test-source-capacity: tests/test_source_capacity
	@./tests/test_source_capacity

tests/test_source_history: tests/test_source_history.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_source_history.c tests/coordinator.o ${APPLICATION_OBJECTS} ${LDADD}

test-source-history: tests/test_source_history
	@./tests/test_source_history

# These tests give the source store fault-injecting or counting allocators,
# which must reach the store inside accounting: they link their own build of it.
GROWTH_STORE_FAULTS= -DSOURCE_STORE_CALLOC=growth_calloc -DSOURCE_STORE_MMAP=growth_mmap -DSOURCE_STORE_MUNMAP=growth_munmap
REPLAY_STORE_FAULTS= -DSOURCE_STORE_MUNMAP=replay_unmap
tests/accounting_growth.o: src/accounting.c src/accounting.h tests/source_store_faults.h
	${CC} ${CFLAGS} ${CPPFLAGS} ${GROWTH_STORE_FAULTS} -include tests/source_store_faults.h -c -o ${.TARGET} src/accounting.c
tests/accounting_replay.o: src/accounting.c src/accounting.h tests/source_store_faults.h
	${CC} ${CFLAGS} ${CPPFLAGS} ${REPLAY_STORE_FAULTS} -include tests/source_store_faults.h -c -o ${.TARGET} src/accounting.c
APPLICATION_TEST_OBJECTS= tests/accounting_growth.o tests/accounting_replay.o tests/coordinator.o
CLEANFILES+= tests/accounting_growth.o tests/accounting_replay.o

tests/test_source_growth: tests/test_source_growth.c tests/accounting_growth.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_source_growth.c tests/coordinator.o tests/accounting_growth.o ${APPLICATION_OBJECTS:Naccounting.o} ${LDADD}

test-source-growth: tests/test_source_growth
	@./tests/test_source_growth

tests/bench_replay: tests/bench_replay.c tests/accounting_replay.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/bench_replay.c tests/coordinator.o tests/accounting_replay.o ${APPLICATION_OBJECTS:Naccounting.o} ${LDADD} ${GEOIP_WRAPS}

test-replay: tests/bench_replay
	@./tests/bench_replay --self-test

bench-replay: tests/bench_replay
	@./tests/bench_replay

test-stress-validation:
	@sh tests/test_stress_validation.sh
	@sh tests/test_stress_runner.sh

test-lifecycle: tests/test_snapshot_store tests/test_ui_pages tests/test_ui_output tests/test_db_writer_context
	@sh tests/test_lifecycle.sh

test-headers:
	@CC="${CC}" CPPFLAGS="${CPPFLAGS}" CFLAGS="${CFLAGS}" sh tests/test_headers.sh ${STANDALONE_HEADERS}

test-dependencies:
	@sh tests/test_build_dependencies.sh

test-stress: test-stress-validation test-lifecycle tests/bench_replay tests/test_source_growth ${PROG}
	@sh tests/test_stress.sh
	@sh tests/test_flood.sh ./${PROG}

tests/test_sandbox: tests/test_sandbox.c sandbox.o src/sandbox.h database.o db_sql_context.o src/database.h log.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_sandbox.c sandbox.o database.o db_sql_context.o log.o -L/usr/local/lib -lsqlite3

test-sandbox: tests/test_sandbox
	@./tests/test_sandbox

# The report commands without the coordinator.
tests/test_reports: tests/test_reports.c tests/check.h reports.o sandbox.o history_query.o database.o db_sql_context.o cloud_table.o registry_table.o geoip.o peeringdb.o src/reports.h log.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_reports.c reports.o sandbox.o history_query.o database.o db_sql_context.o cloud_table.o registry_table.o geoip.o peeringdb.o filecheck.o log.o -L/usr/local/lib -lsqlite3 -lmaxminddb

test-reports: tests/test_reports
	@./tests/test_reports

# Live accounting on its own, with fake hooks.
tests/seen_store_alloc.o: src/seen_store.c src/seen_store.h src/source_store.h
	${CC} ${CFLAGS} ${CPPFLAGS} -DSEEN_STORE_TEST_CALLOC -c src/seen_store.c -o ${.TARGET}
tests/test_accounting: tests/test_accounting.c accounting.o tests/seen_store_alloc.o packet_counters.o src/accounting.h log.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_accounting.c accounting.o tests/seen_store_alloc.o packet_counters.o log.o

test-accounting: tests/test_accounting
	@./tests/test_accounting

# The poll scheduler on its own, fed by accounting through the poll hook.
tests/test_poll_scheduler: tests/test_poll_scheduler.c poll_scheduler.o accounting.o seen_store.o packet_counters.o src/poll_scheduler.h src/accounting.h log.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_poll_scheduler.c poll_scheduler.o accounting.o seen_store.o packet_counters.o log.o

test-poll-scheduler: tests/test_poll_scheduler
	@./tests/test_poll_scheduler

# Session history and persistence on their own, with a real database and writer.
SESSION_FLUSH_OBJECTS= session_flush.o accounting.o seen_store.o poll_scheduler.o packet_counters.o database.o db_writer.o db_writer_sql.o db_sql_context.o history_query.o diagnostics.o log.o db_proc.o db_job.o sandbox.o
tests/test_session_flush: tests/test_session_flush.c ${SESSION_FLUSH_OBJECTS} src/session_flush.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_session_flush.c ${SESSION_FLUSH_OBJECTS} -L/usr/local/lib -lsqlite3 -lutil -Wl,--wrap=calloc

test-session-flush: tests/test_session_flush
	@./tests/test_session_flush

tests/test_session_pump: tests/test_session_pump.c ${SESSION_FLUSH_OBJECTS} src/session_flush.h src/db_proc.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_session_pump.c ${SESSION_FLUSH_OBJECTS} -L/usr/local/lib -lsqlite3 -lutil

test-session-pump: tests/test_session_pump
	@./tests/test_session_pump

CLEANFILES+= tests/test_session_flush tests/test_session_pump
test: test-session-flush test-session-pump
.PHONY: test-session-flush test-session-pump

# The database writer process on its own, with a scratch database.
DB_PROC_OBJECTS= db_proc.o db_job.o database.o db_writer_sql.o db_sql_context.o sandbox.o log.o
tests/test_db_proc: tests/test_db_proc.c ${DB_PROC_OBJECTS} src/db_proc.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_db_proc.c ${DB_PROC_OBJECTS} -L/usr/local/lib -lsqlite3 -lutil

test-db-proc: tests/test_db_proc
	@./tests/test_db_proc

CLEANFILES+= tests/test_db_proc
test: test-db-proc
.PHONY: test-db-proc

# Free-space trend and the time until the disk is full.
tests/test_disk_trend: tests/test_disk_trend.c src/disk_trend.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_disk_trend.c

test-disk-trend: tests/test_disk_trend
	@./tests/test_disk_trend

CLEANFILES+= tests/test_disk_trend
test: test-disk-trend
.PHONY: test-disk-trend

# The configuration file parser.
tests/test_conf: tests/test_conf.c options.o parse.o filecheck.o log.o src/options.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_conf.c options.o parse.o filecheck.o log.o

test-conf: tests/test_conf
	@./tests/test_conf

CLEANFILES+= tests/test_conf
test: test-conf
.PHONY: test-conf

# The control socket's server side, against clients in the same process.
tests/test_control: tests/test_control.c control.o log.o src/control.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_control.c control.o log.o -lutil

test-control: tests/test_control
	@./tests/test_control

# A stand-in capture for ntpgeoctl live: the control socket with a 3-second
# idle limit, serving views of many networks.
tests/control_standin: tests/control_standin.c src/control.c src/control.h control_view.o cloud_table.o filecheck.o log.o
	${CC} ${CFLAGS} ${CPPFLAGS} -DCONTROL_IDLE_NS=3000000000ULL -o ${.TARGET} tests/control_standin.c src/control.c control_view.o cloud_table.o filecheck.o log.o -lutil

# ntpgeoctl against a running capture, and the configuration file in use.
test-control-e2e: ${PROG} tests/test_capture_channel tests/control_standin
	@sh tests/test_control.sh ./${PROG}

CLEANFILES+= tests/test_control tests/control_standin
test: test-control test-control-e2e
.PHONY: test-control test-control-e2e

# The live display's view as sent to ntpgeoctl live.
tests/test_control_view: tests/test_control_view.c control_view.o src/control_view.h cloud_table.o filecheck.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_control_view.c control_view.o cloud_table.o filecheck.o

test-control-view: tests/test_control_view
	@./tests/test_control_view

CLEANFILES+= tests/test_control_view
test: test-control-view
.PHONY: test-control-view

# Distinct-address estimates while tracking is off.
tests/test_hll: tests/test_hll.c src/hll.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_hll.c

test-hll: tests/test_hll
	@./tests/test_hll

CLEANFILES+= tests/test_hll
test: test-hll
.PHONY: test-hll

# The address store against a simple model, with removed records poisoned.
tests/test_source_store: tests/test_source_store.c src/source_store.h
	${CC} ${CFLAGS} ${CPPFLAGS} -DSOURCE_STORE_POISON -o ${.TARGET} tests/test_source_store.c

test-source-store: tests/test_source_store
	@./tests/test_source_store

CLEANFILES+= tests/test_source_store
test: test-source-store
.PHONY: test-source-store

CLEANFILES+= tests/test_poll_scheduler
test: test-poll-scheduler
.PHONY: test-poll-scheduler

CLEANFILES+= tests/test_accounting
test: test-accounting
.PHONY: test-accounting

CLEANFILES+= tests/test_reports
test: test-reports
.PHONY: test-reports

test-cli: ${PROG} README.md CHANGELOG.md tests/test_characterization tests/sentence_check.awk
	@sh tests/test_cli.sh ./${PROG} ./tests/test_characterization

# The man page lints clean and matches options, commands, keys and defaults.
test-man: ${PROG} ${MAN} tests/test_characterization tests/test_man.sh \
    tests/sentence_check.awk tests/man_prose.awk tests/diagnostics.list
	@sh tests/test_man.sh ./${PROG} ./tests/test_characterization
test: test-man
.PHONY: test-man

# The fish completions have every command, option and value of the usage,
# and complete as expected where fish is installed.
test-fish: ${PROG} ntpgeo.fish ntpgeoctl.fish tests/test_fish.sh
	@sh tests/test_fish.sh ./${PROG}
test: test-fish
.PHONY: test-fish

# The README's pictures of the six pages are generated from the UI fixture.
readme-screen: tests/bench_ui tests/readme_screen.sh tests/screen_svg.awk
	@sh tests/readme_screen.sh ./tests/bench_ui update
test-readme: tests/bench_ui tests/readme_screen.sh tests/screen_svg.awk README.md
	@sh tests/readme_screen.sh ./tests/bench_ui check
test: test-readme
test-ui-scroll: tests/bench_ui tests/test_ui_scroll.sh
	@sh tests/test_ui_scroll.sh ./tests/bench_ui
test: test-ui-scroll
.PHONY: readme-screen test-readme test-ui-scroll

test: ${PROG} test-cli test-headers test-dependencies test-stress-validation test-lifecycle test-source-capacity test-ui-output test-ui-output-pty test-diagnostics test-capture-io test-db-writer-context test-history-query test-history-status test-history-rank test-db-sql-context test-snapshot-store test-ui-pages test-ui-format test-ui-layout test-ui-bench test-schedule test-health test-parser test-stats test-polling test-versions test-model test-history test-shutdown test-shutdown-report test-source-history test-source-growth test-replay test-sandbox

.PHONY: test-cli test-headers test-dependencies test-stress-validation test-lifecycle test-stress test-shutdown test-shutdown-report test-ui-output test-ui-output-pty test-diagnostics test-capture-io test-db-writer-context test-history-query test-history-status test-history-rank test-db-sql-context test-snapshot-store test-ui-pages test-source-capacity

.if defined(NTPGEO_CHARACTERIZATION_GOLDEN) && !empty(NTPGEO_CHARACTERIZATION_GOLDEN)
test: test-characterization
.endif


ui_render.o ui_page_country.o ui_page_sources.o ui_page_networks.o ui_page_protocol.o ui_page_health.o ui_page_kinds.o: src/ui_render.h src/ui_row.h src/ui_format.h src/ui_presentation.h src/ui_catalog.h src/association_model.h


.include <bsd.prog.mk>
