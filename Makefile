PROG=		ntpgeo
SRCS=		ntpgeo.c capture_io.c shutdown_report.c ui_output.c diagnostics.c db_writer.c db_sql_context.c db_writer_sql.c history_query.c snapshot_store.c analysis_service.c analysis_worker.c ui_page_dispatch.c ui_page_traffic.c ui_page_networks.c ui_page_protocol.c ui_page_health.c ui_page_population.c ui_context.c ui_frame.c ui_help.c

CFLAGS+=	-Wall -Wextra -O2
CFLAGS+=	-Wshadow -Wconversion -Wpointer-arith -Wstrict-prototypes
CFLAGS+=	-I/usr/local/include
CFLAGS+=	-pthread

LDADD+=		-L/usr/local/lib -lpcap -lmaxminddb -lsqlite3 -lcurl -lz -pthread

MAN=		ntpgeo.1

APPLICATION_HEADERS= capture_schedule.h capture_io.h db_writer.h db_value_types.h db_sql_context.h db_writer_sql.h history_query.h observability_stats.h polling_stats.h association_model.h historical_stats.h source_store.h source_persist.h source_capacity.h analysis_types.h analysis_snapshot.h snapshot_store.h analysis_service.h analysis_worker.h ui_view_input.h shutdown_result.h shutdown_report.h ui_output.h diagnostics.h ui_context.h ui_frame.h ui_help.h ui_format.h ui_presentation.h ui_catalog.h ui_page1.h ui_page2.h ui_page3.h ui_page4.h ui_page5.h
APPLICATION_OBJECTS= capture_io.o shutdown_report.o ui_output.o diagnostics.o db_writer.o db_sql_context.o db_writer_sql.o history_query.o snapshot_store.o analysis_service.o analysis_worker.o ui_page_dispatch.o ui_page_traffic.o ui_page_networks.o ui_page_protocol.o ui_page_health.o ui_page_population.o ui_context.o ui_frame.o ui_help.o
APPLICATION_TESTS= tests/test_ui_layout tests/bench_ui tests/test_health_layout tests/test_parser tests/test_stats tests/test_polling tests/test_versions tests/test_history tests/test_source_history tests/test_source_growth tests/bench_replay tests/test_sandbox tests/test_shutdown
STANDALONE_HEADERS= capture_schedule.h observability_stats.h polling_stats.h association_model.h historical_stats.h source_capacity.h analysis_types.h analysis_snapshot.h snapshot_store.h analysis_service.h analysis_worker.h db_writer_sql.h ui_view_input.h shutdown_result.h shutdown_report.h history_query.h ui_format.h ui_presentation.h ui_catalog.h

ntpgeo.o ${APPLICATION_TESTS}: ${APPLICATION_HEADERS}
${APPLICATION_TESTS}: ntpgeo.c ${APPLICATION_OBJECTS}
shutdown_report.o: shutdown_report.h shutdown_result.h
ui_output.o: ui_output.h
diagnostics.o: diagnostics.h
capture_io.o: capture_io.h
db_writer.o: db_writer.h historical_stats.h
db_sql_context.o: db_sql_context.h
db_writer_sql.o: db_writer_sql.c db_writer_sql.h db_sql_context.h
history_query.o: history_query.h historical_stats.h polling_stats.h db_value_types.h
snapshot_store.o: snapshot_store.c snapshot_store.h analysis_snapshot.h analysis_types.h db_value_types.h
analysis_service.o: analysis_service.c analysis_service.h
analysis_worker.o: analysis_worker.c analysis_worker.h analysis_service.h
ui_page_dispatch.o: ui_page_dispatch.c ui_view_input.h
ui_page_traffic.o ui_page_networks.o ui_page_protocol.o ui_page_health.o ui_page_population.o: ui_view_input.h ui_context.h ui_frame.h analysis_snapshot.h
ui_context.o: ui_context.h
ui_frame.o: ui_frame.h
ui_help.o: ui_help.h ui_frame.h

CLEANFILES+=	tests/test_capture_schedule tests/test_health_layout tests/test_parser tests/test_observability tests/test_stats
CLEANFILES+=	tests/test_polling
CLEANFILES+=	tests/test_versions
CLEANFILES+=	tests/test_model
CLEANFILES+=	tests/test_history
CLEANFILES+=	tests/test_shutdown
CLEANFILES+=	tests/test_shutdown_report
CLEANFILES+=	tests/test_ui_output
CLEANFILES+=	tests/test_ui_output_pty
CLEANFILES+=	tests/test_diagnostics
CLEANFILES+=	tests/test_capture_io
CLEANFILES+=	tests/test_history_query
CLEANFILES+=	tests/test_history_status
CLEANFILES+=	tests/test_history_stats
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
CLEANFILES+=	tests/test_analysis_service
CLEANFILES+=	tests/test_ui_pages

tests/test_ui_layout: tests/test_ui_layout.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_ui_layout.c ${APPLICATION_OBJECTS} ${LDADD}

test-ui-layout: tests/test_ui_layout
	@./tests/test_ui_layout

tests/test_ui_format: tests/test_ui_format.c ui_format.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_ui_format.c

test-ui-format: tests/test_ui_format
	@./tests/test_ui_format

tests/bench_ui: tests/bench_ui.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/bench_ui.c ${APPLICATION_OBJECTS} ${LDADD}

test-ui-bench: tests/bench_ui
	@./tests/bench_ui --self-test

bench-ui: tests/bench_ui
	@./tests/bench_ui

tests/test_capture_schedule: tests/test_capture_schedule.c capture_schedule.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_capture_schedule.c

test-schedule: tests/test_capture_schedule
	@./tests/test_capture_schedule

tests/test_health_layout: tests/test_health_layout.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_health_layout.c ${APPLICATION_OBJECTS} ${LDADD}

test-health: tests/test_health_layout
	@./tests/test_health_layout

tests/test_parser: tests/test_parser.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_parser.c ${APPLICATION_OBJECTS} ${LDADD}

test-parser: tests/test_parser
	@./tests/test_parser

tests/test_observability: tests/test_observability.c observability_stats.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_observability.c

tests/test_stats: tests/test_stats.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_stats.c ${APPLICATION_OBJECTS} ${LDADD}

test-stats: tests/test_observability tests/test_stats
	@./tests/test_observability
	@./tests/test_stats

tests/test_polling: tests/test_polling.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_polling.c ${APPLICATION_OBJECTS} ${LDADD}

test-polling: tests/test_polling
	@./tests/test_polling

tests/test_versions: tests/test_versions.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_versions.c ${APPLICATION_OBJECTS} ${LDADD}

test-versions: tests/test_versions
	@./tests/test_versions

tests/test_model: tests/test_model.c association_model.h polling_stats.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_model.c

test-model: tests/test_model tests/test_polling
	@./tests/test_model
	@./tests/test_polling --model

tests/test_history: tests/test_history.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_history.c ${APPLICATION_OBJECTS} ${LDADD}

test-history: tests/test_history
	@./tests/test_history

tests/test_shutdown: tests/test_shutdown.c
	${CC} ${CFLAGS} -o ${.TARGET} tests/test_shutdown.c ${APPLICATION_OBJECTS} ${LDADD}

test-shutdown: tests/test_shutdown
	@./tests/test_shutdown

tests/test_shutdown_report: tests/test_shutdown_report.c shutdown_report.h shutdown_result.h shutdown_report.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_shutdown_report.c shutdown_report.o -lutil

test-shutdown-report: tests/test_shutdown_report
	@./tests/test_shutdown_report

tests/test_ui_output: tests/test_ui_output.c ui_output.h ui_output.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_ui_output.c ui_output.o

test-ui-output: tests/test_ui_output
	@./tests/test_ui_output

tests/test_ui_output_pty: tests/test_ui_output_pty.c ui_output.o ui_output.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_ui_output_pty.c ui_output.o -lutil

test-ui-output-pty: tests/test_ui_output_pty
	@./tests/test_ui_output_pty

tests/test_diagnostics: tests/test_diagnostics.c diagnostics.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_diagnostics.c diagnostics.o -pthread

test-diagnostics: tests/test_diagnostics
	@./tests/test_diagnostics

tests/test_capture_io: tests/test_capture_io.c capture_io.o capture_io.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_capture_io.c capture_io.o -lpcap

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

tests/test_history_stats: tests/test_history_stats.c history_query.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_history_stats.c history_query.o ${LDADD}

test-history-stats: tests/test_history_stats
	@./tests/test_history_stats

tests/test_history_rank: tests/test_history_rank.c history_query.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_history_rank.c history_query.o ${LDADD}

test-history-rank: tests/test_history_rank
	@./tests/test_history_rank

tests/test_db_sql_context: tests/test_db_sql_context.c db_sql_context.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_db_sql_context.c db_sql_context.o ${LDADD}

test-db-sql-context: tests/test_db_sql_context
	@./tests/test_db_sql_context

tests/test_snapshot_store: tests/test_snapshot_store.c snapshot_store.o analysis_snapshot.h analysis_types.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_snapshot_store.c snapshot_store.o -pthread

test-snapshot-store: tests/test_snapshot_store
	@./tests/test_snapshot_store

tests/test_analysis_service: tests/test_analysis_service.c analysis_service.o analysis_worker.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_analysis_service.c analysis_service.o analysis_worker.o -pthread

test-analysis-service: tests/test_analysis_service
	@./tests/test_analysis_service

tests/test_ui_pages: tests/test_ui_pages.c ui_view_input.h ui_context.h ui_frame.h ui_page_dispatch.o ui_page_traffic.o ui_page_networks.o ui_page_protocol.o ui_page_health.o ui_page_population.o
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_ui_pages.c ui_frame.o ui_page_dispatch.o ui_page_traffic.o ui_page_networks.o ui_page_protocol.o ui_page_health.o ui_page_population.o

test-ui-pages: tests/test_ui_pages
	@./tests/test_ui_pages

tests/test_db_writer_context: tests/test_db_writer_context.c db_writer.o db_writer.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_db_writer_context.c db_writer.o -pthread

test-db-writer-context: tests/test_db_writer_context
	@./tests/test_db_writer_context

tests/test_source_capacity: tests/test_source_capacity.c source_capacity.h
	${CC} ${CFLAGS} -o ${.TARGET} tests/test_source_capacity.c

test-source-capacity: tests/test_source_capacity
	@./tests/test_source_capacity

tests/test_source_history: tests/test_source_history.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_source_history.c ${APPLICATION_OBJECTS} ${LDADD}

test-source-history: tests/test_source_history
	@./tests/test_source_history

tests/test_source_growth: tests/test_source_growth.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_source_growth.c ${APPLICATION_OBJECTS} ${LDADD}

test-source-growth: tests/test_source_growth
	@./tests/test_source_growth

tests/bench_replay: tests/bench_replay.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/bench_replay.c ${APPLICATION_OBJECTS} ${LDADD}

test-replay: tests/bench_replay
	@./tests/bench_replay --self-test

bench-replay: tests/bench_replay
	@./tests/bench_replay

test-stress-validation:
	@sh tests/test_stress_validation.sh
	@sh tests/test_stress_runner.sh

test-lifecycle: tests/test_analysis_service tests/test_snapshot_store tests/test_ui_pages tests/test_ui_output tests/test_db_writer_context
	@sh tests/test_lifecycle.sh

test-headers:
	@CC="${CC}" CPPFLAGS="${CPPFLAGS}" CFLAGS="${CFLAGS}" sh tests/test_headers.sh ${STANDALONE_HEADERS}

test-dependencies:
	@sh tests/test_build_dependencies.sh

test-stress: test-stress-validation test-lifecycle tests/bench_replay tests/test_source_growth
	@sh tests/test_stress.sh

tests/test_sandbox: tests/test_sandbox.c
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_sandbox.c ${APPLICATION_OBJECTS} ${LDADD}

test-sandbox: tests/test_sandbox
	@./tests/test_sandbox

test-cli: ${PROG} README.md
	@sh tests/test_cli.sh ./${PROG}

test: ${PROG} test-cli test-headers test-dependencies test-stress-validation test-lifecycle test-source-capacity test-ui-output test-ui-output-pty test-diagnostics test-capture-io test-db-writer-context test-history-query test-history-status test-history-stats test-history-rank test-db-sql-context test-snapshot-store test-analysis-service test-ui-pages test-ui-format test-ui-layout test-ui-bench test-schedule test-health test-parser test-stats test-polling test-versions test-model test-history test-shutdown test-shutdown-report test-source-history test-source-growth test-replay test-sandbox

.PHONY: test-cli test-headers test-dependencies test-stress-validation test-lifecycle test-stress test-shutdown test-shutdown-report test-ui-output test-ui-output-pty test-diagnostics test-capture-io test-db-writer-context test-history-query test-history-status test-history-stats test-history-rank test-db-sql-context test-snapshot-store test-analysis-service test-ui-pages test-source-capacity

.include <bsd.prog.mk>
