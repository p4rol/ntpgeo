PROG=		ntpgeo
SRCS=		ntpgeo.c

CFLAGS+=	-Wall -Wextra -O2
CFLAGS+=	-Wshadow -Wconversion -Wpointer-arith -Wstrict-prototypes
CFLAGS+=	-I/usr/local/include
CFLAGS+=	-pthread

LDADD+=		-L/usr/local/lib -lpcap -lmaxminddb -lsqlite3 -lcurl -lz -pthread

MAN=		ntpgeo.1

ntpgeo.o: capture_schedule.h observability_stats.h polling_stats.h association_model.h historical_stats.h source_store.h source_persist.h source_capacity.h analysis_snapshot.h shutdown_report.h ui_format.h ui_presentation.h ui_catalog.h ui_page1.h ui_page2.h ui_page3.h ui_page4.h ui_page5.h

tests/test_health_layout tests/test_parser tests/test_stats tests/test_polling tests/test_versions tests/test_history tests/test_source_history: source_store.h
tests/test_health_layout tests/test_parser tests/test_stats tests/test_polling tests/test_versions tests/test_history tests/test_source_history tests/test_source_growth tests/bench_replay tests/test_sandbox: ui_format.h ui_presentation.h ui_catalog.h ui_page1.h ui_page2.h ui_page3.h ui_page4.h ui_page5.h

CLEANFILES+=	tests/test_capture_schedule tests/test_health_layout tests/test_parser tests/test_observability tests/test_stats
CLEANFILES+=	tests/test_polling
CLEANFILES+=	tests/test_versions
CLEANFILES+=	tests/test_model
CLEANFILES+=	tests/test_history
CLEANFILES+=	tests/test_source_history
CLEANFILES+=	tests/test_source_growth
CLEANFILES+=	tests/bench_replay
CLEANFILES+=	tests/test_sandbox
CLEANFILES+=	tests/test_ui_format
CLEANFILES+=	tests/test_ui_layout
CLEANFILES+=	tests/bench_ui

tests/test_ui_layout: tests/test_ui_layout.c ntpgeo.c capture_schedule.h observability_stats.h polling_stats.h association_model.h historical_stats.h source_store.h ui_format.h ui_presentation.h ui_catalog.h ui_page1.h ui_page2.h ui_page3.h ui_page4.h ui_page5.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_ui_layout.c ${LDADD}

test-ui-layout: tests/test_ui_layout
	@./tests/test_ui_layout

tests/test_ui_format: tests/test_ui_format.c ui_format.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_ui_format.c

test-ui-format: tests/test_ui_format
	@./tests/test_ui_format

tests/bench_ui: tests/bench_ui.c ntpgeo.c capture_schedule.h observability_stats.h polling_stats.h association_model.h historical_stats.h source_store.h ui_format.h ui_presentation.h ui_catalog.h ui_page1.h ui_page2.h ui_page3.h ui_page4.h ui_page5.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/bench_ui.c ${LDADD}

test-ui-bench: tests/bench_ui
	@./tests/bench_ui --self-test

bench-ui: tests/bench_ui
	@./tests/bench_ui

tests/test_capture_schedule: tests/test_capture_schedule.c capture_schedule.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_capture_schedule.c

test-schedule: tests/test_capture_schedule
	@./tests/test_capture_schedule

tests/test_health_layout: tests/test_health_layout.c ntpgeo.c capture_schedule.h observability_stats.h polling_stats.h association_model.h historical_stats.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_health_layout.c ${LDADD}

test-health: tests/test_health_layout
	@./tests/test_health_layout

tests/test_parser: tests/test_parser.c ntpgeo.c capture_schedule.h observability_stats.h polling_stats.h association_model.h historical_stats.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_parser.c ${LDADD}

test-parser: tests/test_parser
	@./tests/test_parser

tests/test_observability: tests/test_observability.c observability_stats.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_observability.c

tests/test_stats: tests/test_stats.c ntpgeo.c capture_schedule.h observability_stats.h polling_stats.h association_model.h historical_stats.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_stats.c ${LDADD}

test-stats: tests/test_observability tests/test_stats
	@./tests/test_observability
	@./tests/test_stats

tests/test_polling: tests/test_polling.c ntpgeo.c capture_schedule.h observability_stats.h polling_stats.h association_model.h historical_stats.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_polling.c ${LDADD}

test-polling: tests/test_polling
	@./tests/test_polling

tests/test_versions: tests/test_versions.c ntpgeo.c capture_schedule.h observability_stats.h polling_stats.h association_model.h historical_stats.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_versions.c ${LDADD}

test-versions: tests/test_versions
	@./tests/test_versions

tests/test_model: tests/test_model.c association_model.h polling_stats.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_model.c

test-model: tests/test_model tests/test_polling
	@./tests/test_model
	@./tests/test_polling --model

tests/test_history: tests/test_history.c ntpgeo.c capture_schedule.h observability_stats.h polling_stats.h association_model.h historical_stats.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_history.c ${LDADD}

test-history: tests/test_history
	@./tests/test_history

tests/test_source_history: tests/test_source_history.c ntpgeo.c capture_schedule.h observability_stats.h polling_stats.h association_model.h historical_stats.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_source_history.c ${LDADD}

test-source-history: tests/test_source_history
	@./tests/test_source_history

tests/test_source_growth: tests/test_source_growth.c ntpgeo.c capture_schedule.h observability_stats.h polling_stats.h association_model.h historical_stats.h source_store.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_source_growth.c ${LDADD}

test-source-growth: tests/test_source_growth
	@./tests/test_source_growth

tests/bench_replay: tests/bench_replay.c ntpgeo.c capture_schedule.h observability_stats.h polling_stats.h association_model.h historical_stats.h source_store.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/bench_replay.c ${LDADD}

test-replay: tests/bench_replay
	@./tests/bench_replay --self-test

bench-replay: tests/bench_replay
	@./tests/bench_replay

test-stress: tests/bench_replay tests/test_source_growth
	@./tests/test_source_growth
	@./tests/bench_replay

tests/test_sandbox: tests/test_sandbox.c ntpgeo.c capture_schedule.h observability_stats.h polling_stats.h association_model.h historical_stats.h source_store.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_sandbox.c ${LDADD}

test-sandbox: tests/test_sandbox
	@./tests/test_sandbox

test: ${PROG} test-ui-format test-ui-layout test-ui-bench test-schedule test-health test-parser test-stats test-polling test-versions test-model test-history test-source-history test-source-growth test-replay test-sandbox
	@sh tests/test_cli.sh ./${PROG}

.include <bsd.prog.mk>
