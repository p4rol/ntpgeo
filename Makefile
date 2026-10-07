PROG=		ntpgeo
SRCS=		ntpgeo.c

CFLAGS+=	-Wall -Wextra -O2
CFLAGS+=	-Wshadow -Wconversion -Wpointer-arith -Wstrict-prototypes
CFLAGS+=	-I/usr/local/include
CFLAGS+=	-pthread

LDADD+=		-L/usr/local/lib -lpcap -lmaxminddb -lsqlite3 -lcurl -lz -pthread

MAN=		ntpgeo.1

ntpgeo.o: capture_schedule.h

CLEANFILES+=	tests/test_capture_schedule tests/test_health_layout

tests/test_capture_schedule: tests/test_capture_schedule.c capture_schedule.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_capture_schedule.c

test-schedule: tests/test_capture_schedule
	@./tests/test_capture_schedule

tests/test_health_layout: tests/test_health_layout.c ntpgeo.c capture_schedule.h
	${CC} ${CFLAGS} ${CPPFLAGS} -o ${.TARGET} tests/test_health_layout.c ${LDADD}

test-health: tests/test_health_layout
	@./tests/test_health_layout

test: ${PROG} test-schedule test-health
	@sh tests/test_cli.sh ./${PROG}

.include <bsd.prog.mk>
