# The few rules ntpgeo's Makefile takes from OpenBSD's sys.mk, for bmake
# on Linux (bmake -m tests/linux/mk).
CC?=		clang
YACC=		byacc
CFLAGS?=
CPPFLAGS?=

.SUFFIXES: .o .c .y

.c.o:
	${CC} ${CFLAGS} ${CPPFLAGS} -c -o ${.TARGET} ${.IMPSRC}
.y.c:
	${YACC} ${YFLAGS} -o ${.TARGET} ${.IMPSRC}
