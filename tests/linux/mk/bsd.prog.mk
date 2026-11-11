# What ntpgeo's Makefile uses from OpenBSD's bsd.prog.mk: the program
# from its sources, and clean. No install, man pages or links on Linux.
OBJS+=		${SRCS:M*.[cy]:R:S/$/.o/}
CLEANFILES+=	parse.c

all: ${PROG}
${PROG}: ${OBJS}
	${CC} ${CFLAGS} ${LDFLAGS} -o ${.TARGET} ${OBJS} ${LDADD}
clean:
	rm -f ${PROG} ${OBJS} ${CLEANFILES}
.PHONY: all clean
