PROG=		ntpgeo
SRCS=		ntpgeo.c

CFLAGS+=	-Wall -Wextra -O2
CFLAGS+=	-Wshadow -Wconversion -Wpointer-arith -Wstrict-prototypes
CFLAGS+=	-I/usr/local/include

LDADD+=		-L/usr/local/lib -lpcap -lmaxminddb -lsqlite3 -lcurl -lz

MAN=		ntpgeo.1

test: ${PROG}
	@sh tests/test_cli.sh ./${PROG}

.include <bsd.prog.mk>
