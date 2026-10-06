PROG=		ntpgeo
SRCS=		ntpgeo.c

CFLAGS+=	-Wall -Wextra -O2
CFLAGS+=	-Wshadow -Wconversion -Wpointer-arith -Wstrict-prototypes
CFLAGS+=	-I/usr/local/include
CFLAGS+=	-pthread

LDADD+=		-L/usr/local/lib -lpcap -lmaxminddb -lsqlite3 -lcurl -lz -pthread

MAN=		ntpgeo.1

test: ${PROG}
	@sh tests/test_cli.sh ./${PROG}

.include <bsd.prog.mk>
