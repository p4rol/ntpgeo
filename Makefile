PROG=		ntpgeo
SRCS=		ntpgeo.c

CFLAGS+=	-Wall -Wextra -O2
CFLAGS+=	-I/usr/local/include

LDADD+=		-L/usr/local/lib -lpcap -lmaxminddb -lsqlite3

NOMAN=

.include <bsd.prog.mk>
