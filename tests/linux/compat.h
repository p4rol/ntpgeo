#ifndef NTPGEO_LINUX_COMPAT_H
#define NTPGEO_LINUX_COMPAT_H

/*
 * The sanitizer test builds on Linux (-include tests/linux/compat.h): the
 * fuzz builds' replacements, and OpenBSD calls that stubs.c turns into
 * successes that restrict nothing.
 */
#include "../fuzz/compat.h"

/* OpenBSD's <unistd.h> also declares mkdtemp; glibc's <stdlib.h> only. */
#include <stdlib.h>

/* <poll.h>'s wait for ever. */
#ifndef INFTIM
#define INFTIM (-1)
#endif

int pledge(const char *, const char *);
int unveil(const char *, const char *);
void setproctitle(const char *, ...)
    __attribute__((__format__(__printf__, 1, 2)));

#endif
