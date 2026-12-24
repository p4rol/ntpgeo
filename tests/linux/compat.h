/*
 * Copyright (c) 2026 p4rol
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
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
