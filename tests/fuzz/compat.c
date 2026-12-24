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
#include "compat.h"

#if !defined(__OpenBSD__)
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/*
 * OpenBSD's strtonum(3), for the Linux builds. errstr may be NULL, as
 * OpenBSD's allows.
 */
long long
strtonum(const char *s, long long min, long long max, const char **errstrp)
{
	long long value = 0;
	const char *errstr = NULL;
	char *end;

	if (min > max)
		errstr = "invalid";
	else {
		errno = 0;
		value = strtoll(s, &end, 10);
		if (s == end || *end != '\0')
			errstr = "invalid";
		else if ((value == LLONG_MIN && errno == ERANGE) || value < min)
			errstr = "too small";
		else if ((value == LLONG_MAX && errno == ERANGE) || value > max)
			errstr = "too large";
	}
	if (errstrp != NULL)
		*errstrp = errstr;
	return errstr == NULL ? value : 0;
}

/* OpenBSD's freezero(3): cleared, then freed. */
void
freezero(void *p, size_t size)
{
	if (p == NULL)
		return;
	explicit_bzero(p, size);
	free(p);
}

/* OpenBSD's getprogname(3). */
const char *
getprogname(void)
{
	return program_invocation_short_name;
}

/* glibc's getopt has no optreset; setting it changes nothing there. */
int optreset;

/*
 * OpenBSD's funopen(3), writing only, as log.c uses it: on fopencookie.
 * glibc keeps the cookie where LeakSanitizer cannot see it, so the open
 * ones are also on a list of their own: a stream kept for the life of the
 * program is not reported as a leak.
 */
struct funopen_cookie {
	void *cookie;
	int (*write)(void *, const char *, int);
	struct funopen_cookie *next;
};
static struct funopen_cookie *funopen_open;

static ssize_t
funopen_write(void *c, const char *buf, size_t size)
{
	struct funopen_cookie *f = c;

	return f->write(f->cookie, buf, size > INT_MAX ? INT_MAX : (int)size);
}

static int
funopen_close(void *c)
{
	struct funopen_cookie **p;

	for (p = &funopen_open; *p != NULL; p = &(*p)->next)
		if (*p == c) {
			*p = (*p)->next;
			break;
		}
	free(c);
	return 0;
}

FILE *
funopen(const void *cookie, int (*readfn)(void *, char *, int),
    int (*writefn)(void *, const char *, int),
    off_t (*seekfn)(void *, off_t, int), int (*closefn)(void *))
{
	cookie_io_functions_t io = {NULL, funopen_write, NULL, funopen_close};
	struct funopen_cookie *f;
	FILE *stream;

	if (readfn != NULL || seekfn != NULL || closefn != NULL ||
	    writefn == NULL || (f = malloc(sizeof(*f))) == NULL)
		return NULL;
	f->cookie = (void *)(uintptr_t)cookie;
	f->write = writefn;
	if ((stream = fopencookie(f, "w", io)) == NULL) {
		free(f);
		return NULL;
	}
	f->next = funopen_open;
	funopen_open = f;
	return stream;
}
#else
/* Nothing to supply on OpenBSD; keep the unit non-empty. */
typedef int compat_unused;
#endif
