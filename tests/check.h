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
#ifndef NTPGEO_TEST_CHECK_H
#define NTPGEO_TEST_CHECK_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*
 * Checks that say where and what failed, and carry on, so one run shows
 * every failure; the program then exits 1. CHECK_STR shows the text that
 * lacked the string. A check that guarded what follows may be followed by
 * a crash, but its message comes first: stderr is not buffered.
 */
static int check_failures, check_count;

static void
check_exit(void)
{
	fprintf(stderr, "%s: %d of %d checks failed\n", getprogname(),
	    check_failures, check_count);
	_exit(1);
}

static void __attribute__((__unused__))
check_failed(const char *file, int line, const char *function,
    const char *expression, const char *text)
{
	if (check_failures++ == 0)
		atexit(check_exit);
	fprintf(stderr, "%s:%d: %s: check failed: %s\n", file, line,
	    function, expression);
	if (text != NULL)
		fprintf(stderr, "--- in ---\n%s\n--- end ---\n", text);
}

#define CHECK(e)                                                        \
	(check_count++, (e) ? (void)0 :                                 \
	    check_failed(__FILE__, __LINE__, __func__, #e, NULL))
/* A check what follows depends on: it stops the program when it fails. */
#define REQUIRE(e)                                                      \
	(check_count++, (e) ? (void)0 :                                 \
	    (check_failed(__FILE__, __LINE__, __func__, #e, NULL), abort()))
#define CHECK_STR(text, needle)                                         \
	(check_count++, strstr((text), (needle)) != NULL ? (void)0 :    \
	    check_failed(__FILE__, __LINE__, __func__,                  \
		#text " contains " #needle, (text)))

#endif
