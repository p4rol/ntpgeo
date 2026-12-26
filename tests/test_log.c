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
/*
 * Where messages go once detached: each at its priority, reports in whole
 * lines, and a repeating warning held to one line in ten minutes with a count
 * of the rest; an error's text after a warning; debug lines only when
 * verbose; fatal errors logged before the exit. In the foreground nothing
 * reaches syslog.
 */
#include <sys/wait.h>

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <syslog.h>

#include "../src/log.h"
#include "check.h"

void __wrap_syslog(int, const char *, ...)
    __attribute__((__format__(printf, 2, 3)));
void __wrap_vsyslog(int, const char *, va_list)
    __attribute__((__format__(printf, 2, 0)));

static int lines, last_priority;
static char last[1024];
static const char *fatal_expected;

void
__wrap_vsyslog(int priority, const char *fmt, va_list ap)
{
	lines++;
	last_priority = priority;
	vsnprintf(last, sizeof(last), fmt, ap);
}

void
__wrap_syslog(int priority, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	__wrap_vsyslog(priority, fmt, ap);
	va_end(ap);
}

static void
expect(int priority, const char *text)
{
	CHECK(last_priority == priority);
	CHECK(strcmp(last, text) == 0);
}

static void
test_priorities(void)
{
	log_info("a fact");
	expect(LOG_INFO, "a fact");
	log_detail("progress");
	expect(LOG_DEBUG, "progress");
	log_warnx("trouble");
	expect(LOG_WARNING, "trouble");
	fprintf(log_stream(), "ntpgeo: kept\n");
	expect(LOG_INFO, "kept");
	fprintf(log_detail_stream(), "  a table row\n");
	expect(LOG_DEBUG, "  a table row");
	/* Two lines in one write stay two lines. */
	lines = 0;
	fprintf(log_detail_stream(), "one\ntwo\n");
	CHECK(lines == 2);
	expect(LOG_DEBUG, "two");
}

static void
test_limited(void)
{
	struct log_limit limit = {0}, other = {0};
	uint64_t now = 5ULL * 1000000000ULL;
	int i;

	lines = 0;
	for (i = 0; i < 10000; i++) {
		log_limited(&limit, now, "accept: %d", i);
		now += 59999999ULL; /* just under 10 minutes in all */
	}
	CHECK(lines == 1);
	expect(LOG_WARNING, "accept: 0");
	/* Limits are separate. */
	log_limited(&other, now, "another");
	CHECK(lines == 2);
	log_limited(&limit, 5ULL * 1000000000ULL + LOG_LIMIT_NS,
	    "accept: last");
	CHECK(lines == 3);
	expect(LOG_WARNING, "accept: last (9999 more held back)");
	/* The count starts again. */
	log_limited(&limit, 5ULL * 1000000000ULL + 2 * LOG_LIMIT_NS, "alone");
	expect(LOG_WARNING, "alone");
}

/* log_warn adds errno's text and leaves errno; debug lines need -v. */
static void
test_errors(void)
{
	errno = ENOENT;
	log_warn("open %s", "x");
	expect(LOG_WARNING, "open x: No such file or directory");
	CHECK(errno == ENOENT);
	lines = 0;
	log_debug("hidden");
	CHECK(lines == 0);
	log_setverbose(1);
	log_debug("seen %d", 1);
	expect(LOG_DEBUG, "seen 1");
	log_setverbose(0);
}

/* Runs at fatal's exit(1): 1 when its message came first, else 2. */
static void
fatal_logged(void)
{
	_exit(last_priority == LOG_CRIT && strcmp(last, fatal_expected) == 0 ?
	    1 : 2);
}

static void
test_fatal(void)
{
	pid_t pid;
	int i, status;

	for (i = 0; i < 2; i++) {
		REQUIRE((pid = fork()) != -1);
		if (pid == 0) {
			atexit(fatal_logged);
			errno = EACCES;
			fatal_expected = i == 0 ?
			    "no entry: Permission denied" : "broken 2";
			if (i == 0)
				fatal("no entry");
			fatalx("broken %d", 2);
		}
		REQUIRE(waitpid(pid, &status, 0) == pid);
		CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 1);
	}
}

/* In the foreground every message is shown, none limited or sent to syslog. */
static void
test_foreground(void)
{
	struct log_limit limit = {0};
	FILE *err = freopen("/dev/null", "w", stderr);

	REQUIRE(err != NULL);
	log_init(1, LOG_DAEMON);
	lines = 0;
	log_detail("shown");
	log_limited(&limit, 1, "shown");
	log_limited(&limit, 2, "shown");
	CHECK(limit.held == 0 && lines == 0);
	CHECK(log_stream() == stderr && log_detail_stream() == stderr);
}

int
main(void)
{
	log_init(0, LOG_DAEMON);
	test_priorities();
	test_limited();
	test_errors();
	test_fatal();
	test_foreground();
	puts("log tests passed: priorities, whole lines, limits, errors, "
	    "debug, fatal, foreground");
	return 0;
}
