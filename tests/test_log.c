/*
 * Where messages go once detached: each at its priority, reports in whole
 * lines, and a repeating warning held to one line in ten minutes with a count
 * of the rest. In the foreground nothing reaches syslog.
 */
#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <syslog.h>

#include "../log.h"

void __wrap_syslog(int, const char *, ...);
void __wrap_vsyslog(int, const char *, va_list);

static int lines, last_priority;
static char last[1024];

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
	assert(last_priority == priority && strcmp(last, text) == 0);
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
	assert(lines == 2);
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
	assert(lines == 1);
	expect(LOG_WARNING, "accept: 0");
	/* Limits are separate. */
	log_limited(&other, now, "another");
	assert(lines == 2);
	log_limited(&limit, 5ULL * 1000000000ULL + LOG_LIMIT_NS,
	    "accept: last");
	assert(lines == 3);
	expect(LOG_WARNING, "accept: last (9999 more held back)");
	/* The count starts again. */
	log_limited(&limit, 5ULL * 1000000000ULL + 2 * LOG_LIMIT_NS, "alone");
	expect(LOG_WARNING, "alone");
}

/* In the foreground every message is shown, none limited or sent to syslog. */
static void
test_foreground(void)
{
	struct log_limit limit = {0};
	FILE *err = freopen("/dev/null", "w", stderr);

	assert(err != NULL);
	log_init(1, LOG_DAEMON);
	lines = 0;
	log_detail("shown");
	log_limited(&limit, 1, "shown");
	log_limited(&limit, 2, "shown");
	assert(limit.held == 0 && lines == 0);
	assert(log_stream() == stderr && log_detail_stream() == stderr);
}

int
main(void)
{
	log_init(0, LOG_DAEMON);
	test_priorities();
	test_limited();
	test_foreground();
	puts("log tests passed: priorities, whole lines, limits, foreground");
	return 0;
}
