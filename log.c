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
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

#include "log.h"

static int foreground = 1;
static int verbose;
static FILE *info_stream, *detail_stream;
static int info_priority = LOG_INFO, detail_priority = LOG_DEBUG;

void
log_init(int to_terminal, int facility)
{
	foreground = to_terminal;
	if (!foreground)
		openlog("ntpgeo", LOG_PID | LOG_NDELAY, facility);
}

int
log_foreground(void)
{
	return foreground;
}

void
log_setverbose(int level)
{
	verbose = level;
}

static void vlog(int, const char *, va_list)
    __attribute__((__format__(printf, 2, 0)));
static void vlog_errno(int, const char *, va_list)
    __attribute__((__format__(printf, 2, 0)));

static void
vlog(int priority, const char *fmt, va_list ap)
{
	if (foreground) {
		fputs("ntpgeo: ", stderr);
		vfprintf(stderr, fmt, ap);
		fputc('\n', stderr);
		fflush(stderr);
	} else
		vsyslog(priority, fmt, ap);
}

/* A message followed by ": " and the error errno describes. */
static void
vlog_errno(int priority, const char *fmt, va_list ap)
{
	char message[1024];
	int saved = errno;

	vsnprintf(message, sizeof(message), fmt, ap);
	if (foreground)
		fprintf(stderr, "ntpgeo: %s: %s\n", message, strerror(saved));
	else
		syslog(priority, "%s: %s", message, strerror(saved));
	errno = saved;
}

void
log_warn(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vlog_errno(LOG_WARNING, fmt, ap);
	va_end(ap);
}

void
log_warnx(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vlog(LOG_WARNING, fmt, ap);
	va_end(ap);
}

void
log_info(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vlog(LOG_INFO, fmt, ap);
	va_end(ap);
}

void
log_detail(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vlog(LOG_DEBUG, fmt, ap);
	va_end(ap);
}

void
log_limited(struct log_limit *limit, uint64_t now_ns, const char *fmt, ...)
{
	char message[900];
	va_list ap;

	if (!foreground && limit->next_ns != 0 && now_ns < limit->next_ns) {
		limit->held++;
		return;
	}
	limit->next_ns = now_ns + LOG_LIMIT_NS;
	va_start(ap, fmt);
	if (foreground)
		vlog(LOG_WARNING, fmt, ap);
	else {
		vsnprintf(message, sizeof(message), fmt, ap);
		if (limit->held != 0)
			syslog(LOG_WARNING, "%s (%llu more held back)", message,
			    (unsigned long long)limit->held);
		else
			syslog(LOG_WARNING, "%s", message);
	}
	va_end(ap);
	limit->held = 0;
}

void
log_debug(const char *fmt, ...)
{
	va_list ap;

	if (!verbose)
		return;
	va_start(ap, fmt);
	vlog(LOG_DEBUG, fmt, ap);
	va_end(ap);
}

void
fatal(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vlog_errno(LOG_CRIT, fmt, ap);
	va_end(ap);
	exit(1);
}

void
fatalx(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vlog(LOG_CRIT, fmt, ap);
	va_end(ap);
	exit(1);
}

/* funopen(3) writer: complete lines go to syslog, the rest waits. */
static int
syslog_write(void *cookie, const char *data, int length)
{
	static char line[1024];
	static size_t used;
	const int *priority = cookie;
	int i;

	for (i = 0; i < length; i++) {
		if (data[i] == '\n' || used == sizeof(line) - 1) {
			line[used] = '\0';
			/* syslog tags lines with the name already. */
			if (used != 0)
				syslog(*priority, "%s",
				    strncmp(line, "ntpgeo: ", 8) == 0 ?
					line + 8 :
					line);
			used = 0;
			if (data[i] == '\n')
				continue;
		}
		line[used++] = data[i];
	}
	return length;
}

static FILE *
stream_at(FILE **stream, int *priority)
{
	if (foreground)
		return stderr;
	if (*stream == NULL) {
		*stream = funopen(priority, NULL, syslog_write, NULL, NULL);
		if (*stream == NULL)
			return stderr;
		setvbuf(*stream, NULL, _IOLBF, 0);
	}
	return *stream;
}

FILE *
log_stream(void)
{
	return stream_at(&info_stream, &info_priority);
}

FILE *
log_detail_stream(void)
{
	return stream_at(&detail_stream, &detail_priority);
}
