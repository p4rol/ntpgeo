#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

#include "log.h"

static int foreground = 1;
static int verbose;
static FILE *syslog_stream;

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
	int i;

	(void)cookie;
	for (i = 0; i < length; i++) {
		if (data[i] == '\n' || used == sizeof(line) - 1) {
			line[used] = '\0';
			/* syslog tags lines with the name already. */
			if (used != 0)
				syslog(LOG_INFO, "%s",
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

FILE *
log_stream(void)
{
	if (foreground)
		return stderr;
	if (syslog_stream == NULL) {
		syslog_stream = funopen(NULL, NULL, syslog_write, NULL, NULL);
		if (syslog_stream == NULL)
			return stderr;
		setvbuf(syslog_stream, NULL, _IOLBF, 0);
	}
	return syslog_stream;
}
