#ifndef NTPGEO_LOG_H
#define NTPGEO_LOG_H

#include <sys/cdefs.h>

#include <stdarg.h>
#include <stdio.h>

/*
 * Messages, as in OpenBSD's daemons. In the foreground (the default, and
 * with -d) they go to standard error as "ntpgeo: message"; once capture
 * has detached they go to syslog(3), facility daemon.
 */
void log_init(int foreground, int facility);
int log_foreground(void);
void log_setverbose(int);
void log_warn(const char *, ...) __attribute__((__format__(printf, 1, 2)));
void log_warnx(const char *, ...) __attribute__((__format__(printf, 1, 2)));
void log_info(const char *, ...) __attribute__((__format__(printf, 1, 2)));
void log_debug(const char *, ...) __attribute__((__format__(printf, 1, 2)));
__dead void fatal(const char *, ...) __attribute__((__format__(printf, 1, 2)));
__dead void fatalx(const char *, ...) __attribute__((__format__(printf, 1, 2)));

/*
 * Where multi-line reports go: standard error in the foreground, else a
 * stream that sends each complete line to syslog.
 */
FILE *log_stream(void);

#endif
