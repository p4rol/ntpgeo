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
#ifndef NTPGEO_LOG_H
#define NTPGEO_LOG_H

#include <sys/cdefs.h>

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>

/*
 * Messages, as in OpenBSD's daemons. In the foreground (the default, and
 * with -d) they go to standard error as "ntpgeo: message"; once capture
 * has detached they go to syslog(3), facility daemon. log_detail is for what
 * helps at a terminal but not in a log: detached, it goes out at LOG_DEBUG,
 * which syslog.conf discards unless asked for it.
 */
void log_init(int foreground, int facility);
int log_foreground(void);
void log_setverbose(int);
void log_warn(const char *, ...) __attribute__((__format__(printf, 1, 2)));
void log_warnx(const char *, ...) __attribute__((__format__(printf, 1, 2)));
void log_info(const char *, ...) __attribute__((__format__(printf, 1, 2)));
void log_detail(const char *, ...) __attribute__((__format__(printf, 1, 2)));
void log_debug(const char *, ...) __attribute__((__format__(printf, 1, 2)));
__dead void fatal(const char *, ...) __attribute__((__format__(printf, 1, 2)));
__dead void fatalx(const char *, ...) __attribute__((__format__(printf, 1, 2)));

/*
 * A warning that could repeat: detached, one line in LOG_LIMIT_NS for each
 * limit, the next saying how many were held back. Every call is shown in
 * the foreground. A limit starts zeroed; now_ns is any rising clock.
 */
#define LOG_LIMIT_NS (600ULL * 1000000000ULL)

struct log_limit {
	uint64_t next_ns;
	uint64_t held;
};

void log_limited(struct log_limit *, uint64_t now_ns, const char *, ...)
    __attribute__((__format__(printf, 3, 4)));

/*
 * Where multi-line output goes: standard error in the foreground, else a
 * stream that sends each complete line to syslog, at LOG_INFO, or for
 * log_detail_stream at LOG_DEBUG.
 */
FILE *log_stream(void);
FILE *log_detail_stream(void);

#endif
