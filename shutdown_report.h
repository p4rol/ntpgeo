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
#ifndef NTPGEO_SHUTDOWN_REPORT_H
#define NTPGEO_SHUTDOWN_REPORT_H

#include <stdio.h>

#include "shutdown_result.h"

enum shutdown_value_kind {
	SHUTDOWN_TEXT,
	SHUTDOWN_COUNT,
	SHUTDOWN_MILLISECONDS
};

struct shutdown_report_row {
	const char *field, *meaning;
	enum shutdown_value_kind kind;
	union {
		const char *text;
		uint64_t count;
		double milliseconds;
	} value;
};

static inline struct shutdown_report_row
shutdown_count(const char *field, uint64_t value, const char *meaning)
{
	return (struct shutdown_report_row){field, meaning, SHUTDOWN_COUNT,
	    {.count = value}};
}

static inline struct shutdown_report_row
shutdown_text(const char *field, const char *value, const char *meaning)
{
	return (struct shutdown_report_row){field, meaning, SHUTDOWN_TEXT,
	    {.text = value}};
}

static inline struct shutdown_report_row
shutdown_milliseconds(const char *field, double value, const char *meaning)
{
	return (struct shutdown_report_row){field, meaning,
	    SHUTDOWN_MILLISECONDS, {.milliseconds = value}};
}

enum shutdown_report_style {
	SHUTDOWN_STYLE_PLAIN,
	SHUTDOWN_STYLE_BOLD
};

/* Detect before sandboxing; renderers do not inspect terminal descriptors. */
enum shutdown_report_style shutdown_report_detect_style(FILE *, int plain);
int shutdown_report_table(FILE *, const struct shutdown_report_row *, size_t,
    enum shutdown_report_style);
int shutdown_report_database(FILE *, const struct shutdown_result *,
    enum shutdown_report_style);
/* Why a capture ended, in a word or two. */
const char *shutdown_report_reason(int fatal, int stop_signal, int from_file);
/* One line for syslog; the counts come formatted. */
void shutdown_report_line(char *line, size_t size, const char *reason,
    const char *packets, const char *elapsed, const char *drops,
    const struct shutdown_result *);

#endif
