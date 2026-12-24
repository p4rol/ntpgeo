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
#include <inttypes.h>
#include <limits.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "shutdown_report.h"

static const char *
format_value(const struct shutdown_report_row *row, char value[64])
{
	int length;
	if (row->kind == SHUTDOWN_TEXT)
		return row->value.text;
	if (row->kind == SHUTDOWN_COUNT)
		length = snprintf(value, 64, "%" PRIu64, row->value.count);
	else if (row->kind == SHUTDOWN_MILLISECONDS)
		length =
		    snprintf(value, 64, "%.3f ms", row->value.milliseconds);
	else {
		errno = EINVAL;
		return NULL;
	}
	if (length < 0 || length >= 64) {
		errno = EOVERFLOW;
		return NULL;
	}
	return value;
}

enum shutdown_report_style
shutdown_report_detect_style(FILE *stream, int plain)
{
	const char *term = getenv("TERM");
	return !plain && isatty(fileno(stream)) && term != NULL &&
		*term != '\0' && strcmp(term, "dumb") != 0 &&
		getenv("NO_COLOR") == NULL ?
	    SHUTDOWN_STYLE_BOLD :
	    SHUTDOWN_STYLE_PLAIN;
}

int
shutdown_report_table(FILE *stream, const struct shutdown_report_row *rows,
    size_t count, enum shutdown_report_style style)
{
	int bold;
	size_t i;
	size_t field_width = 20, value_width = 20;
	char formatted[64];
	for (i = 0; i < count; i++) {
		const char *value = format_value(&rows[i], formatted);
		if (value == NULL)
			return -1;
		if (strlen(rows[i].field) > field_width)
			field_width = strlen(rows[i].field);
		if (strlen(value) > value_width)
			value_width = strlen(value);
	}
	if (field_width > INT_MAX || value_width > INT_MAX) {
		errno = EOVERFLOW;
		return -1;
	}
	bold = style == SHUTDOWN_STYLE_BOLD;
	if (fprintf(stream, "%s    %-*s %-*s  %s%s\n", bold ? "\033[1m" : "",
		(int)field_width, "Field", (int)value_width, "Value", "Meaning",
		bold ? "\033[0m" : "") < 0)
		return -1;
	for (i = 0; i < count; i++) {
		const char *value = format_value(&rows[i], formatted);
		if (value == NULL ||
		    fprintf(stream, "    %-*s %-*s  %s\n", (int)field_width,
			rows[i].field, (int)value_width, value,
			rows[i].meaning) < 0)
			return -1;
	}
	return ferror(stream) ? -1 : 0;
}

int
shutdown_report_database(FILE *stream, const struct shutdown_result *result,
    enum shutdown_report_style style)
{
	char duration[64];
	snprintf(duration, sizeof(duration), "%" PRIu64 " ms",
	    result->flush_highwater_ms);
	struct shutdown_report_row rows[] = {shutdown_text("Final handoff",
						 result->final_flush_submitted ?
						     "accepted" :
						     "UNSAVED",
						 "Whether the final flush "
						 "entered the queue"),
	    shutdown_count("Committed jobs", result->flush_successes,
		"Database jobs committed successfully"),
	    shutdown_count("Flush calls", result->flush_attempts,
		"Counter flush calls, including retries"),
	    shutdown_count("Flush failures", result->flush_failures,
		"Failed flush calls or asynchronous writes"),
	    shutdown_count("Write failures", result->write_failures,
		"Database jobs that failed to commit"),
	    shutdown_count("Lost jobs", result->lost_jobs,
		"Failed or discarded database jobs/minutes"),
	    shutdown_count("Lost packets", result->lost_packets,
		"Packets represented by failed/discarded jobs"),
	    shutdown_count("Queue rejections", result->queue_rejections,
		"Rejected submissions; may have been retried"),
	    shutdown_count("Payload rejections", result->payload_rejections,
		"Submissions rejected by byte limit"),
	    shutdown_count("Output drops", result->output_drops,
		"Live writes interrupted by output pressure"),
	    shutdown_count("Rollover events", result->rollover_events,
		"Minute rollover events during capture"),
	    shutdown_count("Accounting rejects",
		result->accounting_rejection_events,
		"Packet accounting events rejected by a dimension"),
	    shutdown_count("Source limit", result->source_record_limit,
		"Source-record limit (0 means unlimited)"),
	    shutdown_count("Source rejections", result->source_limit_rejections,
		"Tracking attempts rejected by source limit"),
	    shutdown_text("Source status",
		result->source_tracking_incomplete ? "INCOMPLETE" : "complete",
		"Whether source tracking has known omissions"),
	    shutdown_count("Queue high-water", result->queue_highwater,
		"Largest queued-job count"),
	    shutdown_count("Payload high-water", result->payload_highwater,
		"Largest queued and active payload bytes"),
	    shutdown_text("Flush high-water", duration,
		"Longest observed flush duration")};
	if (fprintf(stream,
		"\nntpgeo: database drain complete=%s; persistence "
		"complete=%s; write failures=%" PRIu64 "; lost jobs=%" PRIu64
		"; lost packets=%" PRIu64
		"\nntpgeo: database shutdown report\n",
		result->database_drain_complete ? "yes" : "no",
		shutdown_persistence_complete(result) ? "yes" : "no",
		result->write_failures, result->lost_jobs,
		result->lost_packets) < 0)
		return -1;
	return shutdown_report_table(stream, rows,
	    sizeof(rows) / sizeof(rows[0]), style);
}

const char *
shutdown_report_reason(int fatal, int stop_signal, int from_file)
{
	if (fatal)
		return "capture failed";
	if (stop_signal == SIGTERM)
		return "SIGTERM";
	if (stop_signal == SIGINT)
		return "SIGINT";
	return from_file ? "end of capture file" : "quit";
}

void
shutdown_report_line(char *line, size_t size, const char *reason,
    const char *packets, const char *elapsed, const char *drops,
    const struct shutdown_result *result)
{
	snprintf(line, size,
	    "stopping (%s): %s packets in %s, %s dropped by the kernel, "
	    "%" PRIu64 " packets lost, database %s",
	    reason, packets, elapsed, drops, result->lost_packets,
	    result->database_drain_complete ? "drained" : "NOT drained");
}
