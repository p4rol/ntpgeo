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
#ifndef NTPGEO_LOG_EVENTS_H
#define NTPGEO_LOG_EVENTS_H

#include <stdint.h>
#include <time.h>

#include "ui_view_input.h"

/*
 * What a running capture says in syslog: a line when something goes wrong,
 * a line when it has recovered, and one line a day. Sampled once a minute
 * from Health's figures, so nothing here runs for a packet, and no line ever
 * names a client.
 *
 * Going wrong logs at once. Recovery waits for LOG_EVENTS_CLEAR quiet
 * minutes, so a condition that comes and goes stays one incident, and one
 * still active says nothing more until the daily line. Across all of them
 * at most LOG_EVENTS_LINES lines in any LOG_EVENTS_WINDOW_NS; the rest are
 * counted and reported in one line when there is room.
 */
#define LOG_EVENTS_SAMPLE_NS (60ULL * 1000000000ULL)
/* A caller on a one-minute timer of its own must not miss every other. */
#define LOG_EVENTS_SLACK_NS (2ULL * 1000000000ULL)
#define LOG_EVENTS_CLEAR 10
#define LOG_EVENTS_SILENT 5
#define LOG_EVENTS_LINES 12
#define LOG_EVENTS_WINDOW_NS (3600ULL * 1000000000ULL)

enum log_event {
	LOG_EVENT_DROPS,
	LOG_EVENT_WRITER,
	LOG_EVENT_DISK,
	LOG_EVENT_PURGE,
	LOG_EVENT_ADDRESSES,
	LOG_EVENT_TRAFFIC,
	LOG_EVENT_COUNT
};

struct log_event_state {
	int active;
	unsigned int clear;   /* quiet samples since it was last active */
	uint64_t started_ns;
	uint64_t total;       /* of what it counts, this incident */
};

struct log_events {
	void (*emit)(void *context, int priority, const char *line);
	void *context;
	struct log_event_state state[LOG_EVENT_COUNT];
	int primed;
	uint64_t next_ns;
	/* The counters at the last sample, and at the start of the day. */
	uint64_t drops, lost, failures, refused, packets;
	uint64_t day_packets, day_drops, day_lost;
	int64_t day;
	/* Traffic seen, and quiet samples since. */
	int traffic;
	unsigned int silent;
	/* When the last LOG_EVENTS_LINES lines went out, oldest at head. */
	uint64_t sent_ns[LOG_EVENTS_LINES];
	unsigned int head, sent;
	uint64_t held;
};

void log_events_init(struct log_events *,
    void (*emit)(void *, int, const char *), void *context);
/* Call as often as you like: it samples once in LOG_EVENTS_SAMPLE_NS. */
void log_events_check(struct log_events *, const struct ui_health_view *,
    uint64_t now_ns, time_t wall);

#endif
