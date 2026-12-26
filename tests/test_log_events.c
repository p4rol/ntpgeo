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
 * What a capture says in syslog over simulated days: one line on a healthy
 * day, one when a condition starts and one when it has cleared, nothing while
 * it flaps, and never more than the cap, however badly things go.
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <syslog.h>

#include "../src/log_events.h"

#define MINUTE LOG_EVENTS_SAMPLE_NS
#define WEEK_MINUTES (7 * 24 * 60)
#define MIDNIGHT ((time_t)1800000000 / 86400 * 86400)

static struct log_events events;
static struct ui_health_view view;
static char lines[WEEK_MINUTES][160];
static int priorities[WEEK_MINUTES];
static uint64_t sent_at[WEEK_MINUTES];
static size_t count;
static uint64_t now_ns;
static time_t wall;

static void
record(void *context, int priority, const char *line)
{
	(void)context;
	assert(count < WEEK_MINUTES);
	strlcpy(lines[count], line, sizeof(lines[count]));
	priorities[count] = priority;
	sent_at[count++] = now_ns;
}

/* A running capture, noon, traffic flowing; its first sample primes. */
static void
start(void)
{
	memset(&view, 0, sizeof(view));
	count = 0;
	now_ns = 1000 * MINUTE;
	wall = MIDNIGHT + 12 * 3600;
	view.retention_minutes = 7 * 1440;
	log_events_init(&events, record, NULL);
	log_events_check(&events, &view, now_ns, wall);
	assert(count == 0);
}

/* The minute passes; packets arrive unless it is silent. */
static void
minute(void)
{
	now_ns += MINUTE;
	wall += 60;
	view.seen += 100;
	view.accounted += 100;
	log_events_check(&events, &view, now_ns, wall);
}

static void
quiet_minute(void)
{
	now_ns += MINUTE;
	wall += 60;
	log_events_check(&events, &view, now_ns, wall);
}

static void
minutes(int n)
{
	while (n-- > 0)
		minute();
}

static void
test_healthy_day(void)
{
	start();
	minutes(24 * 60);
	assert(count == 1 && priorities[0] == LOG_INFO);
	assert(strcmp(lines[0], "daily: 72,000 packets, 0 dropped by the "
				"kernel, 0 lost, 7 days kept; nothing "
				"active") == 0);
}

/* Calling every second samples once a minute: no line per call. */
static void
test_sampling(void)
{
	int i;

	start();
	view.bpf_drop = 5;
	for (i = 0; i < 600; i++) {
		now_ns += MINUTE / 60;
		log_events_check(&events, &view, now_ns, wall);
		view.bpf_drop += 5;
	}
	assert(count == 1);
	/* Clear minutes are minutes: a burst of calls is not ten of them. */
	for (i = 0; i < 300; i++) {
		now_ns += MINUTE / 60;
		log_events_check(&events, &view, now_ns, wall);
	}
	assert(count == 1);
	for (i = 0; i < 360; i++) {
		now_ns += MINUTE / 60;
		log_events_check(&events, &view, now_ns, wall);
	}
	assert(count == 2);
}

static void
test_drops(void)
{
	start();
	minute();
	view.bpf_drop += 1204;
	minute();
	assert(count == 1 && priorities[0] == LOG_WARNING);
	assert(strcmp(lines[0], "capture: kernel dropping packets (1,204 in "
				"the last minute)") == 0);
	/* Still dropping: no more lines. */
	view.bpf_drop += 10;
	minute();
	view.bpf_drop += 10;
	minute();
	assert(count == 1);
	/* Nine clear minutes are not enough, the tenth is. */
	minutes(LOG_EVENTS_CLEAR - 1);
	assert(count == 1);
	minute();
	assert(count == 2 && priorities[1] == LOG_INFO);
	assert(strcmp(lines[1], "capture: kernel drops stopped (1,224 dropped "
				"in 2 minutes)") == 0);
}

/* On, off, on, off for a day: one incident, not hundreds of lines. */
static void
test_flapping(void)
{
	int i;

	start();
	for (i = 0; i < 11 * 60; i++) {
		if (i % 2 == 0)
			view.bpf_drop++;
		minute();
	}
	assert(count == 1);
	minutes(LOG_EVENTS_CLEAR);
	assert(count == 2);
	assert(strstr(lines[1], "kernel drops stopped (330 dropped") != NULL);
}

static void
test_levels(void)
{
	start();
	view.disk_low = 1;
	view.disk_free_bytes = 1288490188;
	view.disk_rate = 14913.0;
	view.purge_behind = 1;
	minute();
	assert(count == 2);
	assert(strcmp(lines[0], "disk: low, 1.2 GiB free, full in about 1.0 "
				"days") == 0);
	assert(strcmp(lines[1], "database: retention purge behind") == 0);
	view.disk_low = view.purge_behind = 0;
	minutes(LOG_EVENTS_CLEAR);
	assert(count == 4 && priorities[2] == LOG_INFO);
	assert(strcmp(lines[2], "disk: no longer low, 1.2 GiB free") == 0);
	assert(strcmp(lines[3], "database: retention purge caught up") == 0);
}

static void
test_writer_and_addresses(void)
{
	start();
	view.commits_failed = 1;
	view.lost_packets = 300;
	view.source_refused = 40;
	minute();
	assert(count == 2 && priorities[0] == LOG_WARNING);
	assert(strcmp(lines[0],
		   "database: writes failing (300 packets lost)") == 0);
	assert(strcmp(lines[1], "addresses: not all kept, at the memory limit "
				"(40 refused)") == 0);
	/* Allocation failures and the record limit count the same way. */
	view.asn_failures = 2;
	view.source_failures = 1;
	view.source_rejections = 1;
	minute();
	assert(count == 2);
	minutes(LOG_EVENTS_CLEAR);
	assert(count == 4);
	assert(strstr(lines[2], "writing again (300 packets") != NULL);
	assert(strstr(lines[3], "all kept again (44 refused") != NULL);
}

static void
test_traffic(void)
{
	int i;

	/* Never any traffic: nothing to say about its absence. */
	start();
	for (i = 0; i < 60; i++)
		quiet_minute();
	assert(count == 0);
	start();
	minutes(3);
	for (i = 0; i < LOG_EVENTS_SILENT - 1; i++)
		quiet_minute();
	assert(count == 0);
	quiet_minute();
	assert(count == 1 && priorities[0] == LOG_WARNING);
	assert(strcmp(lines[0], "capture: no packets for 5 minutes") == 0);
	for (i = 0; i < 20; i++)
		quiet_minute();
	assert(count == 1);
	minutes(LOG_EVENTS_CLEAR);
	assert(count == 2 && priorities[1] == LOG_INFO);
	assert(strstr(lines[1], "capture: packets arriving again, after 20 "
				"minutes") != NULL);
}

/* An unresolved condition is in each daily line, and nowhere else. */
static void
test_daily_lists(void)
{
	start();
	view.disk_low = 1;
	view.purge_behind = 1;
	minute();
	assert(count == 2);
	minutes(24 * 60);
	assert(count == 3);
	assert(strstr(lines[2], "; active: disk low, purge behind") != NULL);
	minutes(24 * 60);
	assert(count == 4);
	assert(strstr(lines[3], "; active: disk low, purge behind") != NULL);
}

/*
 * Every condition as awkward as it can be for a week: never more than the
 * cap in any hour, with the daily line beside it, and what was held back
 * is said.
 */
static void
test_worst_week(void)
{
	size_t i, j;
	int m, held_said = 0;

	start();
	for (m = 0; m < WEEK_MINUTES; m++) {
		/* All on, then quiet just long enough for all to recover. */
		if (m % (LOG_EVENTS_CLEAR + 1) == 0) {
			view.bpf_drop++;
			view.commits_failed++;
			view.source_refused++;
			view.disk_low = view.purge_behind = 1;
		} else
			view.disk_low = view.purge_behind = 0;
		minute();
	}
	assert(count > 7);
	for (i = 0; i < count; i++) {
		size_t in_hour = 0;
		if (strncmp(lines[i], "events: ", 8) == 0)
			held_said = 1;
		for (j = i; j < count && sent_at[j] - sent_at[i] <
		    LOG_EVENTS_WINDOW_NS; j++)
			if (strncmp(lines[j], "daily: ", 7) != 0)
				in_hour++;
		assert(in_hour <= LOG_EVENTS_LINES);
	}
	assert(held_said);
	assert(count <= (size_t)(7 * 24 * LOG_EVENTS_LINES + 7));
}

int
main(void)
{
	test_healthy_day();
	test_sampling();
	test_drops();
	test_flapping();
	test_levels();
	test_writer_and_addresses();
	test_traffic();
	test_daily_lists();
	test_worst_week();
	puts("log event tests passed: a healthy day, each condition, flapping, "
	     "the daily line, the worst week");
	return 0;
}
