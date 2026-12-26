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
#include <stdio.h>
#include <string.h>
#include <syslog.h>

#include "log_events.h"
#include "ui_format.h"

static const char *const event_names[LOG_EVENT_COUNT] = {
    [LOG_EVENT_DROPS] = "kernel drops",
    [LOG_EVENT_WRITER] = "database writes",
    [LOG_EVENT_DISK] = "disk low",
    [LOG_EVENT_PURGE] = "purge behind",
    [LOG_EVENT_ADDRESSES] = "addresses refused",
    [LOG_EVENT_TRAFFIC] = "no packets"};

void
log_events_init(struct log_events *e, void (*emit)(void *, int, const char *),
    void *context)
{
	memset(e, 0, sizeof(*e));
	e->emit = emit;
	e->context = context;
}

/* A counter's rise since the last sample; a counter that fell has none. */
static uint64_t
rise(uint64_t now, uint64_t before)
{
	return now > before ? now - before : 0;
}

/* Room for a line now: at most LOG_EVENTS_LINES in the window. */
static int
room(const struct log_events *e, uint64_t now_ns)
{
	return e->sent < LOG_EVENTS_LINES ||
	    now_ns - e->sent_ns[e->head] >= LOG_EVENTS_WINDOW_NS;
}

static void
take_room(struct log_events *e, uint64_t now_ns)
{
	if (e->sent < LOG_EVENTS_LINES)
		e->sent_ns[(e->head + e->sent++) % LOG_EVENTS_LINES] = now_ns;
	else {
		e->sent_ns[e->head] = now_ns;
		e->head = (e->head + 1) % LOG_EVENTS_LINES;
	}
}

static void
say(struct log_events *e, uint64_t now_ns, int priority, const char *line)
{
	if (!room(e, now_ns)) {
		e->held++;
		return;
	}
	take_room(e, now_ns);
	e->emit(e->context, priority, line);
}

/* What was held back, once there is room to say so. */
static void
say_held(struct log_events *e, uint64_t now_ns)
{
	char line[96];

	if (e->held == 0 || !room(e, now_ns))
		return;
	snprintf(line, sizeof(line),
	    "events: %llu further changes not logged; see Health",
	    (unsigned long long)e->held);
	e->held = 0;
	say(e, now_ns, LOG_WARNING, line);
}

static void
line_bad(enum log_event event, uint64_t amount,
    const struct ui_health_view *view, char *line, size_t size)
{
	char count[32], free_text[32];
	double days = view->disk_rate > 0 ?
	    (double)view->disk_free_bytes / view->disk_rate / 86400.0 :
	    0.0;

	ui_format_count(count, sizeof(count), amount);
	ui_format_bytes(free_text, sizeof(free_text), view->disk_free_bytes);
	switch (event) {
	case LOG_EVENT_DROPS:
		snprintf(line, size,
		    "capture: kernel dropping packets (%s in the last minute)",
		    count);
		break;
	case LOG_EVENT_WRITER:
		snprintf(line, size,
		    "database: writes failing (%s packets lost)", count);
		break;
	case LOG_EVENT_DISK:
		if (days > 0.0)
			snprintf(line, size,
			    "disk: low, %s free, full in about %.1f days",
			    free_text, days);
		else
			snprintf(line, size, "disk: low, %s free", free_text);
		break;
	case LOG_EVENT_PURGE:
		snprintf(line, size, "database: retention purge behind");
		break;
	case LOG_EVENT_ADDRESSES:
		snprintf(line, size,
		    "addresses: not all kept, at the memory limit (%s refused)",
		    count);
		break;
	default:
		snprintf(line, size, "capture: no packets for %d minutes",
		    LOG_EVENTS_SILENT);
		break;
	}
}

static void
line_good(const struct log_events *e, enum log_event event, uint64_t now_ns,
    const struct ui_health_view *view, char *line, size_t size)
{
	const struct log_event_state *s = &e->state[event];
	char count[32], free_text[32];
	unsigned long long minutes = (now_ns - s->started_ns) /
	    LOG_EVENTS_SAMPLE_NS;

	minutes = minutes > LOG_EVENTS_CLEAR ? minutes - LOG_EVENTS_CLEAR : 1;
	ui_format_count(count, sizeof(count), s->total);
	ui_format_bytes(free_text, sizeof(free_text), view->disk_free_bytes);
	switch (event) {
	case LOG_EVENT_DROPS:
		snprintf(line, size,
		    "capture: kernel drops stopped (%s dropped in %llu "
		    "minutes)",
		    count, minutes);
		break;
	case LOG_EVENT_WRITER:
		snprintf(line, size,
		    "database: writing again (%s packets lost in %llu minutes)",
		    count, minutes);
		break;
	case LOG_EVENT_DISK:
		snprintf(line, size, "disk: no longer low, %s free", free_text);
		break;
	case LOG_EVENT_PURGE:
		snprintf(line, size, "database: retention purge caught up");
		break;
	case LOG_EVENT_ADDRESSES:
		snprintf(line, size,
		    "addresses: all kept again (%s refused in %llu minutes)",
		    count, minutes);
		break;
	default:
		snprintf(line, size, "capture: packets arriving again, "
				     "after %llu minutes",
		    minutes);
		break;
	}
}

/* One sample of one condition: at most one line. */
static void
event_sample(struct log_events *e, enum log_event event, int active,
    uint64_t amount, const struct ui_health_view *view, uint64_t now_ns)
{
	struct log_event_state *s = &e->state[event];
	char line[160];

	if (active) {
		s->clear = 0;
		s->total += amount;
		if (s->active)
			return;
		s->active = 1;
		s->started_ns = now_ns;
		s->total = amount;
		line_bad(event, amount, view, line, sizeof(line));
		say(e, now_ns, LOG_WARNING, line);
		return;
	}
	if (!s->active || ++s->clear < LOG_EVENTS_CLEAR)
		return;
	s->active = 0;
	line_good(e, event, now_ns, view, line, sizeof(line));
	say(e, now_ns, LOG_INFO, line);
}

/* The day's one line: proof of life, and whatever is still unresolved. */
static void
say_daily(struct log_events *e, const struct ui_health_view *view)
{
	char packets[32], drops[32], lost[32], active[96] = "", line[256];
	int i;

	ui_format_count(packets, sizeof(packets),
	    rise(view->accounted, e->day_packets));
	ui_format_count(drops, sizeof(drops),
	    rise(view->bpf_drop, e->day_drops));
	ui_format_count(lost, sizeof(lost),
	    rise(view->lost_packets, e->day_lost));
	for (i = 0; i < LOG_EVENT_COUNT; i++) {
		if (!e->state[i].active)
			continue;
		strlcat(active, active[0] != '\0' ? ", " : "", sizeof(active));
		strlcat(active, event_names[i], sizeof(active));
	}
	snprintf(line, sizeof(line),
	    "daily: %s packets, %s dropped by the kernel, %s lost, %u days "
	    "kept; %s%s",
	    packets, drops, lost, view->retention_minutes / 1440,
	    active[0] != '\0' ? "active: " : "nothing active", active);
	e->emit(e->context, LOG_INFO, line);
	e->day_packets = view->accounted;
	e->day_drops = view->bpf_drop;
	e->day_lost = view->lost_packets;
}

static void
events_prime(struct log_events *e, const struct ui_health_view *view,
    int64_t day)
{
	e->primed = 1;
	e->drops = e->day_drops = view->bpf_drop;
	e->lost = e->day_lost = view->lost_packets;
	e->failures = view->commits_failed + view->dropped;
	e->refused = view->source_refused + view->source_failures +
	    view->source_rejections + view->asn_failures;
	e->packets = view->seen;
	e->day_packets = view->accounted;
	e->day = day;
}

void
log_events_check(struct log_events *e, const struct ui_health_view *view,
    uint64_t now_ns, time_t wall)
{
	int64_t day = (int64_t)wall / 86400;
	uint64_t failures = view->commits_failed + view->dropped;
	uint64_t refused = view->source_refused + view->source_failures +
	    view->source_rejections + view->asn_failures;
	uint64_t drops, lost, addresses, failed;

	if (e->primed && now_ns < e->next_ns)
		return;
	e->next_ns = now_ns + LOG_EVENTS_SAMPLE_NS - LOG_EVENTS_SLACK_NS;
	if (!e->primed) {
		events_prime(e, view, day);
		return;
	}
	drops = rise(view->bpf_drop, e->drops);
	lost = rise(view->lost_packets, e->lost);
	failed = rise(failures, e->failures);
	addresses = rise(refused, e->refused);
	if (view->seen > e->packets) {
		e->traffic = 1;
		e->silent = 0;
	} else if (e->traffic)
		e->silent++;
	say_held(e, now_ns);
	event_sample(e, LOG_EVENT_DROPS, drops != 0, drops, view, now_ns);
	event_sample(e, LOG_EVENT_WRITER, failed != 0 || lost != 0, lost, view,
	    now_ns);
	event_sample(e, LOG_EVENT_DISK, view->disk_low, 0, view, now_ns);
	event_sample(e, LOG_EVENT_PURGE, view->purge_behind, 0, view, now_ns);
	event_sample(e, LOG_EVENT_ADDRESSES, addresses != 0, addresses, view,
	    now_ns);
	event_sample(e, LOG_EVENT_TRAFFIC, e->silent >= LOG_EVENTS_SILENT, 0,
	    view, now_ns);
	e->drops = view->bpf_drop;
	e->lost = view->lost_packets;
	e->failures = failures;
	e->refused = refused;
	e->packets = view->seen;
	if (day != e->day) {
		e->day = day;
		say_daily(e, view);
	}
}
