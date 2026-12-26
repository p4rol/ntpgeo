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
#ifndef CAPTURE_SCHEDULE_H
#define CAPTURE_SCHEDULE_H

#include <limits.h>
#include <stdint.h>

/* A full message from the capture process (CAPTURE_CHANNEL_MAX_RECORDS). */
#define CAPTURE_BATCH 256
#define CAPTURE_MAX_BATCHES 4U
#define CAPTURE_SERVICE_NS 50000000ULL
#define CAPTURE_BUDGET_NS 5000000ULL
#define RATE_SAMPLE_NS 1000000000ULL

/* All deadlines and elapsed times use CLOCK_MONOTONIC nanoseconds. */
struct capture_schedule {
	uint64_t service_deadline, redraw_deadline;
	uint64_t rate_time, rate_total;
	double instant_qps;
	int capture_pending;
};

static inline void
capture_schedule_init(struct capture_schedule *s, uint64_t now, uint64_t total)
{
	s->service_deadline = s->redraw_deadline = now;
	s->rate_time = now;
	s->rate_total = total;
	s->instant_qps = 0.0;
	s->capture_pending = 0;
}

static inline int
capture_schedule_timeout(const struct capture_schedule *s, uint64_t now,
    int live, int redraw_requested)
{
	uint64_t deadline = s->service_deadline, ms;
	if (s->capture_pending || (live && redraw_requested))
		return 0;
	if (live && s->redraw_deadline < deadline)
		deadline = s->redraw_deadline;
	if (s->rate_time + RATE_SAMPLE_NS < deadline)
		deadline = s->rate_time + RATE_SAMPLE_NS;
	if (now >= deadline)
		return 0;
	/* Round up so sub-millisecond deadlines do not busy-poll. */
	ms = (deadline - now + 999999ULL) / 1000000ULL;
	return ms > INT_MAX ? INT_MAX : (int)ms;
}

static inline int
capture_schedule_due(const struct capture_schedule *s, uint64_t now, int ready)
{
	return ready || s->capture_pending || now >= s->service_deadline;
}

static inline void
capture_schedule_begin(struct capture_schedule *s, uint64_t now)
{
	s->service_deadline = now + CAPTURE_SERVICE_NS;
}

static inline void
capture_schedule_result(struct capture_schedule *s, int result)
{
	s->capture_pending = result == CAPTURE_BATCH;
}

static inline int
capture_schedule_continue(const struct capture_schedule *s,
    unsigned int batches, uint64_t start, uint64_t now)
{
	return s->capture_pending && batches < CAPTURE_MAX_BATCHES &&
	    now - start < CAPTURE_BUDGET_NS;
}

static inline int
capture_schedule_sample(struct capture_schedule *s, uint64_t now,
    uint64_t total)
{
	if (now - s->rate_time < RATE_SAMPLE_NS)
		return 0;
	s->instant_qps = total >= s->rate_total ?
	    (double)(total - s->rate_total) * 1000000000.0 /
		(double)(now - s->rate_time) :
	    0.0;
	s->rate_time = now;
	s->rate_total = total;
	return 1;
}

static inline int
capture_schedule_redraw(struct capture_schedule *s, uint64_t now, int requested,
    uint64_t interval)
{
	int due = now >= s->redraw_deadline;
	if (due)
		s->redraw_deadline = now + interval;
	return requested || due;
}

/* Realtime packet timestamps are diagnostic only, never scheduling inputs. */
static inline double
capture_delivery_lag_ms(double realtime, double timestamp)
{
	double lag = (realtime - timestamp) * 1000.0;
	if (!(lag > 0.0))
		return 0.0;
	return lag > 60000.0 ? 60000.0 : lag;
}

#endif
