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
#include <assert.h>
#include <math.h>
#include <stdio.h>

#include "../src/capture_schedule.h"

#define MS 1000000ULL
#define SECOND 1000000000ULL

/* Drive the same begin/result/continuation decisions used by run_capture. */
static unsigned int
service(struct capture_schedule *s, uint64_t *now, int ready,
    const int *results, unsigned int count, uint64_t batch_duration)
{
	uint64_t start = *now;
	unsigned int batches = 0;
	if (!capture_schedule_due(s, *now, ready))
		return 0;
	capture_schedule_begin(s, *now);
	do {
		assert(batches < count);
		capture_schedule_result(s, results[batches++]);
		*now += batch_duration;
	} while (capture_schedule_continue(s, batches, start, *now));
	return batches;
}

static void
test_timer_and_idle(void)
{
	int tick;
	struct capture_schedule s;
	uint64_t now = SECOND;
	const int empty[] = {0};
	capture_schedule_init(&s, now, 0);
	assert(service(&s, &now, 0, empty, 1, 0) == 1);
	assert(!s.capture_pending);
	assert(capture_schedule_timeout(&s, now, 0, 0) == 50);
	/*
	 * No selectable fd and a selectable fd without readiness take this
	 * path.
	 */
	for (tick = 0; tick < 20; tick++) {
		assert(service(&s, &now, 0, empty, 1, 0) == 0);
		now += (uint64_t)capture_schedule_timeout(&s, now, 0, 0) * MS;
		assert(service(&s, &now, 0, empty, 1, 0) == 1);
		(void)capture_schedule_sample(&s, now, 0);
		assert(capture_schedule_timeout(&s, now, 0, 0) == 50);
	}
	/* Readiness can service capture earlier than the timer. */
	now += MS;
	assert(service(&s, &now, 1, empty, 1, 0) == 1);
}

static void
test_retained_packets(void)
{
	struct capture_schedule s;
	uint64_t now = SECOND;
	const int retained[] = {CAPTURE_BATCH, CAPTURE_BATCH, 17};
	capture_schedule_init(&s, now, 0);
	assert(service(&s, &now, 1, retained, 3, MS) == 3);
	assert(!s.capture_pending);
	assert(capture_schedule_timeout(&s, now, 0, 0) == 47);
	assert(service(&s, &now, 0, retained, 3, MS) == 0);
	capture_schedule_init(&s, now, 0);
	assert(service(&s, &now, 1, retained, 3, 3 * MS) == 2);
	assert(s.capture_pending);
	assert(capture_schedule_timeout(&s, now, 0, 0) == 0);
	assert(service(&s, &now, 0, retained + 2, 1, MS) == 1);
	assert(!s.capture_pending);
	assert(capture_schedule_timeout(&s, now, 0, 0) > 0);
}

static void
test_work_limits(void)
{
	struct capture_schedule s;
	uint64_t now = SECOND;
	const int full[] = {CAPTURE_BATCH, CAPTURE_BATCH, CAPTURE_BATCH,
	    CAPTURE_BATCH};
	const int tail[] = {23};
	capture_schedule_init(&s, now, 0);
	assert(service(&s, &now, 0, full, 4, MS) == 4);
	assert(s.capture_pending);
	assert(capture_schedule_timeout(&s, now, 0, 0) == 0);
	assert(service(&s, &now, 0, full, 4, MS) == 4);
	assert(s.capture_pending);
	assert(service(&s, &now, 0, tail, 1, MS) == 1);
	assert(!s.capture_pending);
	assert(capture_schedule_timeout(&s, now, 0, 0) > 0);

	capture_schedule_init(&s, now, 0);
	assert(service(&s, &now, 0, full, 4, 3 * MS) == 2);
	assert(s.capture_pending);
	assert(capture_schedule_timeout(&s, now, 0, 0) == 0);
	/* The budget is cooperative: a single slow batch is not interrupted. */
	assert(service(&s, &now, 0, full, 4, 8 * MS) == 1);
	assert(s.capture_pending);
	assert(service(&s, &now, 0, tail, 1, MS) == 1);
	assert(!s.capture_pending);
	assert(capture_schedule_timeout(&s, now, 0, 0) > 0);

	capture_schedule_result(&s, CAPTURE_BATCH);
	assert(!capture_schedule_continue(&s, 1, now, now + 5 * MS));
	assert(s.capture_pending);
	capture_schedule_result(&s, -1);
	assert(!s.capture_pending);
}

static void
test_monotonic_deadlines(void)
{
	struct capture_schedule s;
	uint64_t now = 99 * SECOND + 980 * MS;
	capture_schedule_init(&s, now, 0);
	capture_schedule_begin(&s, now);
	assert(capture_schedule_redraw(&s, now, 0, SECOND));
	/* The service deadline crosses a seconds boundary without wall time. */
	assert(capture_schedule_timeout(&s, now, 1, 0) == 50);
	assert(!capture_schedule_due(&s, now + 49 * MS, 0));
	assert(capture_schedule_due(&s, now + 50 * MS, 0));
	assert(capture_schedule_timeout(&s, now + 50 * MS - 1, 1, 0) == 1);
	s.redraw_deadline = now + 7 * MS;
	assert(capture_schedule_timeout(&s, now, 1, 0) == 7);
	assert(capture_schedule_timeout(&s, now, 0, 0) == 50);
	assert(capture_schedule_timeout(&s, now, 1, 1) == 0);
	s.rate_time = now - SECOND + 3 * MS;
	assert(capture_schedule_timeout(&s, now, 1, 0) == 3);
}

static void
test_rate_and_navigation(void)
{
	int i;
	struct capture_schedule s;
	uint64_t start = SECOND, now;
	capture_schedule_init(&s, start, 100);
	assert(capture_schedule_redraw(&s, start, 0, 2 * SECOND));
	for (i = 1; i < 10; i++) {
		now = start + (uint64_t)i * 100 * MS;
		assert(capture_schedule_redraw(&s, now, 1, 2 * SECOND));
		assert(
		    !capture_schedule_sample(&s, now, 100 + (uint64_t)i * 10));
		assert(s.rate_time == start && s.rate_total == 100);
		assert(s.redraw_deadline == start + 2 * SECOND);
	}
	assert(capture_schedule_sample(&s, start + SECOND, 200));
	assert(s.instant_qps == 100.0);
	assert(capture_schedule_redraw(&s, start + SECOND + MS, 1, 2 * SECOND));
	assert(s.instant_qps == 100.0);
	/*
	 * Delayed samples divide by actual elapsed time, not the nominal
	 * period.
	 */
	assert(capture_schedule_sample(&s, start + 3 * SECOND, 500));
	assert(s.instant_qps == 150.0);
	assert(capture_schedule_sample(&s, start + 4 * SECOND, 500));
	assert(s.instant_qps == 0.0);
	assert(capture_schedule_sample(&s, start + 5 * SECOND, 10));
	assert(s.instant_qps == 0.0);
}

static void
test_delivery_lag(void)
{
	assert(capture_delivery_lag_ms(10.5, 10.0) == 500.0);
	assert(capture_delivery_lag_ms(10.0, 11.0) == 0.0);
	assert(capture_delivery_lag_ms(1000.0, 0.0) == 60000.0);
	assert(capture_delivery_lag_ms(NAN, 0.0) == 0.0);
}

int
main(void)
{
	test_timer_and_idle();
	test_retained_packets();
	test_work_limits();
	test_monotonic_deadlines();
	test_rate_and_navigation();
	test_delivery_lag();
	puts("ntpgeo capture scheduling tests passed");
	return 0;
}
