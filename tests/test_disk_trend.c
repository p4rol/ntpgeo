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
 * The disk trend on its own: sampling once a minute, the rate over an hour
 * and a day, a plateau, growing free space, gaps, and too few samples.
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../src/disk_trend.h"

static struct disk_trend trend;

static void
reset(void)
{
	memset(&trend, 0, sizeof(trend));
}

int
main(void)
{
	double rate;
	time_t t, window;

	/* Too few samples, and less than 90% of an hour. */
	reset();
	assert(disk_trend_rate(&trend, DISK_TREND_HOUR, &rate) == -1);
	for (t = 0; t < 3000; t += 60)
		disk_trend_add(&trend, t, 1000000 - (uint64_t)t);
	assert(disk_trend_rate(&trend, DISK_TREND_HOUR, &rate) == -1);
	assert(disk_trend_best(&trend, &rate, &window) == -1 && window == 0);

	/* Samples within a minute of the last one are ignored. */
	disk_trend_add(&trend, 2950, 1);
	assert(trend.count == 50);

	/* One byte a second for two hours: the hour's rate. */
	reset();
	for (t = 0; t <= 7200; t += 60)
		disk_trend_add(&trend, t, 100000 - (uint64_t)t);
	assert(disk_trend_rate(&trend, DISK_TREND_HOUR, &rate) == 0 &&
	    rate == 1.0);
	assert(disk_trend_best(&trend, &rate, &window) == 0 &&
	    window == DISK_TREND_HOUR);

	/* A day and more: the day's rate, from the ring's oldest samples. */
	reset();
	for (t = 0; t <= 2 * DISK_TREND_DAY; t += 60)
		disk_trend_add(&trend, t, 10000000 - (uint64_t)t / 2);
	assert(trend.count == DISK_TREND_SLOTS);
	assert(disk_trend_best(&trend, &rate, &window) == 0 &&
	    window == DISK_TREND_DAY && rate == 0.5);

	/* A plateau is zero; growing free space is negative. */
	reset();
	for (t = 0; t <= 3600; t += 60)
		disk_trend_add(&trend, t, 5000);
	assert(disk_trend_rate(&trend, DISK_TREND_HOUR, &rate) == 0 &&
	    rate == 0.0);
	reset();
	for (t = 0; t <= 3600; t += 60)
		disk_trend_add(&trend, t, 5000 + (uint64_t)t);
	assert(disk_trend_rate(&trend, DISK_TREND_HOUR, &rate) == 0 &&
	    rate == -1.0);

	/* A gap: two samples an hour apart still cover the hour. */
	reset();
	disk_trend_add(&trend, 0, 7200);
	disk_trend_add(&trend, 3600, 3600);
	assert(disk_trend_rate(&trend, DISK_TREND_HOUR, &rate) == 0 &&
	    rate == 1.0);

	puts("disk trend tests passed: sampling, hour and day rates, plateau, "
	     "growth, gaps");
	return 0;
}
