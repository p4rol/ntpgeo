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
#ifndef NTPGEO_DISK_TREND_H
#define NTPGEO_DISK_TREND_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

/*
 * Free space on the database's file system, sampled once a minute for a
 * day, and how fast it shrinks: the time until the file system is full.
 * Free space, not the file's size, so anything else filling the disk
 * counts, and a plateau (retention) shows by itself.
 */
#define DISK_TREND_SLOTS (24 * 60 + 1)
#define DISK_TREND_HOUR 3600
#define DISK_TREND_DAY 86400

struct disk_trend {
	time_t when[DISK_TREND_SLOTS];
	uint64_t free[DISK_TREND_SLOTS];
	size_t next, count;
};

/* Keeps a sample at most once a minute; older or same-minute ones go. */
static inline void
disk_trend_add(struct disk_trend *t, time_t when, uint64_t free_bytes)
{
	size_t last;

	if (t->count != 0) {
		last = (t->next + DISK_TREND_SLOTS - 1) % DISK_TREND_SLOTS;
		if (when - t->when[last] < 60)
			return;
	}
	t->when[t->next] = when;
	t->free[t->next] = free_bytes;
	t->next = (t->next + 1) % DISK_TREND_SLOTS;
	if (t->count < DISK_TREND_SLOTS)
		t->count++;
}

/*
 * How fast free space fell over the last window seconds, in bytes a second
 * (negative when it grew). 0, or -1 while the samples cover less than 90%
 * of the window.
 */
static inline int
disk_trend_rate(const struct disk_trend *t, time_t window, double *rate)
{
	size_t i, index, latest, oldest;
	time_t span;

	if (t->count < 2)
		return -1;
	latest = (t->next + DISK_TREND_SLOTS - 1) % DISK_TREND_SLOTS;
	oldest = latest;
	for (i = 1; i < t->count; i++) {
		index = (latest + DISK_TREND_SLOTS - i) % DISK_TREND_SLOTS;
		if (t->when[latest] - t->when[index] > window)
			break;
		oldest = index;
	}
	span = t->when[latest] - t->when[oldest];
	if (span <= 0 || span < window / 10 * 9)
		return -1;
	*rate =
	    ((double)t->free[oldest] - (double)t->free[latest]) / (double)span;
	return 0;
}

/*
 * The rate to use: the day's once it covers a day, otherwise the hour's.
 * Sets *window to the seconds it covers, or 0 while measuring.
 */
static inline int
disk_trend_best(const struct disk_trend *t, double *rate, time_t *window)
{
	if (disk_trend_rate(t, DISK_TREND_DAY, rate) == 0) {
		*window = DISK_TREND_DAY;
		return 0;
	}
	if (disk_trend_rate(t, DISK_TREND_HOUR, rate) == 0) {
		*window = DISK_TREND_HOUR;
		return 0;
	}
	*window = 0;
	return -1;
}

#endif
