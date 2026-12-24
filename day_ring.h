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
#ifndef NTPGEO_DAY_RING_H
#define NTPGEO_DAY_RING_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/*
 * Counts over the last 24 hours, kept by the hour: the side of a ratio whose
 * other side is a 24-hour count of addresses (Reqs/addr, Pkts/addr). Before
 * 3.86.0 those ratios divided counts since capture started by the addresses
 * of the last day, so they grew with uptime.
 *
 * Lane 0 counts mode-3 requests; lanes 1 to 4 count NTPv1 to NTPv4 data
 * packets, so together they hold every data packet. Hours are wall-clock
 * hours since the epoch, as the 24-hour record keeps time; a slot is emptied
 * when a later hour takes it, so idle hours cost nothing. The window is the
 * hour now and the 23 before it: within an hour of the record's 24 hours.
 * Hour 0 (1970) marks a slot never used.
 */
#define DAY_RING_HOURS 24
#define DAY_RING_LANES 5
#define DAY_RING_REQUESTS 0

struct day_ring {
	uint32_t hour[DAY_RING_HOURS];
	uint32_t count[DAY_RING_HOURS][DAY_RING_LANES];
};

/* One more in LANE at HOUR; a count that cannot grow stays at its most. */
static inline void
day_ring_add(struct day_ring *r, uint64_t hour, unsigned int lane)
{
	size_t i = (size_t)(hour % DAY_RING_HOURS);

	if (r == NULL || lane >= DAY_RING_LANES || hour == 0 ||
	    hour > UINT32_MAX)
		return;
	if (r->hour[i] != (uint32_t)hour) {
		r->hour[i] = (uint32_t)hour;
		memset(r->count[i], 0, sizeof(r->count[i]));
	}
	if (r->count[i][lane] != UINT32_MAX)
		r->count[i][lane]++;
}

/* Each lane's count in the 24 hours up to and including HOUR. */
static inline void
day_ring_sums(const struct day_ring *r, uint64_t hour,
    uint64_t sums[DAY_RING_LANES])
{
	size_t i, lane;

	memset(sums, 0, sizeof(uint64_t) * DAY_RING_LANES);
	if (r == NULL)
		return;
	for (i = 0; i < DAY_RING_HOURS; i++) {
		if (r->hour[i] == 0 || r->hour[i] > hour ||
		    hour - r->hour[i] >= DAY_RING_HOURS)
			continue;
		for (lane = 0; lane < DAY_RING_LANES; lane++)
			sums[lane] += r->count[i][lane];
	}
}

/* Data packets in SUMS: lanes 1 to 4, one per NTP version. */
static inline uint64_t
day_ring_packets(const uint64_t sums[DAY_RING_LANES])
{
	return sums[1] + sums[2] + sums[3] + sums[4];
}

#endif
