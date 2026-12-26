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
#ifndef OBSERVABILITY_STATS_H
#define OBSERVABILITY_STATS_H

#include <stddef.h>
#include <stdint.h>

#define OBS_RATE_SLOTS 901
#define OBS_SOURCE_SLOTS 3601
#define OBS_LAST_SLOTS 7201
#define OBS_ASN_SLOTS 301
#define OBS_WINDOWS 5
#define OBS_REQUEST_BUCKETS 7
#define OBS_LIFETIME_BUCKETS 9

static const unsigned int obs_windows[OBS_WINDOWS] = {60, 300, 900, 1800, 3600};
static const char *const obs_request_labels[OBS_REQUEST_BUCKETS] = {"1", "2-5",
    "6-20", "21-100", "101-1000", "1001-10000", ">10000"};
static const uint64_t obs_lifetime_min[OBS_LIFETIME_BUCKETS] = {0, 60, 300, 900,
    1800, 3600, 21600, 43200, 86401};
static const char *const obs_lifetime_labels[OBS_LIFETIME_BUCKETS] = {"<1m",
    "1-5m", "5-15m", "15-30m", "30-60m", "1-6h", "6-12h", "12-24h", ">24h"};

struct obs_bin {
	uint64_t tick, count;
};

struct obs_rate {
	struct obs_bin bins[OBS_RATE_SLOTS];
	uint64_t last_tick, minute_count, peak_minute, peak_tick, total;
};

struct obs_rate_view {
	uint64_t counts[3], current_count, peak_minute, peak_tick, total;
};

struct obs_observation {
	/* valid mode 3, then successfully accounted data */
	struct obs_rate rates[2];
	struct obs_bin last[OBS_LAST_SLOTS], first[OBS_SOURCE_SLOTS];
};

/*
 * Exact for quantized monotonic seconds: [asof - width + 1, asof], including
 * this second. Tags make reuse/idle expiry lazy. Callers own synchronization;
 * no helper allocates or retains packet times. Rate ticks must not decrease.
 */
static inline void
obs_bin_add(struct obs_bin *bins, size_t slots, uint64_t tick, uint64_t count)
{
	struct obs_bin *bin = &bins[tick % slots];
	if (bin->tick != tick) {
		bin->tick = tick;
		bin->count = 0;
	}
	bin->count += count;
}

static inline void
obs_bin_remove(struct obs_bin *bins, size_t slots, uint64_t tick)
{
	struct obs_bin *bin = &bins[tick % slots];
	if (bin->tick == tick && bin->count != 0)
		bin->count--;
}

static inline uint64_t
obs_bin_sum(const struct obs_bin *bins, size_t slots, uint64_t asof,
    uint64_t width)
{
	size_t i;
	uint64_t total = 0;
	for (i = 0; i < slots; i++)
		if (bins[i].tick <= asof && asof - bins[i].tick < width)
			total += bins[i].count;
	return total;
}

static inline void
obs_rate_add(struct obs_rate *rate, uint64_t tick, uint64_t count)
{
	if (tick > rate->last_tick) {
		uint64_t t;
		if (rate->minute_count > rate->peak_minute) {
			rate->peak_minute = rate->minute_count;
			rate->peak_tick = rate->last_tick + 1;
		}
		if (tick - rate->last_tick >= 60)
			rate->minute_count = 0;
		else
			for (t = rate->last_tick + 1; t <= tick; t++) {
				const struct obs_bin *old;
				if (t < 60)
					continue;
				old = &rate->bins[(t - 60) % OBS_RATE_SLOTS];
				if (old->tick == t - 60)
					rate->minute_count -= old->count;
			}
		rate->last_tick = tick;
	}
	obs_bin_add(rate->bins, OBS_RATE_SLOTS, tick, count);
	rate->total += count;
	rate->minute_count += count;
}

static inline struct obs_rate_view
obs_rate_read(const struct obs_rate *rate, uint64_t asof)
{
	int i;
	struct obs_rate_view view = {0};
	/* Rates use completed seconds only: [asof - width, asof). */
	for (i = 0; i < 3; i++)
		if (asof != 0)
			view.counts[i] = obs_bin_sum(rate->bins, OBS_RATE_SLOTS,
			    asof - 1, obs_windows[i]);
	if (asof != 0)
		view.current_count =
		    obs_bin_sum(rate->bins, OBS_RATE_SLOTS, asof - 1, 1);
	view.total = rate->total;
	view.peak_minute = rate->peak_minute;
	view.peak_tick = rate->peak_tick;
	if (rate->last_tick < asof && rate->minute_count > view.peak_minute) {
		view.peak_minute = rate->minute_count;
		view.peak_tick = rate->last_tick + 1;
	}
	return view;
}

static inline int
obs_request_bucket(uint64_t count)
{
	return count <= 1  ? 0 :
	    count <= 5     ? 1 :
	    count <= 20    ? 2 :
	    count <= 100   ? 3 :
	    count <= 1000  ? 4 :
	    count <= 10000 ? 5 :
			     6;
}

static inline int
obs_lifetime_bucket(uint64_t seconds)
{
	int i;
	for (i = OBS_LIFETIME_BUCKETS - 1; i > 0; i--)
		if (seconds >= obs_lifetime_min[i])
			return i;
	return 0;
}

#endif
