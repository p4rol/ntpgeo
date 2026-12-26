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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/day_ring.h"
#include "../src/observability_stats.h"

static void
test_rates(void)
{
	uint64_t t;
	struct obs_rate rate = {0};
	struct obs_rate_view view;
	obs_rate_add(&rate, 100, 10);
	view = obs_rate_read(&rate, 100);
	assert(
	    view.total == 10 && view.counts[0] == 0 && view.peak_minute == 0);
	assert(view.current_count == 0);
	view = obs_rate_read(&rate, 101);
	assert(view.counts[0] == 10 && view.peak_minute == 10 &&
	    view.peak_tick == 101);
	assert(view.current_count == 10);
	obs_rate_add(&rate, 159, 20);
	view = obs_rate_read(&rate, 160);
	assert(view.counts[0] == 30 && view.peak_minute == 30 &&
	    view.peak_tick == 160);
	obs_rate_add(&rate, 160, 3);
	view = obs_rate_read(&rate, 161);
	assert(view.counts[0] == 23 && view.counts[1] == 33 &&
	    view.peak_minute == 30);
	view = obs_rate_read(&rate, 10000);
	assert(
	    view.counts[0] == 0 && view.counts[1] == 0 && view.counts[2] == 0);
	assert(view.current_count == 0);
	assert(view.total == 33 && view.peak_minute == 30);
	obs_rate_add(&rate, 10000, 7);
	view = obs_rate_read(&rate, 10001);
	assert(view.counts[0] == 7 && view.counts[2] == 7 && view.total == 40);
	/*
	 * Compare every boundary/rollover/peak to an independent count oracle.
	 */
	memset(&rate, 0, sizeof(rate));
	uint64_t history[10000] = {0}, peak = 0, peak_tick = 0, total = 0;
	for (t = 0; t < 10000; t++) {
		int w;
		uint64_t count = t % 97 < 3 ? t % 13 + 1 : 0;
		if (count)
			obs_rate_add(&rate, t, count);
		history[t] = count;
		total += count;
		view = obs_rate_read(&rate, t + 1);
		assert(view.current_count == count);
		for (w = 0; w < 3; w++) {
			uint64_t s;
			uint64_t sum = 0, width = obs_windows[w];
			for (s = t + 1 > width ? t + 1 - width : 0; s <= t; s++)
				sum += history[s];
			assert(view.counts[w] == sum);
			if (w == 0 && sum > peak) {
				peak = sum;
				peak_tick = t + 1;
			}
		}
		assert(view.total == total && view.peak_minute == peak &&
		    view.peak_tick == peak_tick);
	}
}

static void
test_activity(void)
{
	size_t i;
	int w;
	struct obs_bin bins[OBS_LAST_SLOTS] = {0};
	uint64_t *last = calloc(100000, sizeof(*last));
	assert(last != NULL);
	for (i = 0; i < 100000; i++) {
		last[i] = 100;
		obs_bin_add(bins, OBS_LAST_SLOTS, 100, 1);
	}
	assert(obs_bin_sum(bins, OBS_LAST_SLOTS, 399, 300) == 100000);
	assert(obs_bin_sum(bins, OBS_LAST_SLOTS, 400, 300) == 0);
	for (i = 0; i < 50000; i++) {
		obs_bin_remove(bins, OBS_LAST_SLOTS, last[i]);
		obs_bin_add(bins, OBS_LAST_SLOTS, 400, 1);
		last[i] = 400;
	}
	assert(obs_bin_sum(bins, OBS_LAST_SLOTS, 400, 300) == 50000);
	assert(obs_bin_sum(bins, OBS_LAST_SLOTS, 3700, 3600) == 50000);
	for (w = 0; w < OBS_WINDOWS; w++) {
		uint64_t measured;
		uint64_t active = 0, departed = 0;
		for (i = 0; i < 100000; i++) {
			uint64_t age = 400 - last[i];
			if (age < obs_windows[w])
				active++;
			else if (age < (uint64_t)obs_windows[w] * 2)
				departed++;
		}
		measured =
		    obs_bin_sum(bins, OBS_LAST_SLOTS, 400, obs_windows[w]);
		assert(measured == active);
		assert(obs_bin_sum(bins, OBS_LAST_SLOTS, 400,
			   (uint64_t)obs_windows[w] * 2) -
			measured ==
		    departed);
	}
	/*
	 * Tag reuse: removal of an expired source must not decrement a new
	 * cohort.
	 */
	obs_bin_add(bins, OBS_LAST_SLOTS, 7301, 999);
	obs_bin_remove(bins, OBS_LAST_SLOTS, 100);
	assert(bins[100 % OBS_LAST_SLOTS].count == 999);
	assert(obs_bin_sum(bins, OBS_LAST_SLOTS, 7301, 60) == 999);
	assert(obs_bin_sum(bins, OBS_LAST_SLOTS, 100000, 3600) == 0);
	free(last);
}

static void
test_buckets(void)
{
	const uint64_t request_edges[] = {1, 2, 5, 6, 20, 21, 100, 101, 1000,
	    1001, 10000, 10001};
	const int expected[] = {0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6};
	for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); i++)
		assert(obs_request_bucket(request_edges[i]) == expected[i]);
	for (int i = 1; i < OBS_LIFETIME_BUCKETS; i++) {
		assert(obs_lifetime_bucket(obs_lifetime_min[i] - 1) == i - 1);
		assert(obs_lifetime_bucket(obs_lifetime_min[i]) == i);
	}
	assert(strcmp(obs_request_labels[6], ">10000") == 0);
	assert(strcmp(obs_lifetime_labels[8], ">24h") == 0);
}

/*
 * The 24-hour rings: the window is this hour and the 23 before, an idle
 * stretch empties it, a slot is reused when its hour comes round, a full
 * count stays full, and hour 0 means unused.
 */
static void
test_day_ring(void)
{
	struct day_ring r;
	uint64_t sums[DAY_RING_LANES], h = 490000;
	int i;

	memset(&r, 0, sizeof(r));
	day_ring_sums(&r, h, sums);
	assert(day_ring_packets(sums) == 0 && sums[0] == 0);
	day_ring_sums(NULL, h, sums);
	assert(sums[0] == 0);
	for (i = 0; i < 48; i++) {
		day_ring_add(&r, h + (uint64_t)i, 4);
		day_ring_add(&r, h + (uint64_t)i, DAY_RING_REQUESTS);
	}
	day_ring_sums(&r, h + 47, sums);
	assert(sums[4] == 24 && sums[DAY_RING_REQUESTS] == 24 && sums[1] == 0);
	/* An hour later one fewer; a day later none, nor any in the future. */
	day_ring_sums(&r, h + 48, sums);
	assert(sums[4] == 23);
	day_ring_sums(&r, h + 47 + 24, sums);
	assert(sums[4] == 0);
	day_ring_sums(&r, h + 20, sums);
	assert(sums[4] == 0);
	/* A slot's next use forgets its last day's count. */
	day_ring_add(&r, h + 48, 2);
	day_ring_sums(&r, h + 48, sums);
	assert(sums[2] == 1 && sums[4] == 23 && day_ring_packets(sums) == 24);
	/* Saturated, not wrapped; hour 0, a bad lane or NULL change nothing. */
	r.count[(h + 48) % DAY_RING_HOURS][2] = UINT32_MAX;
	day_ring_add(&r, h + 48, 2);
	assert(r.count[(h + 48) % DAY_RING_HOURS][2] == UINT32_MAX);
	day_ring_add(&r, 0, 1);
	day_ring_add(&r, h + 48, DAY_RING_LANES);
	day_ring_add(NULL, h, 1);
	day_ring_sums(&r, h + 48, sums);
	assert(sums[1] == 0 && sums[2] == UINT32_MAX);
}

int
main(void)
{
	test_rates();
	test_activity();
	test_buckets();
	test_day_ring();
	puts("ntpgeo observability ring tests passed (10000 rate ticks, 100000 "
	     "sources, idle/rollover/bucket edges)");
	return 0;
}
