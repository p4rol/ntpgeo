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
#ifndef POLLING_STATS_H
#define POLLING_STATS_H

#include <stdint.h>

#define POLL_BINS 11
#define POLL_COHORTS 5
#define POLL_COMMON 8
#define POLL_FORMAT_VERSION 1
#define POLL_MAX_SECONDS 86400.0
#define POLL_LATE_SECONDS 5.0
#define POLL_DIRTY_CAPACITY 4096
#define POLL_WORK_BATCH 256
#define POLL_SCAN_SLOTS 2048
#define POLL_WORK_ROUNDS 8

enum poll_confidence {
	POLL_SAME_SECOND = 1,
	POLL_REVERSED = 2,
	POLL_LATE = 4,
	POLL_CAPTURE_GAP = 8,
	POLL_OVERLONG = 16
};

static const double poll_upper[POLL_BINS - 1] = {8, 16, 32, 64, 128, 256, 512,
    1024, 2048, 3600};
static const char *const poll_ranges[POLL_BINS] = {"<8s", "[8,16)s", "[16,32)s",
    "[32,64)s", "[64,128)s", "[128,256)s", "[256,512)s", "[512,1024)s",
    "[1024,2048)s", "[2048,3600)s", ">=3600s"};
static const unsigned int poll_nominal[POLL_COMMON] = {16, 32, 64, 128, 256,
    512, 1024, 2048};
static const char *const poll_cohort_labels[POLL_COHORTS] = {"All >=5r/4i",
    ">=5m >=5r", ">=15m >=5r", ">=30m >=10r", ">=1h >=10r"};

struct poll_source {
	uint64_t hist[POLL_BINS];
	double sums[POLL_BINS];
	uint64_t count;
	double sum, previous_client;
	uint64_t first_tick, last_tick, gap_epoch, revision, analyzed_ns;
	uint64_t vote_requests, vote_intervals;
	unsigned char have_previous, seen_client, dirty, queued, processing,
	    analyzed;
	unsigned char flags, vote_flags, vote_mask;
	signed char vote_bin, vote_common;
};

struct poll_input {
	uint64_t hist[POLL_BINS];
	double sums[POLL_BINS];
	uint64_t count, requests, first_tick, last_tick, revision;
	unsigned char flags;
};

struct poll_vote {
	unsigned char mask, flags;
	signed char bin, common;
};

struct poll_summary {
	uint64_t votes[POLL_COHORTS][POLL_BINS];
	uint64_t common[POLL_COHORTS][POLL_COMMON + 1];
	uint64_t low_confidence[POLL_COHORTS];
	uint64_t requests[POLL_COHORTS], intervals[POLL_COHORTS];
	uint64_t observations, client_sources, first, reversed, late, gap,
	    overlong, same_second;
	uint64_t gap_epoch, pending, overflows, reanalysis_passes,
	    analyzed_sources;
	uint64_t inferred_asof_ns, observed_asof_ns, scan_cursor;
	int rescan;
};

static inline int
poll_bin(double seconds)
{
	int i;
	for (i = 0; i < POLL_BINS - 1; i++)
		if (seconds < poll_upper[i])
			return i;
	return POLL_BINS - 1;
}

/*
 * Lower ordinal quantile, reported as its containing bucket, not an invented
 * millisecond midpoint. Histogram counts must sum to count.
 */
static inline int
poll_quantile(const uint64_t hist[POLL_BINS], uint64_t count,
    unsigned int percent)
{
	uint64_t rank;
	int i;
	if (count == 0 || percent > 100)
		return -1;
	rank = (count - 1) / 100 * percent + (count - 1) % 100 * percent / 100;
	for (i = 0; i < POLL_BINS; i++) {
		if (rank < hist[i])
			return i;
		rank -= hist[i];
	}
	return -1;
}

/*
 * Analysis only. The within-median-bin mean is an approximate representative,
 * not an exact median or a protocol fingerprint. No raw intervals are kept.
 */
static inline struct poll_vote
poll_infer(const struct poll_input *input)
{
	int bin;
	int i;
	struct poll_vote vote = {0, input->flags, -1, -1};
	if (input->requests < 5 || input->count < 4)
		return vote;
	bin = poll_quantile(input->hist, input->count, 50);
	if (bin < 0)
		return vote;
	vote.bin = (signed char)bin;
	vote.mask = 1;
	uint64_t span = input->last_tick - input->first_tick;
	if (span >= 300)
		vote.mask |= 2;
	if (span >= 900)
		vote.mask |= 4;
	if (input->requests >= 10 && span >= 1800)
		vote.mask |= 8;
	if (input->requests >= 10 && span >= 3600)
		vote.mask |= 16;
	double representative = input->sums[bin] / (double)input->hist[bin];
	for (i = 0; i < POLL_COMMON; i++)
		if (representative >= 0.9 * poll_nominal[i] &&
		    representative <= 1.1 * poll_nominal[i]) {
			vote.common = (signed char)i;
			break;
		}
	return vote;
}

#endif
