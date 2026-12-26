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
#include <string.h>

#include "../src/association_model.h"

static const uint64_t start = 1000000000000ULL, asof = 2800000000000ULL;

static struct poll_summary
qualified(int bin)
{
	struct poll_summary summary = {0};
	summary.votes[ASSOCIATION_COHORT][bin] = ASSOCIATION_MIN_SOURCES;
	summary.requests[ASSOCIATION_COHORT] = 300;
	summary.intervals[ASSOCIATION_COHORT] = 270;
	summary.observed_asof_ns = asof;
	return summary;
}

int
main(void)
{
	uint64_t young;
	int i;
	struct poll_summary s = qualified(4);
	struct association_result r =
	    association_evaluate(&s, start, asof, asof, 0);
	assert(r.status == ASSOCIATION_READY && r.sources == 30 &&
	    r.requests == 300);
	assert(r.qps == 300.0 / 1800.0 && r.scenarios[1].bin == 4);
	assert(r.scenarios[0].lower == r.qps * 64 &&
	    r.scenarios[2].upper == r.qps * 128);
	s = qualified(5);
	r = association_evaluate(&s, start, asof, asof, 0);
	assert(r.scenarios[1].lower == r.qps * 128 &&
	    r.scenarios[1].upper == r.qps * 256);
	s = qualified(10);
	r = association_evaluate(&s, start, asof, asof, 0);
	for (i = 0; i < 3; i++)
		assert(r.scenarios[i].open_upper &&
		    r.scenarios[i].lower == r.qps * 3600);
	s = qualified(0);
	r = association_evaluate(&s, start, asof, asof, 0);
	assert(r.scenarios[0].lower == 0 && r.scenarios[0].upper == r.qps * 8);
	s = qualified(4);
	s.votes[2][4] = 8;
	s.votes[2][5] = 14;
	s.votes[2][7] = 8;
	r = association_evaluate(&s, start, asof, asof, 0);
	assert(r.scenarios[0].bin == 4 && r.scenarios[1].bin == 5 &&
	    r.scenarios[2].bin == 7);
	s = qualified(4);
#define STATUS(expected)                                                \
	assert(association_evaluate(&s, start, asof, asof, 0).status == \
	    (expected))
	s.pending = 1;
	STATUS(ASSOCIATION_PARTIAL);
	s.pending = 0;
	s.rescan = 1;
	STATUS(ASSOCIATION_PARTIAL);
	s.rescan = 0;
	s.votes[2][4] = 29;
	STATUS(ASSOCIATION_TOO_FEW);
	s.votes[2][4] = 30;
	s.requests[2] = 149;
	STATUS(ASSOCIATION_INSUFFICIENT_INTERVALS);
	s.requests[2] = 300;
	s.intervals[2] = 119;
	STATUS(ASSOCIATION_INSUFFICIENT_INTERVALS);
	s.intervals[2] = 270;
	s.low_confidence[2] = 1;
	STATUS(ASSOCIATION_LOW_CONFIDENCE);
	s.low_confidence[2] = 0;
	s.gap_epoch = 1;
	STATUS(ASSOCIATION_CAPTURE_GAP);
	s.gap_epoch = 0;
	s.observed_asof_ns--;
	STATUS(ASSOCIATION_INCONSISTENT);
	s.observed_asof_ns = asof;
	assert(association_evaluate(&s, start, asof, asof, 1).status ==
	    ASSOCIATION_TRACKING_LOSS);
	assert(association_evaluate(&s, 0, asof, asof, 0).status ==
	    ASSOCIATION_NO_SNAPSHOT);
	assert(association_evaluate(&s, start, start, start, 0).status ==
	    ASSOCIATION_NO_SNAPSHOT);
	young = start + 899999999999ULL;
	s.observed_asof_ns = young;
	assert(association_evaluate(&s, start, young, young, 0).status ==
	    ASSOCIATION_TOO_YOUNG);
	uint64_t boundary = start + 900000000000ULL;
	s.observed_asof_ns = boundary;
	assert(association_evaluate(&s, start, boundary, boundary, 0).status ==
	    ASSOCIATION_READY);
	s.observed_asof_ns = asof;
	assert(association_evaluate(&s, start, asof, asof + 5000000000ULL, 0)
		   .status == ASSOCIATION_READY);
	assert(association_evaluate(&s, start, asof, asof + 5000000001ULL, 0)
		   .status == ASSOCIATION_STALE);
	assert(association_evaluate(&s, start, asof, asof - 1, 0).status ==
	    ASSOCIATION_STALE);
	/*
	 * Large derived associations are deliberately rounded, not exact
	 * counts.
	 */
	s.requests[2] = 123456789012ULL;
	r = association_evaluate(&s, start, asof, asof, 0);
	char bracket[64];
	snprintf(bracket, sizeof(bracket), "[%.2g, %.2g)", r.scenarios[1].lower,
	    r.scenarios[1].upper);
	assert(strcmp(bracket, "[4.4e+09, 8.8e+09)") == 0);
	assert(strcmp(association_reasons[ASSOCIATION_PARTIAL],
		   "PARTIAL/stale inference backlog") == 0);
	assert(ASSOCIATION_COHORT == 2 && ASSOCIATION_MIN_SOURCES == 30);
	puts("ntpgeo model unit tests passed: cohort/epoch/freshness/coverage "
	     "gates, quantile brackets, overflow and rounding");
	return 0;
}
