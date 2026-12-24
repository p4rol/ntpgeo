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
#ifndef ASSOCIATION_MODEL_H
#define ASSOCIATION_MODEL_H

#include "polling_stats.h"

#define ASSOCIATION_COHORT \
	2 /* >=15m, >=5 retained mode3 requests, >=4 intervals */
#define ASSOCIATION_MIN_SOURCES 30
#define ASSOCIATION_MIN_SECONDS 900
#define ASSOCIATION_MAX_SNAPSHOT_AGE_NS 5000000000ULL

enum association_status {
	ASSOCIATION_READY,
	ASSOCIATION_NO_SNAPSHOT,
	ASSOCIATION_PARTIAL,
	ASSOCIATION_STALE,
	ASSOCIATION_INCONSISTENT,
	ASSOCIATION_TOO_YOUNG,
	ASSOCIATION_TOO_FEW,
	ASSOCIATION_TRACKING_LOSS,
	ASSOCIATION_CAPTURE_GAP,
	ASSOCIATION_LOW_CONFIDENCE,
	ASSOCIATION_INSUFFICIENT_INTERVALS
};

struct association_range {
	int bin, open_upper;
	double lower, upper;
};

struct association_result {
	enum association_status status;
	uint64_t sources, requests, intervals;
	double seconds, qps;
	struct association_range scenarios[3];
};

static const char *const association_reasons[] = {"ready",
    "waiting for a post-start snapshot", "PARTIAL/stale inference backlog",
    "stale observed snapshot (>5s)", "inconsistent snapshot epoch",
    "capture session younger than 15m", "fewer than 30 qualified associations",
    "source tracking loss: cohort coverage incomplete",
    "known capture-loss epoch",
    "qualified cohort has low-confidence interval evidence",
    "insufficient qualified request/interval coverage"};

/*
 * Immutable same-epoch summary only. No all-traffic QPS, source scan, or point
 * device estimate. Output intervals are scenario brackets, not confidence CIs.
 */
static inline struct association_result
association_evaluate(const struct poll_summary *summary, uint64_t start_ns,
    uint64_t asof_ns, uint64_t now_ns, uint64_t tracking_failures)
{
	int b;
	int i;
	struct association_result result = {0};
	int c = ASSOCIATION_COHORT;
	result.status = ASSOCIATION_NO_SNAPSHOT;
	if (start_ns == 0 || asof_ns <= start_ns)
		return result;
	result.seconds = (double)(asof_ns - start_ns) / 1000000000.0;
	result.requests = summary->requests[c];
	result.intervals = summary->intervals[c];
	for (b = 0; b < POLL_BINS; b++)
		result.sources += summary->votes[c][b];
	if (summary->pending || summary->rescan)
		result.status = ASSOCIATION_PARTIAL;
	else if (now_ns < asof_ns ||
	    now_ns - asof_ns > ASSOCIATION_MAX_SNAPSHOT_AGE_NS)
		result.status = ASSOCIATION_STALE;
	else if (summary->observed_asof_ns != asof_ns)
		result.status = ASSOCIATION_INCONSISTENT;
	else if (result.seconds < ASSOCIATION_MIN_SECONDS)
		result.status = ASSOCIATION_TOO_YOUNG;
	else if (result.sources < ASSOCIATION_MIN_SOURCES)
		result.status = ASSOCIATION_TOO_FEW;
	else if (tracking_failures)
		result.status = ASSOCIATION_TRACKING_LOSS;
	else if (summary->gap_epoch)
		result.status = ASSOCIATION_CAPTURE_GAP;
	else if (summary->low_confidence[c])
		result.status = ASSOCIATION_LOW_CONFIDENCE;
	else if (result.requests / result.sources < 5 ||
	    result.intervals / result.sources < 4)
		result.status = ASSOCIATION_INSUFFICIENT_INTERVALS;
	else
		result.status = ASSOCIATION_READY;
	if (result.status != ASSOCIATION_READY)
		return result;
	result.qps = (double)result.requests / result.seconds;
	static const unsigned int percent[] = {25, 50, 90};
	for (i = 0; i < 3; i++) {
		int bin = poll_quantile(summary->votes[c], result.sources,
		    percent[i]);
		if (bin < 0) {
			result.status = ASSOCIATION_INSUFFICIENT_INTERVALS;
			return result;
		}
		result.scenarios[i].bin = bin;
		result.scenarios[i].lower =
		    result.qps * (bin == 0 ? 0.0 : poll_upper[bin - 1]);
		result.scenarios[i].open_upper = bin == POLL_BINS - 1;
		if (!result.scenarios[i].open_upper)
			result.scenarios[i].upper =
			    result.qps * poll_upper[bin];
	}
	return result;
}

#endif
