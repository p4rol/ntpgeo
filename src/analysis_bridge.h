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
#ifndef NTPGEO_ANALYSIS_BRIDGE_H
#define NTPGEO_ANALYSIS_BRIDGE_H

#include <stdint.h>
#include <time.h>

#include "accounting.h"
#include "analysis.h"
#include "analysis_snapshot.h"
#include "asn_table.h"
#include "diagnostics.h"
#include "poll_scheduler.h"
#include "snapshot_store.h"

/*
 * Analysis's side of the program: what it copies from live state, the
 * polling work it runs, its clock, the published snapshot the live view
 * reads, and its status for the Health page. It runs in the capture loop
 * (3.38.0).
 */
struct analysis_bridge {
	/* Wiring */
	struct accounting *accounting;
	struct poll_scheduler *polls;
	const struct asn_table *asn;
	/* The cloud ranges, for region names; NULL or empty when off. */
	const struct cloud_table *clouds;
	const uint64_t *capture_start_ns;
	const int *workers_stop; /* set once at shutdown */
	struct diagnostic_sink *diagnostics;
	int (*monotonic)(struct timespec *);
	time_t (*wall)(void);
	/* The published snapshot */
	struct analysis_result *published_analysis;
	struct analysis_publication analysis_publication;
	/* Status */
	time_t analysis_last_completed;
	double analysis_last_ms, analysis_highwater_ms;
	/* The peak pass's polling and copy parts. */
	double analysis_peak_polling_ms, analysis_peak_copy_ms;
	int analysis_updating;
	unsigned int analysis_reported_errors;
	struct analysis_runtime analysis_runtime_state;
};

/* The publication points into the bridge itself. */
#define ANALYSIS_BRIDGE_PUBLICATION(bridge) \
	{&(bridge).published_analysis, 0}

/* Initialises the runtime once; the capture loop then runs its passes. */
int analysis_bridge_prepare(struct analysis_bridge *);
struct analysis_result *analysis_bridge_acquire(struct analysis_bridge *);
void analysis_bridge_release(struct analysis_result *);

#endif
