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
#ifndef NTPGEO_ANALYSIS_SNAPSHOT_H
#define NTPGEO_ANALYSIS_SNAPSHOT_H

#include "analysis_types.h"
#include "source_capacity.h"

struct analysis_result {
	unsigned int references; /* the publication and each holder */
	unsigned char heap_owned;
	struct live_source *sources;
	size_t source_count;
	uint64_t source_total;
	struct live_asn *asns;
	size_t asn_count;
	size_t asn_total;
	struct mem_country countries[NCOUNTRY];
	uint64_t requests, active, intervals,
	    request_buckets[OBS_REQUEST_BUCKETS];
	uint64_t bucket_requests[OBS_REQUEST_BUCKETS],
	    bucket_packets[OBS_REQUEST_BUCKETS];
	uint64_t lifetime[OBS_LIFETIME_BUCKETS], hist[HIST_BINS];
	struct obs_country country_stats[NCOUNTRY];
	/*
	 * Per kind, cloud_kinds slots each (0 is none; 0 slots without kinds,
	 * the arrays NULL): counts, control and private packets, and by
	 * country slot (as countries[]). Heap-owned with the snapshot.
	 */
	size_t cloud_kinds;
	struct cloud_stats *clouds;
	uint64_t *cloud_nondata;
	struct cloud_country_stats (*cloud_countries)[NCOUNTRY];
	/* Registration beside location, by located country slot. */
	int registry_loaded;
	struct registry_located registry[NCOUNTRY];
	/* Packets from global addresses looked up; those unallocated. */
	uint64_t registry_checked, registry_unallocated;
	/*
	 * Each kind's busiest regions, CLOUD_REGION_TOP at most, kind by kind:
	 * cloud_region_rows of them.
	 */
	struct cloud_region_row *cloud_regions;
	size_t cloud_region_rows;
	struct phase4_stats phase4;
	struct obs_rate_view rates[2];
	uint64_t active_windows[OBS_WINDOWS], new_windows[OBS_WINDOWS],
	    departed_windows[OBS_WINDOWS];
	uint64_t asof_ns, start_ns, mode3_requests;
	uint64_t source_concentration[6];
	uint64_t country_top2, country_top5, country_count;
	int source_concentration_ready;
	uint32_t source_concentration_mask;
	double interval_sum;
	struct poll_summary polling;
	uint64_t live_v4, live_v6, live_unknown;
	uint64_t source_tracking_alloc_failures;
	uint64_t source_limit_rejections;
	uint64_t asn_unknown, asn_tracking_alloc_failures;
	uint64_t asn_malformed_rows, asn_unrouted_rows;
	time_t completed_at;
	double duration_ms;
};

static inline int
analysis_sources_complete(const struct analysis_result *snapshot)
{
	return source_tracking_complete(snapshot
					    ->source_tracking_alloc_failures,
	    snapshot->source_limit_rejections);
}

struct analysis_publication {
	struct analysis_result **published;
	uint64_t generation;
};

struct analysis_result *analysis_snapshot_acquire(
    struct analysis_publication *);
void analysis_snapshot_release(struct analysis_result *);
int analysis_snapshot_publish(struct analysis_publication *,
    struct analysis_result *);
uint64_t analysis_snapshot_generation(const struct analysis_publication *);

#endif
