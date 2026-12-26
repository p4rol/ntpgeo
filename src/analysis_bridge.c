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
#include <string.h>

#include "analysis_bridge.h"

struct analysis_result *
analysis_bridge_acquire(struct analysis_bridge *b)
{
	return analysis_snapshot_acquire(&b->analysis_publication);
}

void
analysis_bridge_release(struct analysis_result *result)
{
	analysis_snapshot_release(result);
}

static int
stopped_adapter(void *context)
{
	struct analysis_bridge *b = context;
	return *b->workers_stop;
}

static int
poll_adapter(void *context, void *scratch, size_t size)
{
	struct analysis_bridge *b = context;
	if (size != POLL_WORK_BATCH * sizeof(struct poll_work))
		return -1;
	poll_scheduler_analyze(b->polls, b->accounting, scratch);
	return 0;
}

static int
capacity_adapter(void *context, size_t *source_count, size_t *asn_count)
{
	struct analysis_bridge *b = context;
	*source_count = b->accounting->live_top_heap_count;
	*asn_count = b->accounting->live_asn_count;
	return 0;
}

/* Keep both clocks in this translation unit for white-box fake-clock hooks. */
static int
clock_adapter(void *context, enum analysis_clock clock, struct timespec *value)
{
	struct analysis_bridge *b = context;
	if (clock == ANALYSIS_MONOTONIC)
		return b->monotonic(value);
	value->tv_sec = b->wall();
	value->tv_nsec = 0;
	return value->tv_sec == (time_t)-1 ? -1 : 0;
}

/*
 * Each provider's busiest regions, CLOUD_REGION_TOP at most, by packets:
 * an insertion into a short sorted list per region.
 */
static void
copy_cloud_regions(struct analysis_bridge *b, struct analysis_result *r)
{
	const struct cloud_table *t = b->clouds;
	const struct accounting *a = b->accounting;
	struct cloud_region_row *top;
	size_t region, n, i;
	int p;

	r->cloud_region_rows = 0;
	if (t == NULL || t->region_count == 0 ||
	    t->region_count != a->cloud_region_count ||
	    r->cloud_regions == NULL)
		return;
	for (p = CLOUD_NONE + 1; (size_t)p < r->cloud_kinds; p++) {
		top = &r->cloud_regions[r->cloud_region_rows];
		n = 0;
		for (region = t->region_first[p];
		    region < t->region_first[p + 1]; region++) {
			const struct cloud_stats *s =
			    &a->live_cloud_regions[region];

			if (s->packets == 0 ||
			    (n == CLOUD_REGION_TOP &&
				s->packets <= top[n - 1].stats.packets))
				continue;
			if (n < CLOUD_REGION_TOP)
				n++;
			for (i = n - 1;
			    i > 0 && top[i - 1].stats.packets < s->packets; i--)
				top[i] = top[i - 1];
			top[i].provider = (uint8_t)p;
			strlcpy(top[i].name, cloud_table_region_name(t, region),
			    sizeof(top[i].name));
			top[i].stats = *s;
		}
		r->cloud_region_rows += n;
	}
}

/*
 * The per-kind counts, into arrays the snapshot owns. Short of memory the
 * snapshot has no kinds figures (cloud_kinds 0); the rest stands.
 */
static void
copy_clouds(struct analysis_bridge *b, struct analysis_result *r)
{
	struct accounting *a = b->accounting;
	size_t kinds = a->cloud_kinds, p;
	uint64_t day[DAY_RING_LANES], hour = accounting_day_hour(a);

	r->cloud_kinds = 0;
	if (kinds == 0)
		return;
	if ((r->clouds = calloc(kinds, sizeof(*r->clouds))) == NULL ||
	    (r->cloud_nondata = calloc(kinds, sizeof(*r->cloud_nondata))) ==
		NULL ||
	    (r->cloud_countries = calloc(kinds,
		 sizeof(*r->cloud_countries))) == NULL ||
	    (r->cloud_regions = calloc((kinds - 1) * CLOUD_REGION_TOP,
		 sizeof(*r->cloud_regions))) == NULL) {
		free(r->clouds);
		free(r->cloud_nondata);
		free(r->cloud_countries);
		free(r->cloud_regions);
		r->clouds = NULL;
		r->cloud_nondata = NULL;
		r->cloud_countries = NULL;
		r->cloud_regions = NULL;
		return;
	}
	memcpy(r->clouds, a->live_clouds, kinds * sizeof(*r->clouds));
	for (p = 0; p < kinds && a->cloud_day != NULL; p++) {
		day_ring_sums(&a->cloud_day[p], hour, day);
		r->clouds[p].day_requests = day[DAY_RING_REQUESTS];
	}
	memcpy(r->cloud_nondata, a->live_cloud_nondata,
	    kinds * sizeof(*r->cloud_nondata));
	memcpy(r->cloud_countries, a->live_cloud_countries,
	    kinds * sizeof(*r->cloud_countries));
	r->cloud_kinds = kinds;
	copy_cloud_regions(b, r);
}

/*
 * Registration beside location per located country, with its three
 * busiest other registered countries.
 */
static void
copy_registry(const struct accounting *a, struct analysis_result *r)
{
	const uint64_t *row;
	size_t slot, c;
	int k, j;

	r->registry_loaded = a->registry_count != 0;
	r->registry_checked = a->registry_checked;
	r->registry_unallocated = a->registry_unallocated;
	memcpy(r->registry, a->live_registry, sizeof(r->registry));
	for (slot = 0; slot < NCOUNTRY; slot++) {
		struct registry_located *located = &r->registry[slot];

		memset(located->top, 0, sizeof(located->top));
		memset(located->top_packets, 0, sizeof(located->top_packets));
		if (a->live_registry_pairs == NULL || located->elsewhere == 0)
			continue;
		row = a->live_registry_pairs + slot * a->registry_count;
		for (c = 0; c < a->registry_count; c++) {
			if (row[c] <= located->top_packets[2])
				continue;
			for (k = 2;
			    k > 0 && row[c] > located->top_packets[k - 1]; k--)
				;
			for (j = 2; j > k; j--) {
				located->top_packets[j] =
				    located->top_packets[j - 1];
				memcpy(located->top[j], located->top[j - 1], 3);
			}
			located->top_packets[k] = row[c];
			memcpy(located->top[k], a->registry_codes + c * 3, 3);
		}
	}
}

static int
copy_adapter(void *context, struct analysis_result *r,
    struct obs_observation *observation, size_t source_buffer_capacity,
    size_t asn_capacity)
{
	size_t i;
	uint64_t hour;
	struct timespec asof;
	struct analysis_bridge *b = context;
	if (b->accounting->live_top_heap_count > source_buffer_capacity ||
	    b->accounting->live_asn_count > asn_capacity) {
		return ANALYSIS_COPY_RETRY;
	}
	if (clock_adapter(b, ANALYSIS_MONOTONIC, &asof) != 0) {
		return ANALYSIS_COPY_CLOCK_ERROR;
	}
	r->asof_ns =
	    (uint64_t)asof.tv_sec * 1000000000ULL + (uint64_t)asof.tv_nsec;
	r->start_ns = *b->capture_start_ns;
	r->mode3_requests = b->accounting->packet_counts.requests;
	memcpy(observation, &b->accounting->live_observation,
	    sizeof(*observation));
	memcpy(r->countries, b->accounting->live_mem, sizeof(r->countries));
	accounting_country_copy(b->accounting, r->country_stats);
	copy_clouds(b, r);
	copy_registry(b->accounting, r);
	accounting_phase4_copy(b->accounting, &r->phase4);
	r->requests = b->accounting->packets_accounted;
	r->source_total = b->accounting->live_source_store.count;
	r->live_v4 = b->accounting->packets_ipv4;
	r->live_v6 = b->accounting->packets_ipv6;
	r->live_unknown = b->accounting->live_unknown;
	r->source_tracking_alloc_failures =
	    b->accounting->source_tracking_alloc_failures;
	r->source_limit_rejections =
	    b->accounting->source_capacity.limit_rejections;
	r->asn_unknown = b->accounting->asn_unknown;
	r->asn_tracking_alloc_failures =
	    b->accounting->asn_tracking_alloc_failures;
	r->asn_malformed_rows = b->asn->malformed;
	r->asn_unrouted_rows = b->asn->unrouted;
	memcpy(r->request_buckets, b->accounting->live_request_buckets,
	    sizeof(r->request_buckets));
	memcpy(r->bucket_requests, b->accounting->live_bucket_requests,
	    sizeof(r->bucket_requests));
	memcpy(r->bucket_packets, b->accounting->live_bucket_packets,
	    sizeof(r->bucket_packets));
	memcpy(r->lifetime, b->accounting->live_lifetime, sizeof(r->lifetime));
	r->intervals = b->polls->live_interval_count;
	r->interval_sum = b->polls->live_interval_sum;
	memcpy(r->hist, b->polls->live_interval_hist, sizeof(r->hist));
	r->polling = b->polls->live_polling;
	r->polling.observed_asof_ns = r->asof_ns;
	r->source_count =
	    r->sources == NULL ? 0 : b->accounting->live_top_heap_count;
	for (i = 0; i < r->source_count; i++)
		r->sources[i] = *b->accounting->live_top_heap[i];
	r->asn_total = b->accounting->live_asn_count;
	r->asn_count = r->asns == NULL ? 0 : b->accounting->live_asn_count;
	hour = accounting_day_hour(b->accounting);
	for (i = 0; i < r->asn_count; i++) {
		r->asns[i] = b->accounting->live_asns[i];
		r->asns[i].active5 =
		    obs_bin_sum(b->accounting->live_asns[i].activity,
			OBS_ASN_SLOTS, r->asof_ns / 1000000000ULL, 300);
		day_ring_sums(b->accounting->live_asns[i].ring, hour,
		    r->asns[i].day);
		r->asns[i].activity = NULL;
		r->asns[i].ring = NULL;
	}
	return ANALYSIS_COPY_OK;
}

static void
status_adapter(void *context, const struct analysis_status *status)
{
	unsigned int errors = 0;
	struct analysis_bridge *b = context;
	b->analysis_updating = status->updating;
	if (status->phase == ANALYSIS_PUBLISHED) {
		b->analysis_last_completed = status->completed_at;
		b->analysis_last_ms = status->duration_ms;
		if (status->duration_ms > b->analysis_highwater_ms) {
			b->analysis_highwater_ms = status->duration_ms;
			b->analysis_peak_polling_ms = status->polling_ms;
			b->analysis_peak_copy_ms = status->copy_ms;
		}
	} else if (status->phase == ANALYSIS_FAILED) {
		errors = status->errors & ~b->analysis_reported_errors;
		b->analysis_reported_errors |= errors;
	}
	if (errors & ANALYSIS_ERROR_SCRATCH)
		diagnostic_emit(b->diagnostics,
		    "analysis scratch allocation failed; polling "
		    "inference unavailable");
	else if (errors & ANALYSIS_ERROR_RESULT)
		diagnostic_emit(b->diagnostics,
		    "analysis result allocation failed; analysis "
		    "stopped");
	else if (errors & ANALYSIS_ERROR_CLOCK)
		diagnostic_emit(b->diagnostics,
		    "analysis clock failed; analysis stopped");
	else if (errors != 0)
		diagnostic_emit(b->diagnostics,
		    "analysis runtime failed; analysis stopped "
		    "(errors=0x%x)",
		    errors);
}

int
analysis_bridge_prepare(struct analysis_bridge *b)
{
	if (b->analysis_runtime_state.initialized)
		return 0;
	const struct analysis_runtime_config config = {.polling_scratch_size =
							   POLL_WORK_BATCH *
		sizeof(struct poll_work),
	    .source_prefix_capacity = ANALYSIS_SOURCE_PREFIX_CAPACITY};
	const struct analysis_runtime_hooks hooks = {.context = b,
	    .stopped = stopped_adapter,
	    .polling_service = poll_adapter,
	    .probe_capacity = capacity_adapter,
	    .copy_input = copy_adapter,
	    .time = clock_adapter,
	    .status = status_adapter};
	b->analysis_reported_errors = 0;
	return analysis_runtime_init(&b->analysis_runtime_state, &config,
	    &hooks, &b->analysis_publication);
}
