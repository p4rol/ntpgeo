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
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "analysis.h"
#include "snapshot_store.h"

struct analysis_country_row {
	char country[CODELEN];
	uint64_t count;
};

static int
country_desc(const void *a, const void *b)
{
	const struct analysis_country_row *ra = a, *rb = b;
	if (ra->count < rb->count)
		return 1;
	if (ra->count > rb->count)
		return -1;
	return strcmp(ra->country, rb->country);
}

static int
source_desc(const void *a, const void *b)
{
	const struct live_source *sa = a, *sb = b;
	if (sa->packets < sb->packets)
		return 1;
	if (sa->packets > sb->packets)
		return -1;
	return live_source_address_compare(sa, sb);
}

static int
asn_packets(const void *a, const void *b)
{
	const struct live_asn *aa = a, *bb = b;
	if (aa->packets != bb->packets)
		return aa->packets > bb->packets ? -1 : 1;
	return aa->asn > bb->asn ? 1 : aa->asn < bb->asn ? -1 : 0;
}

/*
 * How much of the requests the busiest 10, 100, 1,000 and 10,000
 * addresses and the busiest 1% sent, and the rest without the busiest
 * 10%: each figure only when the addresses kept are enough to know it.
 */
static void
source_concentration(struct analysis_result *r, size_t source_prefix_capacity)
{
	static const size_t limits[] = {10, 100, 1000, 10000};
	uint64_t prefix[ANALYSIS_SOURCE_PREFIX_CAPACITY + 1] = {0};
	size_t i, k, top_percent, excluded;

	memset(r->source_concentration, 0, sizeof(r->source_concentration));
	r->source_concentration_mask = 0;
	if (!analysis_sources_complete(r) || r->requests == 0 ||
	    source_prefix_capacity == 0 ||
	    source_prefix_capacity > ANALYSIS_SOURCE_PREFIX_CAPACITY ||
	    r->source_count > source_prefix_capacity ||
	    r->source_count > r->source_total)
		return;
	for (i = 0; i < r->source_count; i++)
		prefix[i + 1] = prefix[i] + r->sources[i].packets;
	for (k = 0; k < 4; k++) {
		if (limits[k] >= r->source_total)
			r->source_concentration[k] = r->requests;
		else if (limits[k] <= r->source_count)
			r->source_concentration[k] = prefix[limits[k]];
		else
			continue;
		r->source_concentration_mask |= 1U << k;
	}
	top_percent = r->source_total / 100 + (r->source_total % 100 != 0);
	if (top_percent <= r->source_count) {
		r->source_concentration[4] = prefix[top_percent];
		r->source_concentration_mask |= 1U << 4;
	}
	excluded = r->source_total / 10 + (r->source_total % 10 != 0);
	if (excluded <= r->source_count && prefix[excluded] <= r->requests) {
		r->source_concentration[5] = r->requests - prefix[excluded];
		r->source_concentration_mask |= 1U << 5;
	}
	if (r->source_count == r->source_total &&
	    prefix[r->source_count] != r->requests)
		r->source_concentration_mask = 0;
}

void
analysis_observability_finish(struct analysis_result *r,
    const struct obs_observation *observation, size_t source_prefix_capacity)
{
	uint64_t tick = r->asof_ns / 1000000000ULL;
	struct analysis_country_row countries[NCOUNTRY];
	int ncountry = 0, j;

	for (j = 0; j < 2; j++)
		r->rates[j] = obs_rate_read(&observation->rates[j], tick);
	for (j = 0; j < OBS_WINDOWS; j++) {
		r->active_windows[j] = obs_bin_sum(observation->last,
		    OBS_LAST_SLOTS, tick, obs_windows[j]);
		r->departed_windows[j] =
		    obs_bin_sum(observation->last, OBS_LAST_SLOTS, tick,
			(uint64_t)obs_windows[j] * 2) -
		    r->active_windows[j];
		r->new_windows[j] = obs_bin_sum(observation->first,
		    OBS_SOURCE_SLOTS, tick, obs_windows[j]);
	}
	r->active = r->active_windows[1];
	r->country_top2 = r->country_top5 = 0;
	for (j = 0; j < NCOUNTRY; j++)
		if (r->countries[j].total != 0 &&
		    strcmp(r->countries[j].code, "??") != 0) {
			strlcpy(countries[ncountry].country,
			    r->countries[j].code, CODELEN);
			countries[ncountry++].count = r->countries[j].total;
		}
	qsort(countries, (size_t)ncountry, sizeof(countries[0]), country_desc);
	r->country_count = (uint64_t)ncountry;
	for (j = 0; j < ncountry && j < 5; j++) {
		r->country_top5 += countries[j].count;
		if (j < 2)
			r->country_top2 += countries[j].count;
	}
	if (r->source_count > 1)
		qsort(r->sources, r->source_count, sizeof(*r->sources),
		    source_desc);
	source_concentration(r, source_prefix_capacity);
	r->source_concentration_ready = r->source_concentration_mask == 63U;
	if (r->asn_count > 1)
		qsort(r->asns, r->asn_count, sizeof(*r->asns), asn_packets);
}

static void *
runtime_calloc(struct analysis_runtime *runtime, enum analysis_allocation kind,
    size_t count, size_t size)
{
	if (size != 0 && count > SIZE_MAX / size)
		return NULL;
	if (runtime->hooks.allow_allocation != NULL &&
	    !runtime->hooks.allow_allocation(runtime->hooks.context, kind,
		count, size))
		return NULL;
	return calloc(count, size);
}

static int
runtime_time(struct analysis_runtime *runtime, enum analysis_clock clock,
    struct timespec *value)
{
	int result;
	if (runtime->hooks.time != NULL)
		result =
		    runtime->hooks.time(runtime->hooks.context, clock, value);
	else
		result = clock_gettime(clock == ANALYSIS_MONOTONIC ?
			CLOCK_MONOTONIC :
			CLOCK_REALTIME,
		    value);
	if (result != 0 || value->tv_sec < 0 || value->tv_nsec < 0 ||
	    value->tv_nsec >= 1000000000L)
		return -1;
	if (clock == ANALYSIS_MONOTONIC &&
	    (uint64_t)value->tv_sec >
		(UINT64_MAX - (uint64_t)value->tv_nsec) / 1000000000ULL)
		return -1;
	return 0;
}

int
analysis_runtime_init(struct analysis_runtime *runtime,
    const struct analysis_runtime_config *config,
    const struct analysis_runtime_hooks *hooks,
    struct analysis_publication *publication)
{
	if (runtime == NULL || config == NULL || hooks == NULL ||
	    config->source_prefix_capacity == 0 ||
	    config->source_prefix_capacity > ANALYSIS_SOURCE_PREFIX_CAPACITY ||
	    hooks->stopped == NULL || hooks->polling_service == NULL ||
	    hooks->probe_capacity == NULL || hooks->copy_input == NULL ||
	    hooks->status == NULL) {
		errno = EINVAL;
		return -1;
	}
	memset(runtime, 0, sizeof(*runtime));
	runtime->config = *config;
	runtime->hooks = *hooks;
	runtime->publication = publication;
	runtime->initialized = 1;
	return 0;
}

void
analysis_runtime_destroy(struct analysis_runtime *runtime)
{
	if (runtime == NULL || !runtime->initialized)
		return;
	free(runtime->observation);
	free(runtime->polling_scratch);
	memset(runtime, 0, sizeof(*runtime));
}

static double
elapsed_ms(const struct timespec *from, const struct timespec *to)
{
	return (double)(to->tv_sec - from->tv_sec) * 1000.0 +
	    (double)(to->tv_nsec - from->tv_nsec) / 1000000.0;
}

/* How a step of an iteration ended. */
enum runtime_step {
	RUNTIME_OK,
	RUNTIME_FAILED,
	RUNTIME_STOPPED,
	RUNTIME_RETRY
};

/* The observation and polling scratch, allocated on the first pass. */
static int
runtime_scratch(struct analysis_runtime *runtime,
    struct analysis_status *status)
{
	if (runtime->observation == NULL)
		runtime->observation =
		    runtime_calloc(runtime, ANALYSIS_ALLOC_OBSERVATION, 1,
			sizeof(*runtime->observation));
	if (runtime->polling_scratch == NULL &&
	    runtime->config.polling_scratch_size != 0)
		runtime->polling_scratch =
		    runtime_calloc(runtime, ANALYSIS_ALLOC_POLLING, 1,
			runtime->config.polling_scratch_size);
	if (runtime->observation == NULL ||
	    (runtime->config.polling_scratch_size != 0 &&
		runtime->polling_scratch == NULL)) {
		status->errors = ANALYSIS_ERROR_SCRATCH;
		return -1;
	}
	return 0;
}

/* The polling service, then room for the addresses and networks. */
static enum runtime_step
runtime_prepare(struct analysis_runtime *runtime, struct analysis_result *r,
    struct analysis_status *status, size_t *source_capacity,
    size_t *asn_capacity)
{
	struct timespec mark, part;

	(void)clock_gettime(CLOCK_MONOTONIC, &mark);
	if (runtime->hooks.polling_service(runtime->hooks.context,
		runtime->polling_scratch,
		runtime->config.polling_scratch_size) != 0) {
		status->errors = ANALYSIS_ERROR_POLLING;
		return RUNTIME_FAILED;
	}
	if (clock_gettime(CLOCK_MONOTONIC, &part) == 0)
		status->polling_ms = elapsed_ms(&mark, &part);
	if (runtime->hooks.stopped(runtime->hooks.context))
		return RUNTIME_STOPPED;
	if (runtime->hooks.probe_capacity(runtime->hooks.context,
		source_capacity, asn_capacity) != 0) {
		status->errors = ANALYSIS_ERROR_INPUT;
		return RUNTIME_FAILED;
	}
	if (*source_capacity != 0) {
		r->sources = runtime_calloc(runtime, ANALYSIS_ALLOC_SOURCES,
		    *source_capacity, sizeof(*r->sources));
		if (r->sources == NULL)
			status->errors |= ANALYSIS_ERROR_SOURCES;
	}
	if (*asn_capacity != 0) {
		r->asns = runtime_calloc(runtime, ANALYSIS_ALLOC_ASNS,
		    *asn_capacity, sizeof(*r->asns));
		if (r->asns == NULL)
			status->errors |= ANALYSIS_ERROR_ASNS;
	}
	if (runtime->hooks.stopped(runtime->hooks.context))
		return RUNTIME_STOPPED;
	return RUNTIME_OK;
}

/* The counters copied in, and checked against the room given. */
static enum runtime_step
runtime_copy(struct analysis_runtime *runtime, struct analysis_result *r,
    struct analysis_status *status, size_t source_capacity,
    size_t asn_capacity)
{
	struct timespec mark, part;
	size_t i;
	int copied;

	memset(runtime->observation, 0, sizeof(*runtime->observation));
	(void)clock_gettime(CLOCK_MONOTONIC, &mark);
	copied = runtime->hooks.copy_input(runtime->hooks.context, r,
	    runtime->observation, source_capacity, asn_capacity);
	if (clock_gettime(CLOCK_MONOTONIC, &part) == 0)
		status->copy_ms = elapsed_ms(&mark, &part);
	if (runtime->hooks.stopped(runtime->hooks.context))
		return RUNTIME_STOPPED;
	if (copied == ANALYSIS_COPY_RETRY)
		return RUNTIME_RETRY;
	if (copied != ANALYSIS_COPY_OK || r->source_count > source_capacity ||
	    r->asn_count > asn_capacity ||
	    (r->sources == NULL && r->source_count != 0) ||
	    (r->asns == NULL && r->asn_count != 0)) {
		status->errors |= copied == ANALYSIS_COPY_CLOCK_ERROR ?
		    ANALYSIS_ERROR_CLOCK :
		    ANALYSIS_ERROR_INPUT;
		return RUNTIME_FAILED;
	}
	for (i = 0; i < r->asn_count; i++)
		if (r->asns[i].activity != NULL || r->asns[i].ring != NULL) {
			status->errors |= ANALYSIS_ERROR_INPUT;
			return RUNTIME_FAILED;
		}
	return RUNTIME_OK;
}

/* When the pass ended and how long it took: -1 if a clock failed. */
static int
runtime_times(struct analysis_runtime *runtime, struct analysis_result *r,
    struct analysis_status *status, const struct timespec *start,
    struct timespec *realtime)
{
	struct timespec end;

	if (runtime_time(runtime, ANALYSIS_MONOTONIC, &end) != 0 ||
	    runtime_time(runtime, ANALYSIS_REALTIME, realtime) != 0 ||
	    end.tv_sec < start->tv_sec ||
	    (end.tv_sec == start->tv_sec && end.tv_nsec < start->tv_nsec)) {
		status->errors |= ANALYSIS_ERROR_CLOCK;
		return -1;
	}
	r->completed_at = realtime->tv_sec;
	r->duration_ms = (double)(end.tv_sec - start->tv_sec) * 1000.0 +
	    (double)(end.tv_nsec - start->tv_nsec) / 1000000.0;
	status->duration_ms = r->duration_ms;
	return 0;
}

int
analysis_runtime_iteration(void *argument)
{
	struct analysis_runtime *runtime = argument;
	struct analysis_result *r = NULL;
	struct analysis_status status = {0};
	struct timespec start, realtime;
	size_t source_capacity = 0, asn_capacity = 0;
	enum runtime_step step;
	int result = -1;
	if (runtime == NULL || !runtime->initialized) {
		errno = EINVAL;
		return -1;
	}
	status.phase = ANALYSIS_FAILED;
	if (runtime->hooks.stopped(runtime->hooks.context))
		goto stopped;
	if (runtime_scratch(runtime, &status) == -1)
		goto out;
	if (runtime_time(runtime, ANALYSIS_MONOTONIC, &start) != 0) {
		status.errors = ANALYSIS_ERROR_CLOCK;
		goto out;
	}
	status.started_ns =
	    (uint64_t)start.tv_sec * 1000000000ULL + (uint64_t)start.tv_nsec;
	status.phase = ANALYSIS_STARTED;
	status.updating = 1;
	runtime->hooks.status(runtime->hooks.context, &status);
	status.phase = ANALYSIS_FAILED;
	status.updating = 0;
	r = runtime_calloc(runtime, ANALYSIS_ALLOC_RESULT, 1, sizeof(*r));
	if (r == NULL) {
		status.errors = ANALYSIS_ERROR_RESULT;
		goto out;
	}
	r->references = 1;
	r->heap_owned = 1;
	step = runtime_prepare(runtime, r, &status, &source_capacity,
	    &asn_capacity);
	if (step == RUNTIME_OK)
		step = runtime_copy(runtime, r, &status, source_capacity,
		    asn_capacity);
	if (step == RUNTIME_STOPPED)
		goto stopped;
	if (step == RUNTIME_RETRY) {
		status.phase = ANALYSIS_RETRY;
		result = 0;
		goto out;
	}
	if (step == RUNTIME_FAILED)
		goto out;
	analysis_observability_finish(r, runtime->observation,
	    runtime->config.source_prefix_capacity);
	if (runtime_times(runtime, r, &status, &start, &realtime) == -1)
		goto out;
	if (runtime->hooks.stopped(runtime->hooks.context))
		goto stopped;
	/*
	 * Never touch r after transfer: another publisher may replace it at
	 * once.
	 */
	if (analysis_snapshot_publish(runtime->publication, r) != 0) {
		status.errors |= ANALYSIS_ERROR_PUBLICATION;
		goto out;
	}
	r = NULL;
	status.completed_at = realtime.tv_sec;
	status.phase = ANALYSIS_PUBLISHED;
	result = 0;
	goto out;
stopped:
	status.phase = ANALYSIS_STOPPED;
	result = 1;
out:
	analysis_snapshot_release(r);
	status.updating = 0;
	runtime->hooks.status(runtime->hooks.context, &status);
	return result;
}
