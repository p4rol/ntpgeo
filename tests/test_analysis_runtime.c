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
/* Standalone: link only analysis.c and snapshot_store.c, never ntpgeo.c. */
#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "../src/analysis.h"
#include "../src/snapshot_store.h"

#define TEST_ROWS 12
#define TEST_SCRATCH 128

/*
 * Optional linker wrapping proves all unpublished results and scratch are
 * freed, including failures. Build with -DANALYSIS_TEST_WRAP_ALLOCATIONS and
 * -Wl,--wrap=calloc -Wl,--wrap=free. No production allocator replacement.
 */
#ifdef ANALYSIS_TEST_WRAP_ALLOCATIONS
static void *allocations[256];
static size_t outstanding_allocations;
void *__real_calloc(size_t, size_t);
void __real_free(void *);
void *__wrap_calloc(size_t, size_t);
void __wrap_free(void *);

void *
__wrap_calloc(size_t count, size_t size)
{
	void *pointer = __real_calloc(count, size);
	if (pointer != NULL) {
		size_t i;
		for (i = 0; i < sizeof(allocations) / sizeof(allocations[0]);
		    i++)
			if (allocations[i] == NULL)
				break;
		assert(i < sizeof(allocations) / sizeof(allocations[0]));
		allocations[i] = pointer;
		outstanding_allocations++;
	}
	return pointer;
}

void
__wrap_free(void *pointer)
{
	if (pointer != NULL) {
		size_t i;
		for (i = 0; i < sizeof(allocations) / sizeof(allocations[0]);
		    i++)
			if (allocations[i] == pointer)
				break;
		assert(i < sizeof(allocations) / sizeof(allocations[0]));
		allocations[i] = NULL;
		assert(outstanding_allocations != 0);
		outstanding_allocations--;
	}
	__real_free(pointer);
}
#endif

struct fixture {
	struct analysis_result *published;
	struct analysis_publication publication;
	struct analysis_runtime runtime;
	struct analysis_result input;
	struct obs_observation observation;
	struct live_source sources[TEST_ROWS];
	struct live_asn asns[TEST_ROWS];
	struct analysis_status statuses[64];
	size_t status_count, source_capacity, asn_capacity;
	unsigned int allocations[5], denied;
	unsigned int polls, copies, clocks, probes, stop_checks, stop_on_check;
	int stopping, stop_after_copy, stop_before_publish, grow_source,
	    grow_asn;
	int fail_poll, fail_probe, fail_copy, fail_clock, invalid_activity;
	int invalid_count, mutate_after_copy, inside_copy;
	void *first_scratch;
	struct obs_observation *first_observation;
};

static int
stopped(void *context)
{
	struct fixture *f = context;
	f->stop_checks++;
	if (f->stop_on_check != 0 && f->stop_checks == f->stop_on_check)
		f->stopping = 1;
	return f->stopping;
}

static int
poll_service(void *context, void *scratch, size_t size)
{
	struct fixture *f = context;
	assert(!f->inside_copy);
	assert(size == f->runtime.config.polling_scratch_size);
	if (size != 0) {
		assert(scratch != NULL);
		if (f->polls == 0) {
			size_t i;
			f->first_scratch = scratch;
			for (i = 0; i < size; i++)
				assert(((unsigned char *)scratch)[i] == 0);
		} else {
			assert(scratch == f->first_scratch);
			assert(((unsigned char *)scratch)[0] == 42);
		}
		((unsigned char *)scratch)[0] = 42;
	} else
		assert(scratch == NULL);
	f->polls++;
	return f->fail_poll ? -1 : 0;
}

static int
probe(void *context, size_t *sources, size_t *asns)
{
	struct fixture *f = context;
	f->probes++;
	*sources = f->source_capacity;
	*asns = f->asn_capacity;
	return f->fail_probe ? -1 : 0;
}

static int
copy_input(void *context, struct analysis_result *r,
    struct obs_observation *observation, size_t source_capacity,
    size_t asn_capacity)
{
	struct fixture *f = context;
	assert(!f->inside_copy);
	f->inside_copy = 1;
	f->copies++;
	if (f->first_observation == NULL)
		f->first_observation = observation;
	else
		assert(observation == f->first_observation);
	if (f->grow_source) {
		f->source_capacity++;
		f->grow_source = 0;
	}
	if (f->grow_asn) {
		f->asn_capacity++;
		f->grow_asn = 0;
	}
	if (f->source_capacity > source_capacity ||
	    f->asn_capacity > asn_capacity) {
		f->inside_copy = 0;
		return ANALYSIS_COPY_RETRY;
	}
	assert(r->references == 1 && r->heap_owned);
	r->asof_ns = f->input.asof_ns;
	r->start_ns = f->input.start_ns;
	r->requests = f->input.requests;
	r->mode3_requests = f->input.mode3_requests;
	r->source_tracking_alloc_failures =
	    f->input.source_tracking_alloc_failures;
	r->source_limit_rejections = f->input.source_limit_rejections;
	r->source_total = f->source_capacity;
	r->asn_total = f->asn_capacity;
	r->source_count = r->sources == NULL ? 0 : f->source_capacity;
	r->asn_count = r->asns == NULL ? 0 : f->asn_capacity;
	if (r->source_count != 0)
		memcpy(r->sources, f->sources,
		    r->source_count * sizeof(*r->sources));
	if (r->asn_count != 0)
		memcpy(r->asns, f->asns, r->asn_count * sizeof(*r->asns));
	memcpy(r->countries, f->input.countries, sizeof(r->countries));
	memcpy(r->country_stats, f->input.country_stats,
	    sizeof(r->country_stats));
	r->phase4 = f->input.phase4;
	r->polling = f->input.polling;
	r->polling.observed_asof_ns = r->asof_ns;
	memcpy(observation, &f->observation, sizeof(*observation));
	if (f->invalid_activity && r->asn_count != 0)
		r->asns[0].activity = f->observation.first;
	if (f->invalid_count)
		r->source_count = source_capacity + 1;
	if (f->mutate_after_copy) {
		memset(&f->observation, 0, sizeof(f->observation));
		memset(f->sources, 0, sizeof(f->sources));
		memset(f->asns, 0, sizeof(f->asns));
		f->input.requests = 9999;
	}
	if (f->stop_after_copy)
		f->stopping = 1;
	f->inside_copy = 0;
	if (f->fail_copy == 2)
		return ANALYSIS_COPY_CLOCK_ERROR;
	return f->fail_copy ? ANALYSIS_COPY_ERROR : ANALYSIS_COPY_OK;
}

static int
read_time(void *context, enum analysis_clock clock, struct timespec *value)
{
	struct fixture *f = context;
	assert(!f->inside_copy);
	if (f->fail_clock == 1 ||
	    (f->fail_clock == 2 && clock == ANALYSIS_MONOTONIC &&
		f->clocks % 2 != 0) ||
	    (f->fail_clock == 3 && clock == ANALYSIS_REALTIME))
		return -1;
	if (clock == ANALYSIS_REALTIME) {
		value->tv_sec = 1700000000;
		value->tv_nsec = 999999999;
		if (f->stop_before_publish)
			f->stopping = 1;
	} else {
		value->tv_sec = (time_t)(10000 + f->clocks / 2);
		value->tv_nsec = f->clocks % 2 == 0 ? 0 : 7500000;
		f->clocks++;
	}
	return 0;
}

static void
record_status(void *context, const struct analysis_status *status)
{
	struct fixture *f = context;
	assert(!f->inside_copy);
	assert(f->status_count < sizeof(f->statuses) / sizeof(f->statuses[0]));
	assert(status->updating == (status->phase == ANALYSIS_STARTED));
	if (status->phase == ANALYSIS_PUBLISHED) {
		assert(f->published != NULL);
		assert(status->completed_at == f->published->completed_at);
	} else
		assert(status->completed_at == 0);
	f->statuses[f->status_count++] = *status;
}

static int
allow_allocation(void *context, enum analysis_allocation kind, size_t count,
    size_t size)
{
	struct fixture *f = context;
	assert(!f->inside_copy);
	assert(count != 0 && size != 0);
	f->allocations[kind]++;
	if (kind == ANALYSIS_ALLOC_SOURCES || kind == ANALYSIS_ALLOC_ASNS)
		assert(f->probes != 0);
	return (f->denied & (1U << kind)) == 0;
}

static struct fixture *
fixture_create(void)
{
	size_t i;
	struct fixture *f = calloc(1, sizeof(*f));
	assert(f != NULL);
	f->publication.published = &f->published;
	struct analysis_runtime_config config = {TEST_SCRATCH,
	    ANALYSIS_SOURCE_PREFIX_CAPACITY};
	struct analysis_runtime_hooks hooks = {.context = f,
	    .stopped = stopped,
	    .polling_service = poll_service,
	    .probe_capacity = probe,
	    .copy_input = copy_input,
	    .time = read_time,
	    .status = record_status,
	    .allow_allocation = allow_allocation};
	assert(analysis_runtime_init(&f->runtime, &config, &hooks,
		   &f->publication) == 0);
	f->input.asof_ns = 10000ULL * 1000000000ULL;
	f->input.start_ns = 9000ULL * 1000000000ULL;
	f->input.requests = 100;
	f->input.mode3_requests = 125;
	f->input.phase4.accounted = 100;
	f->input.country_stats[0].requests_mode3 = 123;
	f->input.polling.inferred_asof_ns = 9999ULL * 1000000000ULL;
	f->source_capacity = 5;
	f->asn_capacity = 4;
	static const uint64_t packets[] = {5, 40, 10, 40, 5};
	static const char *const texts[] = {"z", "b", "x", "a", "c"};
	/* Equal packets order by address: the letter is the last byte. */
	for (i = 0; i < 5; i++) {
		f->sources[i].packets = packets[i];
		f->sources[i].family = AF_INET;
		f->sources[i].addr4.s_addr =
		    htonl(0xc0000200U | (unsigned char)texts[i][0]);
	}
	static const uint64_t asn_packets[] = {5, 5, 1, 4};
	for (i = 0; i < 4; i++) {
		f->asns[i].packets = asn_packets[i];
		f->asns[i].asn = (uint32_t)(10 - i);
		f->asns[i].active5 = 10 + i;
	}
	static const char *const countries[] = {"US", "GB", "DE", "FR", "JP",
	    "CA", "??"};
	static const uint64_t totals[] = {40, 30, 20, 10, 5, 1, 1000};
	for (i = 0; i < 7; i++) {
		memcpy(f->input.countries[i].code, countries[i], 3);
		f->input.countries[i].total = totals[i];
	}
	static const uint64_t ages[] = {0, 59, 60, 299, 300, 599, 600, 899, 900,
	    1799, 1800, 3599, 3600, 7199, 7200};
	for (i = 0; i < sizeof(ages) / sizeof(ages[0]); i++)
		obs_bin_add(f->observation.last, OBS_LAST_SLOTS,
		    10000 - ages[i], i + 1);
	obs_bin_add(f->observation.last, OBS_LAST_SLOTS, 10001, 999);
	static const uint64_t first_ages[] = {0, 59, 60, 299, 300, 899, 900,
	    1799, 1800, 3599, 3600};
	static const uint64_t first_counts[] = {2, 3, 5, 7, 11, 13, 17, 19, 23,
	    29, 31};
	for (i = 0; i < sizeof(first_ages) / sizeof(first_ages[0]); i++)
		obs_bin_add(f->observation.first, OBS_SOURCE_SLOTS,
		    10000 - first_ages[i], first_counts[i]);
	for (i = 0; i < 2; i++) {
		obs_rate_add(&f->observation.rates[i], 9100, 1);
		obs_rate_add(&f->observation.rates[i], 9700, 2);
		obs_rate_add(&f->observation.rates[i], 9940, 3);
		obs_rate_add(&f->observation.rates[i], 9999, 4);
		obs_rate_add(&f->observation.rates[i], 10000, 100);
	}
	return f;
}

static void
fixture_destroy(struct fixture *f)
{
	analysis_runtime_destroy(&f->runtime);
	assert(f->runtime.observation == NULL &&
	    f->runtime.polling_scratch == NULL);
	analysis_runtime_destroy(&f->runtime);
	assert(analysis_snapshot_publish(&f->publication, NULL) == 0);
	free(f);
#ifdef ANALYSIS_TEST_WRAP_ALLOCATIONS
	assert(outstanding_allocations == 0);
#endif
}

static struct analysis_status
last_status(struct fixture *f, enum analysis_status_phase phase)
{
	assert(f->status_count != 0);
	struct analysis_status status = f->statuses[f->status_count - 1];
	assert(status.phase == phase && !status.updating);
	return status;
}

static void
test_golden_and_lifetime(void)
{
	struct analysis_status status;
	size_t i;
	struct fixture *f = fixture_create();
	f->mutate_after_copy = 1;
	assert(analysis_runtime_iteration(&f->runtime) == 0);
	assert(
	    f->status_count == 2 && f->statuses[0].phase == ANALYSIS_STARTED);
	status = last_status(f, ANALYSIS_PUBLISHED);
	assert(status.errors == 0 &&
	    status.started_ns == 10000ULL * 1000000000ULL);
	assert(status.completed_at == 1700000000 && status.duration_ms == 7.5);
	struct analysis_result *held =
	    analysis_snapshot_acquire(&f->publication);
	assert(held != NULL && held->references == 2);
	assert(held->requests == 100 && held->mode3_requests == 125);
	assert(held->asof_ns == 10000ULL * 1000000000ULL &&
	    held->start_ns == f->input.start_ns);
	assert(held->phase4.accounted == 100 &&
	    held->country_stats[0].requests_mode3 == 123);
	assert(held->polling.observed_asof_ns == held->asof_ns);
	assert(held->polling.inferred_asof_ns == 9999ULL * 1000000000ULL);
	static const uint64_t active[] = {3, 10, 36, 55, 78};
	static const uint64_t departed[] = {3, 11, 19, 23, 27};
	static const uint64_t new_sources[] = {5, 17, 41, 77, 129};
	assert(memcmp(held->active_windows, active, sizeof(active)) == 0);
	assert(memcmp(held->departed_windows, departed, sizeof(departed)) == 0);
	assert(
	    memcmp(held->new_windows, new_sources, sizeof(new_sources)) == 0);
	assert(held->active == 10);
	for (i = 0; i < 2; i++) {
		assert(held->rates[i].counts[0] == 7);
		assert(held->rates[i].counts[1] == 9);
		assert(held->rates[i].counts[2] == 10);
		assert(held->rates[i].current_count == 4 &&
		    held->rates[i].total == 110);
		assert(held->rates[i].peak_minute == 7 &&
		    held->rates[i].peak_tick == 10000);
	}
	assert(held->country_count == 6 && held->country_top2 == 70 &&
	    held->country_top5 == 105);
	static const char *const sorted[] = {"a", "b", "x", "c", "z"};
	for (i = 0; i < 5; i++)
		assert((ntohl(held->sources[i].addr4.s_addr) & 0xff) ==
		    (unsigned char)sorted[i][0]);
	static const uint64_t concentrations[] = {100, 100, 100, 100, 40, 60};
	assert(memcmp(held->source_concentration, concentrations,
		   sizeof(concentrations)) == 0);
	assert(held->source_concentration_ready &&
	    held->source_concentration_mask == 63);
	assert(held->asns[0].asn == 9 && held->asns[1].asn == 10);
	assert(held->asns[0].active5 == 11 && held->asns[0].activity == NULL);
	f->mutate_after_copy = 0;
	assert(analysis_runtime_iteration(&f->runtime) == 0);
	assert(f->published != held && f->published->requests == 9999);
	assert(analysis_snapshot_generation(&f->publication) == 2);
	assert(held->requests == 100 && held->sources[0].packets == 40);
	assert(held->references == 1);
	assert(f->allocations[ANALYSIS_ALLOC_OBSERVATION] == 1);
	assert(f->allocations[ANALYSIS_ALLOC_POLLING] == 1);
	analysis_runtime_destroy(&f->runtime);
	assert(
	    held->sources[0].packets == 40 && f->published->requests == 9999);
	analysis_snapshot_release(held);
	fixture_destroy(f);
}

static void
test_growth_retry(void)
{
	int asn;
	for (asn = 0; asn < 2; asn++) {
		struct fixture *f = fixture_create();
		f->grow_source = !asn;
		f->grow_asn = asn;
		assert(analysis_runtime_iteration(&f->runtime) == 0);
		assert(f->published == NULL &&
		    analysis_snapshot_generation(&f->publication) == 0);
		assert(last_status(f, ANALYSIS_RETRY).errors == 0);
		assert(analysis_runtime_iteration(&f->runtime) == 0);
		assert(f->published->source_count == (asn ? 5U : 6U));
		assert(f->published->asn_count == (asn ? 5U : 4U));
		assert(f->polls == 2 && f->copies == 2);
		assert(f->allocations[ANALYSIS_ALLOC_OBSERVATION] == 1 &&
		    f->allocations[ANALYSIS_ALLOC_POLLING] == 1);
		assert(last_status(f, ANALYSIS_PUBLISHED).errors == 0);
		fixture_destroy(f);
	}
}

static void
test_allocation_failures(void)
{
	unsigned int kind;
	for (kind = ANALYSIS_ALLOC_OBSERVATION; kind <= ANALYSIS_ALLOC_ASNS;
	    kind++) {
		int nonfatal;
		struct fixture *f = fixture_create();
		f->denied = 1U << kind;
		nonfatal = kind == ANALYSIS_ALLOC_SOURCES ||
		    kind == ANALYSIS_ALLOC_ASNS;
		assert(analysis_runtime_iteration(&f->runtime) ==
		    (nonfatal ? 0 : -1));
		if (nonfatal) {
			unsigned int error;
			struct analysis_result *r = f->published;
			assert(r != NULL && r->source_total == 5 &&
			    r->asn_total == 4);
			assert(r->source_count ==
			    (kind == ANALYSIS_ALLOC_SOURCES ? 0U : 5U));
			assert(r->asn_count ==
			    (kind == ANALYSIS_ALLOC_ASNS ? 0U : 4U));
			error = kind == ANALYSIS_ALLOC_SOURCES ?
			    ANALYSIS_ERROR_SOURCES :
			    ANALYSIS_ERROR_ASNS;
			assert(
			    last_status(f, ANALYSIS_PUBLISHED).errors == error);
			if (kind == ANALYSIS_ALLOC_SOURCES)
				assert(!r->source_concentration_ready);
		} else {
			unsigned int error;
			assert(f->published == NULL);
			error = kind == ANALYSIS_ALLOC_RESULT ?
			    ANALYSIS_ERROR_RESULT :
			    ANALYSIS_ERROR_SCRATCH;
			assert(last_status(f, ANALYSIS_FAILED).errors == error);
		}
		fixture_destroy(f);
	}
	struct fixture *f = fixture_create();
	f->denied =
	    (1U << ANALYSIS_ALLOC_SOURCES) | (1U << ANALYSIS_ALLOC_ASNS);
	assert(analysis_runtime_iteration(&f->runtime) == 0);
	assert(last_status(f, ANALYSIS_PUBLISHED).errors ==
	    (ANALYSIS_ERROR_SOURCES | ANALYSIS_ERROR_ASNS));
	assert(f->published->source_count == 0 && f->published->asn_count == 0);
	f->denied = 0;
	assert(analysis_runtime_iteration(&f->runtime) == 0);
	assert(f->published->source_count == 5 && f->published->asn_count == 4);
	assert(last_status(f, ANALYSIS_PUBLISHED).errors == 0);
	fixture_destroy(f);
	f = fixture_create();
	f->runtime.hooks.time = NULL;
	f->runtime.hooks.allow_allocation = NULL;
	assert(analysis_runtime_iteration(&f->runtime) == 0);
	assert(
	    f->published->completed_at > 0 && f->published->duration_ms >= 0);
	fixture_destroy(f);
}

static void
test_stop_boundaries(void)
{
	unsigned int check;
	int after_copy;
	/*
	 * Initial, after polling, before copy, after copy, immediately
	 * pre-publish.
	 */
	for (check = 1; check <= 5; check++) {
		struct fixture *f = fixture_create();
		f->stop_on_check = check;
		assert(analysis_runtime_iteration(&f->runtime) == 1);
		assert(f->published == NULL &&
		    last_status(f, ANALYSIS_STOPPED).errors == 0);
		assert(f->status_count == (check == 1 ? 1U : 2U));
		fixture_destroy(f);
	}
	for (after_copy = 0; after_copy < 2; after_copy++) {
		struct analysis_result *old;
		struct fixture *f = fixture_create();
		assert(analysis_runtime_iteration(&f->runtime) == 0);
		old = f->published;
		f->stop_after_copy = after_copy;
		f->stop_before_publish = !after_copy;
		assert(analysis_runtime_iteration(&f->runtime) == 1);
		assert(last_status(f, ANALYSIS_STOPPED).errors == 0);
		assert(
		    f->published == old && old->references == 1);
		assert(analysis_snapshot_generation(&f->publication) == 1);
		fixture_destroy(f);
	}
}

static void
test_error_cleanup(void)
{
	int failure;
	for (failure = 0; failure < 12; failure++) {
		struct analysis_result *old;
		struct fixture *f = fixture_create();
		assert(analysis_runtime_iteration(&f->runtime) == 0);
		old = f->published;
		unsigned int error;
		switch (failure) {
		case 0:
			f->runtime.publication = NULL;
			error = ANALYSIS_ERROR_PUBLICATION;
			break;
		case 1:
		case 2:
			f->publication.published = NULL;
			error = ANALYSIS_ERROR_PUBLICATION;
			break;
		case 3:
			f->fail_poll = 1;
			error = ANALYSIS_ERROR_POLLING;
			break;
		case 4:
			f->fail_probe = 1;
			error = ANALYSIS_ERROR_INPUT;
			break;
		case 5:
			f->fail_copy = 1;
			error = ANALYSIS_ERROR_INPUT;
			break;
		case 6:
			f->fail_clock = 1;
			error = ANALYSIS_ERROR_CLOCK;
			break;
		case 7:
			f->invalid_activity = 1;
			error = ANALYSIS_ERROR_INPUT;
			break;
		case 8:
			f->invalid_count = 1;
			error = ANALYSIS_ERROR_INPUT;
			break;
		case 9:
			f->fail_clock = 2;
			error = ANALYSIS_ERROR_CLOCK;
			break;
		case 10:
			f->fail_clock = 3;
			error = ANALYSIS_ERROR_CLOCK;
			break;
		default:
			f->fail_copy = 2;
			error = ANALYSIS_ERROR_CLOCK;
			break;
		}
		assert(analysis_runtime_iteration(&f->runtime) == -1);
		assert(last_status(f, ANALYSIS_FAILED).errors == error);
		assert(
		    f->published == old && old->references == 1);
		f->publication.published = &f->published;
		assert(analysis_snapshot_generation(&f->publication) == 1);
		fixture_destroy(f);
	}
}

static void
test_prefix_rules(void)
{
	size_t i;
	struct fixture *f = fixture_create();
	struct analysis_result *r = &f->input;
	r->sources =
	    calloc(ANALYSIS_SOURCE_PREFIX_CAPACITY + 1, sizeof(*r->sources));
	assert(r->sources != NULL);
	r->source_count = ANALYSIS_SOURCE_PREFIX_CAPACITY;
	r->source_total = 20000;
	r->requests = 20000;
	for (i = 0; i <= ANALYSIS_SOURCE_PREFIX_CAPACITY; i++)
		r->sources[i].packets = 1;
	analysis_observability_finish(r, &f->observation,
	    ANALYSIS_SOURCE_PREFIX_CAPACITY);
	assert(r->source_concentration_mask == 23U &&
	    !r->source_concentration_ready);
	assert(r->source_concentration[0] == 10 &&
	    r->source_concentration[1] == 100);
	assert(r->source_concentration[2] == 1000 &&
	    r->source_concentration[3] == 0);
	assert(r->source_concentration[4] == 200 &&
	    r->source_concentration[5] == 0);
	r->source_count++;
	analysis_observability_finish(r, &f->observation,
	    ANALYSIS_SOURCE_PREFIX_CAPACITY);
	assert(r->source_concentration_mask == 0);
	r->source_count = 1;
	r->source_total = 1;
	/* Complete-copy sum mismatch invalidates every rank. */
	r->requests = 2;
	analysis_observability_finish(r, &f->observation,
	    ANALYSIS_SOURCE_PREFIX_CAPACITY);
	assert(r->source_concentration_mask == 0);
	r->requests = 1;
	r->source_tracking_alloc_failures = 1;
	analysis_observability_finish(r, &f->observation,
	    ANALYSIS_SOURCE_PREFIX_CAPACITY);
	assert(r->source_concentration_mask == 0);
	r->source_tracking_alloc_failures = 0;
	r->source_limit_rejections = 1;
	analysis_observability_finish(r, &f->observation,
	    ANALYSIS_SOURCE_PREFIX_CAPACITY);
	assert(r->source_concentration_mask == 0);
	r->source_limit_rejections = 0;
	r->requests = 0;
	analysis_observability_finish(r, &f->observation,
	    ANALYSIS_SOURCE_PREFIX_CAPACITY);
	assert(r->source_concentration_mask == 0);
	free(r->sources);
	r->sources = NULL;
	r->source_count = 0;
	r->asns = calloc(TEST_ROWS, sizeof(*r->asns));
	assert(r->asns != NULL);
	r->asn_count = TEST_ROWS;
	for (i = 0; i < TEST_ROWS; i++) {
		r->asns[i].packets = i + 1;
		r->asns[i].asn = (uint32_t)i;
	}
	analysis_observability_finish(r, &f->observation,
	    ANALYSIS_SOURCE_PREFIX_CAPACITY);
	assert(r->asns[0].packets == 12 && r->asns[TEST_ROWS - 1].packets == 1);
	free(r->asns);
	fixture_destroy(f);
}

static void
test_config_and_empty(void)
{
	struct fixture *f = fixture_create();
	struct analysis_runtime unused = {0};
	struct analysis_runtime_config config = f->runtime.config;
	config.source_prefix_capacity = ANALYSIS_SOURCE_PREFIX_CAPACITY + 1;
	assert(analysis_runtime_init(&unused, &config, &f->runtime.hooks,
		   &f->publication) == -1);
	config.source_prefix_capacity = 0;
	assert(analysis_runtime_init(&unused, &config, &f->runtime.hooks,
		   &f->publication) == -1);
	assert(analysis_runtime_iteration(&unused) == -1);
	assert(analysis_runtime_iteration(NULL) == -1);
	f->source_capacity = f->asn_capacity = 0;
	f->input.requests = 0;
	f->input.asof_ns = 0;
	memset(f->input.countries, 0, sizeof(f->input.countries));
	f->runtime.config.polling_scratch_size = 0;
	assert(analysis_runtime_iteration(&f->runtime) == 0);
	assert(f->allocations[ANALYSIS_ALLOC_POLLING] == 0);
	assert(f->allocations[ANALYSIS_ALLOC_SOURCES] == 0 &&
	    f->allocations[ANALYSIS_ALLOC_ASNS] == 0);
	assert(
	    f->published->rates[0].counts[0] == 0 && f->published->active == 0);
	assert(f->published->country_count == 0 &&
	    f->published->source_concentration_mask == 0);
	assert(last_status(f, ANALYSIS_PUBLISHED).errors == 0);
	fixture_destroy(f);
}

int
main(void)
{
	test_golden_and_lifetime();
	test_growth_retry();
	test_allocation_failures();
	test_stop_boundaries();
	test_error_cleanup();
	test_prefix_rules();
	test_config_and_empty();
	return 0;
}
