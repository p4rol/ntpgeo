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
#ifndef NTPGEO_ANALYSIS_H
#define NTPGEO_ANALYSIS_H

#include "analysis_snapshot.h"

/* This is the exact retained-prefix bound, not a source-population limit. */
#define ANALYSIS_SOURCE_PREFIX_CAPACITY 1024

enum analysis_clock {
	ANALYSIS_MONOTONIC,
	ANALYSIS_REALTIME
};
enum analysis_copy_result {
	ANALYSIS_COPY_CLOCK_ERROR = -2,
	ANALYSIS_COPY_ERROR = -1,
	ANALYSIS_COPY_OK = 0,
	ANALYSIS_COPY_RETRY = 1
};
enum analysis_status_phase {
	ANALYSIS_STARTED,
	ANALYSIS_PUBLISHED,
	ANALYSIS_RETRY,
	ANALYSIS_STOPPED,
	ANALYSIS_FAILED
};
enum analysis_error {
	ANALYSIS_ERROR_NONE = 0,
	ANALYSIS_ERROR_SCRATCH = 1U << 0,
	ANALYSIS_ERROR_RESULT = 1U << 1,
	ANALYSIS_ERROR_SOURCES = 1U << 2,
	ANALYSIS_ERROR_ASNS = 1U << 3,
	ANALYSIS_ERROR_CLOCK = 1U << 4,
	ANALYSIS_ERROR_INPUT = 1U << 5,
	ANALYSIS_ERROR_PUBLICATION = 1U << 6,
	ANALYSIS_ERROR_POLLING = 1U << 7
};
enum analysis_allocation {
	ANALYSIS_ALLOC_OBSERVATION,
	ANALYSIS_ALLOC_POLLING,
	ANALYSIS_ALLOC_RESULT,
	ANALYSIS_ALLOC_SOURCES,
	ANALYSIS_ALLOC_ASNS
};

struct analysis_status {
	enum analysis_status_phase phase;
	int updating; /* Only STARTED has updating == 1. */
	unsigned int errors; /* SOURCES/ASNS may accompany PUBLISHED. */
	uint64_t started_ns;
	time_t completed_at; /* Set only after successful publication. */
	double duration_ms;
	/* Parts of duration_ms: polling service, and the copy of live state. */
	double polling_ms, copy_ms;
};

struct analysis_runtime_config {
	/* Opaque bytes; no poll_work dependency. */
	size_t polling_scratch_size;
	/* 1..1024; use 1024 for current behavior. */
	size_t source_prefix_capacity;
};

struct analysis_runtime_hooks {
	void *context;
	int (*stopped)(void *);
	int (*polling_service)(void *, void *scratch, size_t scratch_size);
	int (*probe_capacity)(void *, size_t *source_capacity,
	    size_t *asn_capacity);
	/*
	 * The adapter rechecks BOTH capacities, then copies
	 * one same-as-of cut into these owned objects. Growth returns
	 * COPY_RETRY before copying. A clock failure at the cut returns
	 * COPY_CLOCK_ERROR. Set asof_ns/start_ns and every input scalar/array,
	 * retain source and ASN totals even if a buffer is NULL, and set copied
	 * counts to zero for NULL buffers. Non-NULL buffers have the probed
	 * capacities. Do not replace/free them or
	 * retain result/observation. Compute ASN active5 at that cut, and clear
	 * every copied activity pointer before returning: no live pointers may
	 * escape this callback.
	 */
	int (*copy_input)(void *, struct analysis_result *,
	    struct obs_observation *, size_t source_capacity,
	    size_t asn_capacity);
	/*
	 * Optional clock_gettime equivalent: 0 success, -1 failure. When
	 * absent, use CLOCK_MONOTONIC/CLOCK_REALTIME. All fake clocks must
	 * share epochs with the adapter's asof_ns/capture start timestamps.
	 */
	int (*time)(void *, enum analysis_clock, struct timespec *);
	/*
	 * Required. Clear updating on every non-STARTED
	 * phase. Only PUBLISHED advances last-completed/highwater/cache-time.
	 * Do not retain the pointer.
	 */
	void (*status)(void *, const struct analysis_status *);
	/*
	 * Optional failure injection only: nonzero permits libc calloc, zero
	 * denies it. NOT an alternate allocator: published objects are
	 * eventually freed by snapshot_store using libc free, possibly after
	 * runtime destroy.
	 */
	int (*allow_allocation)(void *, enum analysis_allocation, size_t,
	    size_t);
};

/*
 * One caller at a time. init a fresh object once (or after destroy), not an
 * active runtime. init does not allocate; scratch is lazily allocated
 * once and reused across iterations, including growth retries. destroy must
 * run only after the last iteration. It frees scratch, never published results.
 * Configuration/hooks/publication must remain valid until destroy; init copies
 * config and hooks, and borrows publication/context. No callback may reenter.
 */
struct analysis_runtime {
	struct analysis_runtime_config config;
	struct analysis_runtime_hooks hooks;
	struct analysis_publication *publication;
	struct obs_observation *observation;
	void *polling_scratch;
	int initialized;
};

int analysis_runtime_init(struct analysis_runtime *,
    const struct analysis_runtime_config *,
    const struct analysis_runtime_hooks *, struct analysis_publication *);
void analysis_runtime_destroy(struct analysis_runtime *);

/*
 * One pass: 0 continue (published, degraded, or growth retry),
 * 1 stopped, -1 terminal error (scratch/result/clock/callback/publication).
 * Source/ASN allocation failure is nonfatal, as in the original loop.
 * Runtime owns each result's initial reference until publish succeeds, then
 * publication owns it. Publish failure releases it. Readers use snapshot_store.
 * The last stop check is immediately before publish.
 */
int analysis_runtime_iteration(void *);

/*
 * Pure in-place finish of an owned, immutable same-as-of input copy. No clocks,
 * live state, allocation, UI/history row types, callbacks, or publication.
 * source_prefix_capacity must be in 1..ANALYSIS_SOURCE_PREFIX_CAPACITY.
 */
void analysis_observability_finish(struct analysis_result *,
    const struct obs_observation *, size_t source_prefix_capacity);

#endif
