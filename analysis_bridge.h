#ifndef NTPGEO_ANALYSIS_BRIDGE_H
#define NTPGEO_ANALYSIS_BRIDGE_H

#include <stdatomic.h>
#include <stdint.h>
#include <time.h>

#include "accounting.h"
#include "analysis.h"
#include "analysis_snapshot.h"
#include "analysis_worker.h"
#include "asn_table.h"
#include "diagnostics.h"
#include "poll_scheduler.h"
#include "snapshot_store.h"
#include "thread_safety.h"

/*
 * The analysis worker's side of the program: what it copies from live state
 * (under state_lock, briefly), the polling work it runs, its clock, the
 * published snapshot the live view reads, and its status for the Health
 * page. The worker thread and runtime live here too.
 */
struct analysis_bridge {
	/* Wiring */
	struct accounting *accounting;
	struct poll_scheduler *polls;
	const struct asn_table *asn;
	/* The cloud ranges, for region names; NULL or empty when off. */
	const struct cloud_table *clouds;
	const uint64_t *capture_start_ns;
	atomic_int *workers_stop;
	struct diagnostic_sink *diagnostics;
	int (*monotonic)(struct timespec *);
	time_t (*wall)(void);
	/* The published snapshot */
	struct ts_mutex analysis_lock;
	struct analysis_result *published_analysis;
	struct analysis_publication analysis_publication;
	/* Status, under analysis_lock */
	time_t analysis_last_completed;
	double analysis_last_ms, analysis_highwater_ms;
	/* The peak pass's polling and copy parts. */
	double analysis_peak_polling_ms, analysis_peak_copy_ms;
	int analysis_updating;
	unsigned int analysis_reported_errors;
	/* The worker */
	struct analysis_worker analysis_worker_state;
	struct analysis_runtime analysis_runtime_state;
};

/* The publication points into the bridge itself. */
#define ANALYSIS_BRIDGE_PUBLICATION(bridge) \
	{&(bridge).analysis_lock, &(bridge).published_analysis, 0}

/* Initialises the runtime once; the worker thread then runs its iterations. */
int analysis_bridge_prepare(struct analysis_bridge *);
struct analysis_result *analysis_bridge_acquire(struct analysis_bridge *);
void analysis_bridge_release(struct analysis_result *);

#endif
