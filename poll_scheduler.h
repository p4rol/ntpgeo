#ifndef NTPGEO_POLL_SCHEDULER_H
#define NTPGEO_POLL_SCHEDULER_H

#include <stddef.h>
#include <stdint.h>

#include "accounting.h"
#include "polling_stats.h"

/*
 * Client polling evidence. The capture thread records each mode-3 request
 * against its source and queues the source; the analysis worker takes short
 * batches under state_lock, infers polling intervals without the lock, and
 * applies the votes back. A full queue falls back to bounded rescans of the
 * source table, so no evidence is dropped.
 */

struct poll_key {
	int family;
	unsigned char address[16];
};
struct poll_work {
	struct poll_key key;
	struct poll_input input;
	struct poll_vote vote;
	uint64_t asof_ns;
};

struct poll_scheduler {
	uint64_t (*monotonic_ns)(void);
	struct poll_summary live_polling GUARDED_BY(state_lock);
	uint64_t live_interval_count GUARDED_BY(state_lock);
	double live_interval_sum GUARDED_BY(state_lock);
	uint64_t live_interval_hist[HIST_BINS] GUARDED_BY(state_lock);
	struct poll_key poll_dirty_queue[POLL_DIRTY_CAPACITY]
	    GUARDED_BY(state_lock);
	size_t poll_queue_head GUARDED_BY(state_lock);
	size_t poll_queue_tail GUARDED_BY(state_lock);
	size_t poll_queue_count GUARDED_BY(state_lock);
	size_t poll_scan_cursor GUARDED_BY(state_lock);
	size_t poll_scan_capacity GUARDED_BY(state_lock);
	struct source_cursor poll_source_cursor GUARDED_BY(state_lock);
	/*
	 * The packet being recorded arrived late: its interval is not evidence.
	 */
	int packet_poll_late GUARDED_BY(state_lock);
};

/* One mode-3 request from src at the packet's tick and capture timestamp. */
void poll_scheduler_record(struct poll_scheduler *, struct live_source *,
    uint64_t tick, double timestamp) REQUIRES(state_lock);
/* Worker side: batches under the lock, inference outside it. */
size_t poll_scheduler_take(struct poll_scheduler *, struct accounting *,
    struct poll_work work[POLL_WORK_BATCH]) EXCLUDES(state_lock);
void poll_scheduler_apply(struct poll_scheduler *, struct accounting *,
    struct poll_work *, size_t count) EXCLUDES(state_lock);
void poll_scheduler_analyze(struct poll_scheduler *, struct accounting *,
    struct poll_work work[POLL_WORK_BATCH]) EXCLUDES(state_lock);
/* The source table was disposed: restart any rescan from the beginning. */
void poll_scheduler_forget_sources(struct poll_scheduler *)
    REQUIRES(state_lock);
/* Forget all evidence between capture sessions. */
void poll_scheduler_reset(struct poll_scheduler *) REQUIRES(state_lock);

#endif
