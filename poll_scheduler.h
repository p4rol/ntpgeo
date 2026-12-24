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
#ifndef NTPGEO_POLL_SCHEDULER_H
#define NTPGEO_POLL_SCHEDULER_H

#include <stddef.h>
#include <stdint.h>

#include "accounting.h"
#include "polling_stats.h"

/*
 * Client polling evidence. Accounting records each mode-3 request against
 * its source and queues the source; each analysis pass takes short
 * batches, infers polling intervals, and applies the votes back. A full
 * queue falls back to bounded rescans of the source table, so no evidence
 * is dropped.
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
	struct poll_summary live_polling;
	uint64_t live_interval_count;
	double live_interval_sum;
	uint64_t live_interval_hist[HIST_BINS];
	struct poll_key poll_dirty_queue[POLL_DIRTY_CAPACITY];
	size_t poll_queue_head;
	size_t poll_queue_tail;
	size_t poll_queue_count;
	size_t poll_scan_cursor;
	size_t poll_scan_capacity;
	struct source_cursor poll_source_cursor;
	/*
	 * The packet being recorded arrived late: its interval is not evidence.
	 */
	int packet_poll_late;
};

/* One mode-3 request from src at the packet's tick and capture timestamp. */
void poll_scheduler_record(struct poll_scheduler *, struct live_source *,
    uint64_t tick, double timestamp);
/* Analysis's side: the next batch to infer from. */
size_t poll_scheduler_take(struct poll_scheduler *, struct accounting *,
    struct poll_work work[POLL_WORK_BATCH]);
void poll_scheduler_apply(struct poll_scheduler *, struct accounting *,
    struct poll_work *, size_t count);
void poll_scheduler_analyze(struct poll_scheduler *, struct accounting *,
    struct poll_work work[POLL_WORK_BATCH]);
/* The source table was disposed: restart any rescan from the beginning. */
void poll_scheduler_forget_sources(struct poll_scheduler *);
/* Forget all evidence between capture sessions. */
void poll_scheduler_reset(struct poll_scheduler *);

#endif
