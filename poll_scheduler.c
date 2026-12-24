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

#include "poll_scheduler.h"

static void poll_enqueue_source(struct poll_scheduler *, struct live_source *);
static struct live_source *poll_find(struct accounting *,
    const struct poll_key *);
static void poll_copy_work(struct poll_work *, struct live_source *, uint64_t);

static void
poll_enqueue_source(struct poll_scheduler *p, struct live_source *src)
{
	struct poll_key *key;
	if (src->poll.queued || src->poll.processing)
		return;
	if (p->poll_queue_count == POLL_DIRTY_CAPACITY) {
		p->live_polling.overflows++;
		p->live_polling.rescan = 1;
		return;
	}
	key = &p->poll_dirty_queue[p->poll_queue_tail];
	memset(key, 0, sizeof(*key));
	key->family = src->family;
	memcpy(key->address,
	    src->family == AF_INET ? (const void *)&src->addr4 :
				     (const void *)&src->addr6,
	    src->family == AF_INET ? 4 : 16);
	p->poll_queue_tail = (p->poll_queue_tail + 1) % POLL_DIRTY_CAPACITY;
	p->poll_queue_count++;
	src->poll.queued = 1;
}

void
poll_scheduler_record(struct poll_scheduler *p, struct live_source *src,
    uint64_t tick, double timestamp)
{
	struct poll_source *profile = &src->poll;
	p->live_polling.observations++;
	if (!profile->seen_client) {
		profile->seen_client = 1;
		profile->first_tick = tick;
		p->live_polling.client_sources++;
	}
	profile->last_tick = tick;
	if (p->packet_poll_late) {
		p->live_polling.late++;
		profile->flags |= POLL_LATE;
		profile->have_previous = 0;
	} else if (!profile->have_previous) {
		p->live_polling.first++;
		profile->previous_client = timestamp;
		profile->gap_epoch = p->live_polling.gap_epoch;
		profile->have_previous = 1;
	} else if (timestamp < profile->previous_client) {
		p->live_polling.reversed++;
		profile->flags |= POLL_REVERSED;
	} else {
		double interval = timestamp - profile->previous_client;
		if (profile->gap_epoch != p->live_polling.gap_epoch) {
			p->live_polling.gap++;
			profile->flags |= POLL_CAPTURE_GAP;
		} else if (interval > POLL_MAX_SECONDS) {
			p->live_polling.overlong++;
			profile->flags |= POLL_OVERLONG;
		} else {
			int bin = poll_bin(interval);
			if (src->interval_count == 0) {
				src->minute_first_interval_prev =
				    profile->previous_client;
				src->minute_first_interval = interval;
			}
			if (interval < 1.0) {
				p->live_polling.same_second++;
				profile->flags |= POLL_SAME_SECOND;
			}
			profile->count++;
			profile->sum += interval;
			profile->hist[bin]++;
			profile->sums[bin] += interval;
			src->interval_count++;
			src->interval_sum += interval;
			if (src->interval_count == 1 ||
			    interval < src->interval_min)
				src->interval_min = interval;
			if (src->interval_count == 1 ||
			    interval > src->interval_max)
				src->interval_max = interval;
			src->interval_hist[bin]++;
			p->live_interval_count++;
			p->live_interval_sum += interval;
			p->live_interval_hist[bin]++;
		}
		profile->previous_client = timestamp;
		profile->gap_epoch = p->live_polling.gap_epoch;
	}
	profile->revision++;
	if (!profile->dirty) {
		profile->dirty = 1;
		p->live_polling.pending++;
		poll_enqueue_source(p, src);
	}
}

static struct live_source *
poll_find(struct accounting *a, const struct poll_key *key)
{
	size_t len = key->family == AF_INET ? 4 : 16;
	return accounting_find_source(a, key->family, key->address, len);
}

static void
poll_copy_work(struct poll_work *work, struct live_source *src,
    uint64_t asof_ns)
{
	memset(work, 0, sizeof(*work));
	work->key.family = src->family;
	memcpy(work->key.address,
	    src->family == AF_INET ? (const void *)&src->addr4 :
				     (const void *)&src->addr6,
	    src->family == AF_INET ? 4 : 16);
	memcpy(work->input.hist, src->poll.hist, sizeof(work->input.hist));
	memcpy(work->input.sums, src->poll.sums, sizeof(work->input.sums));
	work->input.count = src->poll.count;
	work->input.requests = src->requests_mode3;
	work->input.first_tick = src->poll.first_tick;
	work->input.last_tick = src->poll.last_tick;
	work->input.revision = src->poll.revision;
	work->input.flags = src->poll.flags;
	work->asof_ns = asof_ns;
	src->poll.processing = 1;
}

/*
 * Short, bounded copies. Stable address keys survive source
 * rehashing. Overflow recovery scans bounded chunks; it never drops votes.
 */
size_t
poll_scheduler_take(struct poll_scheduler *p, struct accounting *a,
    struct poll_work work[POLL_WORK_BATCH])
{
	uint64_t asof_ns;
	size_t count = 0;
	accounting_service_sources(a);
	asof_ns = p->monotonic_ns();
	while (p->poll_queue_count != 0 && count < POLL_WORK_BATCH) {
		struct live_source *src;
		struct poll_key key = p->poll_dirty_queue[p->poll_queue_head];
		p->poll_queue_head =
		    (p->poll_queue_head + 1) % POLL_DIRTY_CAPACITY;
		p->poll_queue_count--;
		src = poll_find(a, &key);
		if (src == NULL)
			continue;
		src->poll.queued = 0;
		if (src->poll.dirty && !src->poll.processing)
			poll_copy_work(&work[count++], src, asof_ns);
	}
	if (p->live_polling.rescan && a->live_source_store.count != 0) {
		size_t n;
		p->poll_scan_capacity = a->live_source_store.count;
		if (p->poll_source_cursor.block == NULL)
			p->poll_source_cursor =
			    source_store_cursor(&a->live_source_store);
		for (n = 0; n < POLL_SCAN_SLOTS && count < POLL_WORK_BATCH;
		    n++) {
			struct live_source *src =
			    source_census_next(&p->poll_source_cursor);
			if (src == NULL) {
				p->poll_source_cursor =
				    source_store_cursor(&a->live_source_store);
				p->poll_scan_cursor = 0;
				p->live_polling.reanalysis_passes++;
				continue;
			}
			p->poll_scan_cursor++;
			if (src->poll.dirty && !src->poll.queued &&
			    !src->poll.processing)
				poll_copy_work(&work[count++], src, asof_ns);
		}
	}
	p->live_polling.scan_cursor = p->poll_scan_cursor;
	return count;
}

void
poll_scheduler_apply(struct poll_scheduler *p, struct accounting *a,
    struct poll_work *work, size_t count)
{
	size_t i;
	for (i = 0; i < count; i++) {
		struct poll_source *profile;
		int c;
		struct live_source *src = poll_find(a, &work[i].key);
		if (src == NULL)
			continue;
		profile = &src->poll;
		struct poll_vote vote = work[i].vote;
		for (c = 0; c < POLL_COHORTS; c++) {
			if (profile->vote_mask & (1U << c)) {
				p->live_polling.requests[c] -=
				    profile->vote_requests;
				p->live_polling.intervals[c] -=
				    profile->vote_intervals;
				p->live_polling
				    .votes[c][(int)profile->vote_bin]--;
				p->live_polling
				    .common[c][profile->vote_common < 0 ?
					    POLL_COMMON :
					    (int)profile->vote_common]--;
				if (profile->vote_flags)
					p->live_polling.low_confidence[c]--;
			}
			if (vote.mask & (1U << c)) {
				p->live_polling.requests[c] +=
				    work[i].input.requests;
				p->live_polling.intervals[c] +=
				    work[i].input.count;
				p->live_polling.votes[c][(int)vote.bin]++;
				p->live_polling.common[c][vote.common < 0 ?
					POLL_COMMON :
					(int)vote.common]++;
				if (vote.flags)
					p->live_polling.low_confidence[c]++;
			}
		}
		if (!profile->analyzed) {
			profile->analyzed = 1;
			p->live_polling.analyzed_sources++;
		}
		profile->vote_mask = vote.mask;
		profile->vote_bin = vote.bin;
		profile->vote_common = vote.common;
		profile->vote_flags = vote.flags;
		profile->vote_requests = work[i].input.requests;
		profile->vote_intervals = work[i].input.count;
		profile->analyzed_ns = work[i].asof_ns;
		p->live_polling.inferred_asof_ns = work[i].asof_ns;
		profile->processing = 0;
		if (profile->revision == work[i].input.revision) {
			profile->dirty = 0;
			p->live_polling.pending--;
		} else
			poll_enqueue_source(p, src);
	}
	if (p->live_polling.pending == 0) {
		p->live_polling.rescan = 0;
		p->poll_scan_cursor = 0;
		memset(&p->poll_source_cursor, 0,
		    sizeof(p->poll_source_cursor));
	}
}

void
poll_scheduler_analyze(struct poll_scheduler *p, struct accounting *a,
    struct poll_work work[POLL_WORK_BATCH])
{
	int round;
	for (round = 0; round < POLL_WORK_ROUNDS; round++) {
		size_t i;
		size_t count = poll_scheduler_take(p, a, work);
		for (i = 0; i < count; i++)
			work[i].vote = poll_infer(&work[i].input);
		poll_scheduler_apply(p, a, work, count);
		if (count == 0)
			break;
	}
}

void
poll_scheduler_forget_sources(struct poll_scheduler *p)
{
	memset(&p->poll_source_cursor, 0, sizeof(p->poll_source_cursor));
	p->poll_scan_cursor = p->poll_scan_capacity = 0;
}

void
poll_scheduler_reset(struct poll_scheduler *p)
{
	p->live_interval_count = 0;
	p->live_interval_sum = 0.0;
	memset(p->live_interval_hist, 0, sizeof(p->live_interval_hist));
	memset(&p->live_polling, 0, sizeof(p->live_polling));
	p->poll_queue_head = p->poll_queue_tail = p->poll_queue_count = 0;
	p->poll_scan_cursor = p->poll_scan_capacity = 0;
}
