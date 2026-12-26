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
#include <sys/mman.h>

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#include "source_store_faults.h"
#define SOURCE_STORE_CALLOC growth_calloc
#define SOURCE_STORE_MMAP growth_mmap
#define SOURCE_STORE_MUNMAP growth_munmap
#include "../src/coordinator.h"
#include "coordinator_fixture.h"
#define SOURCE_STORE_VALUE struct live_source
#include "../src/source_store.h"

static int fail_map, fail_block, fail_metadata, fail_unmap;
static size_t unmap_max;
static uint64_t chunk_max;
static uint64_t block_max;

static uint64_t
wall_ns(void)
{
	struct timespec ts;
	assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static size_t
step(struct source_store *store, size_t limit)
{
	uint64_t began = wall_ns();
	size_t units = source_store_step(store, limit);
	uint64_t elapsed = wall_ns() - began;
	if (elapsed > chunk_max)
		chunk_max = elapsed;
	assert(units <= SOURCE_STORE_MIGRATE && units <= limit);
	return units;
}

void *
growth_calloc(size_t count, size_t size)
{
	uint64_t began;
	if (fail_metadata && size == sizeof(struct source_index)) {
		fail_metadata = 0;
		errno = ENOMEM;
		return NULL;
	}
	if (fail_block && size == sizeof(struct source_block)) {
		fail_block = 0;
		errno = ENOMEM;
		return NULL;
	}
	began = wall_ns();
	void *result = calloc(count, size);
	uint64_t elapsed = wall_ns() - began;
	if (size == sizeof(struct source_block) && elapsed > block_max)
		block_max = elapsed;
	return result;
}

void *
growth_mmap(void *address, size_t size, int prot, int flags, int fd,
    off_t offset)
{
	if (fail_map) {
		fail_map = 0;
		errno = ENOMEM;
		return MAP_FAILED;
	}
	return mmap(address, size, prot, flags, fd, offset);
}

int
growth_munmap(void *address, size_t size)
{
	if (fail_unmap) {
		fail_unmap = 0;
		errno = EINVAL;
		return -1;
	}
	if (size > unmap_max)
		unmap_max = size;
	return munmap(address, size);
}

static int
equal(const struct live_source *value, const void *key)
{
	return value->first_tick == *(const uint64_t *)key;
}

static void
verify(struct source_store *store, struct live_source *saved[], size_t count)
{
	struct source_cursor cursor;
	assert(store->count == count);
	cursor = source_store_cursor(store);
	struct live_source *value;
	size_t seen = 0;
	while ((value = source_census_next(&cursor)) != NULL) {
		assert(value == saved[seen] && value->first_tick == seen &&
		    value->packets == seen + 1);
		assert(source_store_find(store, 1, &value->first_tick, equal) ==
		    value);
		seen++;
	}
	assert(seen == count);
	uint64_t absent = UINT64_MAX;
	assert(source_store_find(store, 1, &absent, equal) == NULL);
}

static void
test_natural_growth(void)
{
	struct source_cursor cursor;
	size_t i;
	const size_t count = 100000;
	struct source_store store = {0};
	struct live_source **saved = calloc(count, sizeof(*saved));
	assert(saved != NULL);
	for (i = 0; i < count; i++) {
		assert(step(&store, SOURCE_STORE_CALLBACK) <=
		    SOURCE_STORE_CALLBACK);
		assert(source_store_reserve(&store) == 0);
		saved[i] = source_store_insert(&store, i);
		assert(saved[i] != NULL);
		saved[i]->first_tick = i;
		saved[i]->packets = i + 1;
		assert(source_store_find(&store, i, &saved[i]->first_tick,
			   equal) == saved[i]);
	}
	assert(store.growths == 9 && store.allocation_failures == 0);
	cursor = source_store_cursor(&store);
	struct live_source *value;
	uint64_t total = 0;
	size_t seen = 0;
	while ((value = source_census_next(&cursor)) != NULL) {
		assert(value == saved[seen] && value->first_tick == seen);
		assert(source_store_find(&store, value->first_tick,
			   &value->first_tick, equal) == value);
		total += value->packets;
		seen++;
	}
	assert(seen == count && total == (uint64_t)count * (count + 1) / 2);
	/* Exact census/lookup while latest growth is partial. */
	assert(store.old != NULL);
	while (store.old != NULL)
		assert(step(&store, 64) <= 64);
	unmap_max = 0;
	while (store.retired != NULL)
		assert(source_store_release(&store) == 0);
	assert(unmap_max <= store.page_size * SOURCE_STORE_RELEASE_PAGES);
	for (i = 0; i < count; i++)
		assert(source_store_find(&store, i, &saved[i]->first_tick,
			   equal) == saved[i]);
	source_store_destroy(&store);
	free(saved);
}

static void
test_collision_insert(void)
{
	size_t i;
	struct source_store store = {0};
	struct live_source *saved[64];
	assert(source_store_reserve(&store) == 0);
	for (i = 0; i < 32; i++) {
		saved[i] = source_store_insert(&store, 1);
		assert(saved[i] != NULL);
		saved[i]->first_tick = i;
		saved[i]->packets = i + 1;
	}
	assert(source_store_grow(&store, 2048) == 0);
	assert(step(&store, 4) == 4);
	for (i = 32; i < 64; i++) {
		saved[i] = source_store_insert(&store, 1);
		assert(saved[i] != NULL);
		/*
		 * Record initialization must leave its cold index links intact.
		 */
		memset(saved[i], 0, sizeof(*saved[i]));
		saved[i]->first_tick = i;
		saved[i]->packets = i + 1;
		verify(&store, saved, i + 1);
		assert(step(&store, 4) <= 4);
	}
	while (store.old != NULL) {
		assert(step(&store, 64) <= 64);
		verify(&store, saved, 64);
	}
	assert(source_store_grow(&store, 4096) == 0);
	while (store.old != NULL) {
		assert(step(&store, 64) <= 64);
		verify(&store, saved, 64);
	}
	source_store_destroy(&store);
}

/*
 * Growth serviced between inserts, as the capture loop does: each insert
 * steps the migration a little, and a larger service step with release
 * runs between them; afterwards the migration and release finish.
 */
static void
test_interleaved_service(void)
{
	uint64_t key;
	struct source_store store = {0};
	for (key = 0; key < 20000; key++) {
		struct live_source *value;
		assert(source_store_step(&store, 4) <= 4);
		assert(source_store_reserve(&store) == 0);
		value = source_store_insert(&store, key);
		assert(value != NULL);
		value->first_tick = key;
		value->packets = key + 1;
		uint64_t previous = key / 2;
		value = source_store_find(&store, previous, &previous, equal);
		assert(value != NULL && value->packets == previous + 1);
		assert(source_store_step(&store, 64) <= 64);
		assert(source_store_release(&store) == 0);
	}
	while (store.old != NULL || store.retired != NULL) {
		assert(source_store_step(&store, 64) <= 64);
		assert(source_store_release(&store) == 0);
	}
	assert(store.count == 20000 && store.max_units <= 64);
	source_store_destroy(&store);
}

static struct live_source *
live_lookup(uint32_t id)
{
	struct in_addr address = {htonl(0xc0000000U + id)};
	return accounting_find_source(&accounting, AF_INET, &address,
	    sizeof(address));
}

static void
emit_source(uint32_t id, int request, unsigned int version, double seconds)
{
	struct sockaddr_in sa = {0};
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(0xc0000000U + id);
	accounting.packet_timestamp = 1700000040.0 + seconds;
	accounting.packet_mono_tick = 2000 + (uint64_t)seconds;
	accounting_track_source(&accounting, (const struct sockaddr *)&sa, "US",
	    (time_t)accounting.packet_timestamp, request, version);
}

static int
reference_order(const void *a, const void *b)
{
	const struct live_source *left = *(const struct live_source *const *)a;
	const struct live_source *right = *(const struct live_source *const *)b;
	if (left->packets != right->packets)
		return left->packets > right->packets ? -1 : 1;
	return live_source_address_compare(left, right);
}

static void
check_heap(void)
{
	size_t i;
	struct live_source **all =
	    calloc(accounting.live_source_store.count, sizeof(*all));
	struct live_source *top[LIVE_SOURCE_CACHE_MAX], *src;
	struct source_cursor cursor =
	    source_store_cursor(&accounting.live_source_store);
	size_t count = 0;
	assert(all != NULL);
	while ((src = source_census_next(&cursor)) != NULL)
		all[count++] = src;
	assert(count == accounting.live_source_store.count);
	for (i = 0; i < accounting.live_top_heap_count; i++) {
		assert(accounting.live_top_heap[i]->top_heap_index == i);
		top[i] = accounting.live_top_heap[i];
	}
	qsort(all, count, sizeof(*all), reference_order);
	qsort(top, accounting.live_top_heap_count, sizeof(top[0]),
	    reference_order);
	for (i = 0; i < accounting.live_top_heap_count; i++)
		assert(top[i] == all[i]);
	free(all);
}

static void
clear_jobs(void)
{
	while (history_session.db_writer_context.queue.count != 0) {
		struct flush_job job;
		assert(db_writer_queue_take(&history_session.db_writer_context
						.queue,
			   &job) == 0);
		db_writer_job_destroy(&job);
	}
	history_session.db_writer_context.queue.queued_bytes =
	    history_session.db_writer_context.queue.active_bytes = 0;
}

static void
reset_live(void)
{
	clear_jobs();
	capture_close();
	memset(accounting.mem, 0, sizeof(accounting.mem));
	memset(accounting.live_mem, 0, sizeof(accounting.live_mem));
	history_session.session_history.active =
	    history_session.session_history.closing =
		history_session.session_history.shutdown = 0;
	history_session.db_writer_context.queue.stop_requested =
	    history_session.db_writer_context.queue.cancel_requested = 0;
	accounting.source_tracking_alloc_failures =
	    accounting.live_tracked_packets = 0;
	strlcpy(options.asn_mode, "off", sizeof(options.asn_mode));
	accounting.mem_minute = 1700000040ULL / 60;
	accounting_reset_minute_sources(&accounting);
	memset(&accounting.source_capacity, 0,
	    sizeof(accounting.source_capacity));
}

static void
check_flush(size_t count, uint64_t packets, uint64_t minute)
{
	const struct flush_job *job;
	size_t i;
	assert(session_flush_enqueue(&history_session, 1) == 0 &&
	    history_session.db_writer_context.queue.count == 1);
	job = &history_session.db_writer_context.queue
		   .jobs[history_session.db_writer_context.queue.head];
	unsigned char seen[7001] = {0};
	uint64_t total = 0;
	assert(job->source_count == count);
	for (i = 0; i < count; i++) {
		struct source_persist_row expected;
		const struct source_persist_row *src = &job->persist_rows[i];
		uint32_t id = ntohl(src->addr4.s_addr) - 0xc0000000U;
		assert(id > 0 && id <= 7000 && !seen[id]);
		seen[id] = 1;
		assert(src->minute == minute && src->minute_packets != 0);
		source_persist_project(&expected, live_lookup(id));
		assert(memcmp(src, &expected, sizeof(*src)) == 0);
		total += src->minute_packets;
	}
	assert(total == packets);
	clear_jobs();
}

static void
test_production_fidelity(void)
{
	size_t taken;
	unsigned int round;
	int pass;
	uint32_t n;
	const uint32_t population = 7000;
	struct live_source **saved = calloc(population + 1, sizeof(*saved));
	struct poll_work *work = calloc(POLL_WORK_BATCH, sizeof(*work));
	assert(saved != NULL && work != NULL);
	reset_live();
	for (round = 0; round < 5; round++) {
		uint32_t id;
		for (id = 1; id <= population; id++) {
			struct live_source *src;
			emit_source(id, 1, round % 4 + 1, (double)round * 64);
			src = live_lookup(id);
			if (round == 0)
				saved[id] = src;
			assert(src != NULL && src == saved[id] &&
			    src->packets == round + 1);
			assert(src->requests_mode3 == round + 1 &&
			    src->minute_client_requests == round + 1);
		}
		if (round == 0)
			assert(accounting.live_source_store.old != NULL);
		check_heap();
	}
	assert(accounting.live_source_store.count == population &&
	    polls.live_polling.pending == population &&
	    polls.live_polling.rescan);
	for (int i = 0; i < 64; i++)
		emit_source(population, 0, 4, 300);
	emit_source(4, 1, 4, 320);
	emit_source(4, 1, 4, 384);
	check_heap();
	assert(saved[population]->packets == 69 && saved[4]->packets == 7);
	assert(source_store_grow(&accounting.live_source_store,
		   accounting.live_source_store.capacity * 2) == 0);
	taken = poll_scheduler_take(&polls, &accounting, work);
	assert(taken == POLL_WORK_BATCH &&
	    accounting.live_source_store.old != NULL);
	uint32_t id;
	memcpy(&id, work[0].key.address, sizeof(id));
	id = ntohl(id) - 0xc0000000U;
	assert(id == 1 && saved[id]->poll.processing);
	emit_source(id, 1, 4, 512);
	accounting_service_sources(&accounting);
	assert(saved[id] == live_lookup(id));
	for (size_t i = 0; i < taken; i++)
		work[i].vote = poll_infer(&work[i].input);
	poll_scheduler_apply(&polls, &accounting, work, taken);
	assert(saved[id]->poll.dirty && saved[id]->poll.queued &&
	    !saved[id]->poll.processing);
	for (pass = 0; polls.live_polling.pending != 0; pass++) {
		assert(pass < 100);
		poll_scheduler_analyze(&polls, &accounting, work);
	}
	assert(!polls.live_polling.rescan && polls.poll_queue_count == 0 &&
	    accounting.live_source_store.old != NULL);
	for (n = 1; n <= population; n++) {
		assert(live_lookup(n) == saved[n]);
		assert(!saved[n]->poll.dirty && !saved[n]->poll.queued &&
		    !saved[n]->poll.processing);
		assert(
		    saved[n]->poll.vote_requests == saved[n]->requests_mode3);
		assert(saved[n]->poll.vote_intervals == saved[n]->poll.count);
		assert(saved[n]->version_mask == 15 &&
		    saved[n]->minute_version_mask == 15);
	}
	assert(polls.live_polling.requests[0] == 35003 &&
	    polls.live_polling.intervals[0] == 28003);
	assert(polls.live_polling.votes[0][poll_bin(64)] == population);
	assert(polls.live_polling.requests[1] == 13 &&
	    polls.live_polling.intervals[1] == 11);
	assert(polls.live_polling.votes[1][poll_bin(64)] == 2);
	assert(obs_bin_sum(accounting.live_observation.last, OBS_LAST_SLOTS,
		   3000, 300) == 0);
	check_heap();
	uint64_t minute = accounting.mem_minute;
	check_flush(population, 35067, minute);
	/* Closure never forces an unbounded finish. */
	assert(accounting.live_source_store.old != NULL);
	accounting.mem_minute++;
	accounting_reset_minute_sources(&accounting);
	for (n = 1; n <= 257; n++)
		emit_source(n, 0, 4, 600);
	struct live_source before = *saved[1];
	history_session.db_writer_context.queue.cancel_requested = 1;
	assert(session_flush_enqueue(&history_session, 1) == -1 &&
	    history_session.db_writer_context.queue.count == 0);
	assert(memcmp(&before, saved[1], sizeof(before)) == 0);
	history_session.db_writer_context.queue.cancel_requested = 0;
	check_flush(257, 257, accounting.mem_minute);
	check_heap();
	for (n = 258; n <= population; n++)
		assert(saved[n]->minute == minute);
	while (accounting.live_source_store.old != NULL ||
	    accounting.live_source_store.retired != NULL)
		accounting_service_sources(&accounting);
	assert(accounting.live_source_store.max_units <= 64 &&
	    accounting.live_source_store.count == population);
	assert(accounting.source_growth_callback_max_units <=
	    SOURCE_STORE_CALLBACK);
	printf("production growth metrics: source=%zu node=%zu block=%zu "
	       "max_units=%zu callback_max_units=%zu "
	       "migrate_last/max_us=%.3f/%.3f release_last/max_us=%.3f/%.3f\n",
	    sizeof(struct live_source), sizeof(struct source_node),
	    sizeof(struct source_block), accounting.live_source_store.max_units,
	    accounting.source_growth_callback_max_units,
	    (double)accounting.source_growth_last_ns / 1000.0,
	    (double)accounting.source_growth_max_ns / 1000.0,
	    (double)accounting.source_release_last_ns / 1000.0,
	    (double)accounting.source_release_max_ns / 1000.0);
	free(saved);
	free(work);
	reset_live();
}

static void
test_production_failure(void)
{
	struct live_source *saved;
	uint32_t id;
	reset_live();
	for (id = 1; id <= 768; id++)
		emit_source(id, 0, 4, 0);
	saved = live_lookup(1);
	fail_map = 1;
	emit_source(769, 0, 4, 0);
	assert(accounting.live_source_store.count == 769 &&
	    live_lookup(769) != NULL);
	assert(accounting.live_source_store.allocation_failures == 1 &&
	    accounting.source_tracking_alloc_failures == 0);
	assert(!accounting.source_capacity.tracking_incomplete);
	for (id = 770; id <= 832; id++)
		emit_source(id, 0, 4, 0);
	assert(accounting.live_source_store.count == 832 &&
	    live_lookup(1) == saved &&
	    accounting.live_source_store.old != NULL);
	fail_block = 1;
	emit_source(833, 0, 4, 0);
	assert(accounting.live_source_store.count == 832 &&
	    live_lookup(833) == NULL &&
	    accounting.source_tracking_alloc_failures == 1);
	assert(accounting.source_capacity.tracking_incomplete);
	assert(saved->packets == 1 && live_lookup(1) == saved);
	emit_source(833, 0, 4, 0);
	emit_source(1, 0, 4, 1);
	assert(
	    accounting.live_source_store.count == 833 && saved->packets == 2);
	assert(accounting.source_capacity.tracking_incomplete);
	check_heap();
	stop_requested = 1;
	live_source_dispose();
	assert(accounting.live_source_store.count == 0 &&
	    accounting.live_source_store.capacity == 0 &&
	    accounting.live_top_heap_count == 0);
	assert(accounting.live_source_store.current == NULL &&
	    accounting.live_source_store.old == NULL &&
	    accounting.live_source_store.retired == NULL);
	assert(live_lookup(1) == NULL);
	stop_requested = 0;
	reset_live();
	printf(
	    "production source-growth fidelity passed: partial lookup, exact "
	    "heap, repeated updates, poll revision/rescan, idle expiry, minute "
	    "census/closure, cancellation, allocation recovery\n");
}

static void
test_source_capacity_limit(void)
{
	uint32_t id;
	reset_live();
	accounting.source_capacity.record_limit = 8;
	accounting.source_capacity.limit_rejections = 0;
	accounting.source_capacity.tracking_incomplete = 0;
	for (id = 1; id <= 16; id++)
		emit_source(id, 0, 4, 1);
	assert(accounting.live_source_store.count == 8);
	assert(accounting.source_capacity.limit_rejections == 8 &&
	    accounting.source_capacity.tracking_incomplete);
	accounting.source_capacity.record_limit = 0;
	reset_live();
	printf("source capacity policy passed: retained-record limit, "
	       "rejection attempts, sticky incomplete flag\n");
}

int
main(void)
{
	size_t i;

	assert(pledge("stdio", NULL) == 0);
	struct source_store store = {0};
	struct live_source *saved[900];
	fail_map = 1;
	assert(source_store_reserve(&store) == -1 && store.current == NULL &&
	    store.count == 0);
	assert(source_store_reserve(&store) == 0);
	for (i = 0; i < 769; i++) {
		if (i == 768)
			fail_map = 1;
		int rc = source_store_reserve(&store);
		assert(rc == 0 || (i == 768 && rc == -1));
		saved[i] = source_store_insert(&store, 1);
		assert(saved[i] != NULL);
		saved[i]->first_tick = i;
		saved[i]->packets = i + 1;
	}
	verify(&store, saved, 769);
	assert(store.allocation_failures == 2 && store.old == NULL);
	assert(source_store_grow(&store, 2048) == 0);
	assert(source_store_grow(&store, 4096) == -1 && errno == EBUSY);
	/*
	 * All records collide, so a slot-only budget would hide a whole-chain
	 * loop.
	 */
	assert(step(&store, 4) == 4);
	assert(store.old != NULL && store.old->remaining == 766);
	verify(&store, saved, 769);
	size_t passes = 0;
	while (store.old != NULL) {
		assert(step(&store, SIZE_MAX) <= SOURCE_STORE_MIGRATE);
		verify(&store, saved, 769);
		passes++;
	}
	assert(passes > 20 && store.max_units == 64 &&
	    source_store_backlog(&store) == 0);
	unmap_max = 0;
	while (store.retired != NULL)
		assert(source_store_release(&store) == 0);
	assert(unmap_max <= store.page_size * SOURCE_STORE_RELEASE_PAGES);
	assert(store.retired_bytes == 0);
	fail_metadata = 1;
	assert(source_store_grow(&store, 4096) == -1 && store.old == NULL);
	verify(&store, saved, 769);
	/* Failure to allocate another record must not corrupt chains/census. */
	for (i = 769; i < 800; i++) {
		saved[i] = source_store_insert(&store, 1);
		assert(saved[i]);
		saved[i]->first_tick = i;
		saved[i]->packets = i + 1;
	}
	fail_block = 1;
	assert(source_store_insert(&store, 1) == NULL && store.count == 800);
	verify(&store, saved, 800);
	saved[800] = source_store_insert(&store, 1);
	assert(saved[800]);
	saved[800]->first_tick = 800;
	saved[800]->packets = 801;
	assert(source_store_grow(&store, 4096) == 0);
	assert(step(&store, 7) == 7);
	verify(&store, saved, 801);
	while (store.old != NULL) {
		/*
		 * Updates found through either index change the same stable
		 * record.
		 */
		uint64_t key = 400;
		struct live_source *value =
		    source_store_find(&store, 1, &key, equal);
		assert(value == saved[key]);
		value->packets++;
		assert(step(&store, 64) <= 64);
		assert(saved[key]->packets == key + 2);
		value->packets--;
		verify(&store, saved, 801);
	}
	assert(source_store_grow(&store, 65536) == 0);
	while (store.old != NULL)
		assert(step(&store, 64) <= 64);
	assert(source_store_grow(&store, 131072) == 0);
	while (store.old != NULL)
		assert(step(&store, 64) <= 64);
	verify(&store, saved, 801);
	/* An index larger than the reclaim budget must span several passes. */
	unmap_max = 0;
	fail_unmap = 1;
	size_t retired_bytes = store.retired_bytes;
	assert(source_store_release(&store) == -1 &&
	    store.retired_bytes == retired_bytes);
	while (store.retired != NULL)
		assert(source_store_release(&store) == 0);
	assert(unmap_max == store.page_size * SOURCE_STORE_RELEASE_PAGES);
	assert(store.release_failures == 1 && store.retired_bytes == 0);
	assert(source_store_grow(&store, 262144) == 0);
	assert(step(&store, 7) == 7);
	verify(&store, saved, 801);
	/*
	 * Cancellation disposes current + partial old + record blocks safely.
	 */
	source_store_destroy(&store);
	assert(store.current == NULL && store.old == NULL &&
	    store.retired == NULL && store.count == 0);
	assert(source_store_reserve(&store) == 0);
	source_store_destroy(&store);
	test_natural_growth();
	test_collision_insert();
	test_interleaved_service();
	test_production_fidelity();
	test_production_failure();
	test_source_capacity_limit();
	printf("source store tests passed: collision chain, 100k natural "
	       "growth, interleaved service, partial lookup/census, stable "
	       "records, mmap/block failure, bounded release, cancellation; "
	       "chunk_max_us=%.3f block_alloc_max_us=%.3f block_bytes=%zu\n",
	    (double)chunk_max / 1000.0, (double)block_max / 1000.0,
	    sizeof(struct source_block));
	return 0;
}
