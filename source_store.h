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
#ifndef SOURCE_STORE_H
#define SOURCE_STORE_H

#include <sys/mman.h>

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*
 * Instantiate once after declaring the record type. Records never move;
 * callers own synchronization and any allocations inside a record. Records
 * are kept in recency order (source_store_touch); a removed record's slot is
 * vacant until the next insert reuses it, and the census skips it.
 */
#ifndef SOURCE_STORE_VALUE
#error SOURCE_STORE_VALUE must name the source record type
#endif
#ifndef SOURCE_STORE_CALLOC
#define SOURCE_STORE_CALLOC calloc
#endif
#ifndef SOURCE_STORE_MMAP
#define SOURCE_STORE_MMAP mmap
#endif
#ifndef SOURCE_STORE_MUNMAP
#define SOURCE_STORE_MUNMAP munmap
#endif

/*
 * Test builds define SOURCE_STORE_POISON: a removed record is filled with
 * junk (and poisoned for AddressSanitizer) until an insert reuses its slot,
 * which first checks the junk is intact. A write through a stale pointer to
 * a removed record, which no malloc check can see, then fails at reuse, and
 * under AddressSanitizer at the access itself.
 */
#ifdef SOURCE_STORE_POISON
#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#define SOURCE_STORE_ASAN 1
#endif
#endif
#if defined(__SANITIZE_ADDRESS__) && !defined(SOURCE_STORE_ASAN)
#define SOURCE_STORE_ASAN 1
#endif
#ifdef SOURCE_STORE_ASAN
#include <sanitizer/asan_interface.h>
#endif
#define SOURCE_STORE_JUNK 0xdf
#ifndef SOURCE_STORE_POISON_FAILED
#define SOURCE_STORE_POISON_FAILED() abort()
#endif
#endif

#define SOURCE_STORE_BLOCK 32
#define SOURCE_STORE_INITIAL 1024
#define SOURCE_STORE_MIGRATE 64
#define SOURCE_STORE_CALLBACK 4
#define SOURCE_STORE_RELEASE_PAGES 64

struct source_node {
	SOURCE_STORE_VALUE value;
	struct source_node *next[2];
	uint64_t hash;
	/* Recency order; newer also links the vacant list. */
	struct source_node *older, *newer;
	int vacant;
};

struct source_block {
	struct source_block *next;
	size_t used;
	struct source_node nodes[SOURCE_STORE_BLOCK];
};

struct source_index {
	struct source_node **buckets;
	size_t capacity, cursor, remaining, mapped_bytes, released;
	unsigned int generation;
	struct source_node *pending;
	struct source_index *next;
};

struct source_store {
	struct source_block *head, *tail;
	struct source_node *newest, *oldest, *vacant;
	size_t vacant_count;
	struct source_index *current, *old, *retired;
	size_t count, capacity, blocks, page_size, index_bytes, retired_bytes;
	size_t retry_count, last_units, max_units;
	uint64_t allocation_failures, release_failures, growths;
};

struct source_cursor {
	struct source_block *block;
	size_t offset;
};

#ifdef SOURCE_STORE_POISON
static inline void
source_store_poison(SOURCE_STORE_VALUE *value)
{
	memset(value, SOURCE_STORE_JUNK, sizeof(*value));
#ifdef SOURCE_STORE_ASAN
	ASAN_POISON_MEMORY_REGION(value, sizeof(*value));
#endif
}

static inline void
source_store_unpoison(SOURCE_STORE_VALUE *value)
{
	const unsigned char *p = (const unsigned char *)value;
	size_t i;

#ifdef SOURCE_STORE_ASAN
	ASAN_UNPOISON_MEMORY_REGION(value, sizeof(*value));
#endif
	for (i = 0; i < sizeof(*value); i++)
		if (p[i] != SOURCE_STORE_JUNK) {
			SOURCE_STORE_POISON_FAILED();
			break;
		}
}
#else
#define source_store_poison(value) ((void)(value))
#define source_store_unpoison(value) ((void)(value))
#endif

static inline struct source_cursor
source_store_cursor(const struct source_store *store)
{
	struct source_cursor cursor = {store->head, 0};
	return cursor;
}

static inline SOURCE_STORE_VALUE *
source_census_next(struct source_cursor *cursor)
{
	struct source_node *node;

	while (cursor->block != NULL) {
		if (cursor->offset < cursor->block->used) {
			node = &cursor->block->nodes[cursor->offset++];
			if (!node->vacant)
				return &node->value;
			continue;
		}
		cursor->block = cursor->block->next;
		cursor->offset = 0;
	}
	return NULL;
}

static inline void
source_recency_unlink(struct source_store *store, struct source_node *node)
{
	if (node->older != NULL)
		node->older->newer = node->newer;
	else
		store->oldest = node->newer;
	if (node->newer != NULL)
		node->newer->older = node->older;
	else
		store->newest = node->older;
	node->older = node->newer = NULL;
}

static inline void
source_recency_push(struct source_store *store, struct source_node *node)
{
	node->older = store->newest;
	node->newer = NULL;
	if (store->newest != NULL)
		store->newest->newer = node;
	else
		store->oldest = node;
	store->newest = node;
}

/* The record was just seen: it becomes the newest. */
static inline void
source_store_touch(struct source_store *store, SOURCE_STORE_VALUE *value)
{
	struct source_node *node = (struct source_node *)(void *)value;

	if (store->newest == node)
		return;
	source_recency_unlink(store, node);
	source_recency_push(store, node);
}

/* The record seen least recently, or NULL. */
static inline SOURCE_STORE_VALUE *
source_store_oldest(const struct source_store *store)
{
	return store->oldest != NULL ? &store->oldest->value : NULL;
}

/*
 * Removes a record; its slot is reused by the next insert. Not while the
 * index migrates (EBUSY): migration is bounded and short.
 */
static inline int
source_store_remove(struct source_store *store, SOURCE_STORE_VALUE *value)
{
	struct source_node *node = (struct source_node *)(void *)value;
	struct source_node **link;
	unsigned int generation;

	if (store->old != NULL || store->current == NULL) {
		errno = EBUSY;
		return -1;
	}
	generation = store->current->generation;
	link = &store->current
		    ->buckets[(size_t)node->hash & (store->capacity - 1)];
	while (*link != NULL && *link != node)
		link = &(*link)->next[generation];
	if (*link == NULL) {
		errno = ENOENT;
		return -1;
	}
	*link = node->next[generation];
	source_recency_unlink(store, node);
	source_store_poison(&node->value);
	node->vacant = 1;
	node->newer = store->vacant;
	store->vacant = node;
	store->vacant_count++;
	store->count--;
	return 0;
}

static inline SOURCE_STORE_VALUE *
source_store_find(const struct source_store *store, uint64_t hash,
    const void *key, int (*equal)(const SOURCE_STORE_VALUE *, const void *))
{
	size_t i;
	const struct source_index *indexes[2] = {store->current, store->old};
	for (i = 0; i < 2; i++) {
		struct source_node *node;
		const struct source_index *index = indexes[i];
		if (index == NULL)
			continue;
		node = index->buckets[(size_t)hash & (index->capacity - 1)];
		for (; node != NULL; node = node->next[index->generation])
			if (node->hash == hash && equal(&node->value, key))
				return &node->value;
	}
	return NULL;
}

static inline int
source_store_grow(struct source_store *store, size_t capacity)
{
	struct source_index *index;
	size_t bytes;

	if (store->old != NULL) {
		errno = EBUSY;
		return -1;
	}
	if (capacity < SOURCE_STORE_INITIAL ||
	    (capacity & (capacity - 1)) != 0 || capacity <= store->capacity ||
	    capacity > SIZE_MAX / sizeof(*index->buckets)) {
		errno = ENOMEM;
		return -1;
	}
	if (store->page_size == 0)
		store->page_size = (size_t)getpagesize();
	bytes = capacity * sizeof(*index->buckets);
	if (bytes > SIZE_MAX - (store->page_size - 1)) {
		errno = ENOMEM;
		return -1;
	}
	bytes = (bytes + store->page_size - 1) / store->page_size *
	    store->page_size;
	index = SOURCE_STORE_CALLOC(1, sizeof(*index));
	if (index == NULL)
		goto failed;
	/*
	 * Anonymous mapping is demand-zero. Never initialize the entire index.
	 */
	index->buckets = SOURCE_STORE_MMAP(NULL, bytes, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANON, -1, 0);
	if (index->buckets == MAP_FAILED) {
		free(index);
		goto failed;
	}
	index->capacity = capacity;
	index->mapped_bytes = bytes;
	index->generation =
	    store->current == NULL ? 0 : 1 - store->current->generation;
	store->old = store->current;
	if (store->old != NULL)
		store->old->remaining = store->count;
	store->current = index;
	store->capacity = capacity;
	store->index_bytes += bytes;
	store->retry_count = 0;
	store->growths++;
	return 0;
failed:
	store->allocation_failures++;
	store->retry_count = store->count > SIZE_MAX - SOURCE_STORE_BLOCK ?
	    SIZE_MAX :
	    store->count + SOURCE_STORE_BLOCK;
	errno = ENOMEM;
	return -1;
}

static inline int
source_store_reserve(struct source_store *store)
{
	size_t capacity =
	    store->capacity ? store->capacity : SOURCE_STORE_INITIAL;
	if (store->old != NULL ||
	    (store->capacity != 0 &&
		store->count < store->capacity - store->capacity / 4))
		return 0;
	if (store->current != NULL && store->count < store->retry_count)
		return 0;
	while (store->count >= capacity - capacity / 4) {
		if (capacity > SIZE_MAX / 2) {
			errno = ENOMEM;
			return -1;
		}
		capacity *= 2;
	}
	return source_store_grow(store, capacity);
}

static inline SOURCE_STORE_VALUE *
source_store_insert(struct source_store *store, uint64_t hash)
{
	size_t bucket;
	struct source_node *node;
	if (store->current == NULL) {
		errno = ENOMEM;
		return NULL;
	}
	if (store->vacant != NULL) {
		node = store->vacant;
		store->vacant = node->newer;
		store->vacant_count--;
		node->vacant = 0;
		node->newer = NULL;
		source_store_unpoison(&node->value);
	} else {
		if (store->tail == NULL ||
		    store->tail->used == SOURCE_STORE_BLOCK) {
			struct source_block *block =
			    SOURCE_STORE_CALLOC(1, sizeof(*block));
			if (block == NULL)
				return NULL;
			if (store->tail != NULL)
				store->tail->next = block;
			else
				store->head = block;
			store->tail = block;
			store->blocks++;
		}
		node = &store->tail->nodes[store->tail->used++];
	}
	node->hash = hash;
	bucket = (size_t)hash & (store->capacity - 1);
	unsigned int generation = store->current->generation;
	node->next[generation] = store->current->buckets[bucket];
	store->current->buckets[bucket] = node;
	source_recency_push(store, node);
	store->count++;
	return &node->value;
}

/*
 * One unit is one source move or one empty bucket. Even one huge collision
 * chain is resumable. Old links and bucket heads stay intact until retirement,
 * so a lookup never mistakes migration for a terminating hole/tombstone.
 */
static inline size_t
source_store_step(struct source_store *store, size_t limit)
{
	struct source_index *old = store->old;
	size_t units = 0;
	if (limit > SOURCE_STORE_MIGRATE)
		limit = SOURCE_STORE_MIGRATE;
	while (old != NULL && units < limit && old->cursor < old->capacity) {
		if (old->pending == NULL)
			old->pending = old->buckets[old->cursor];
		if (old->pending != NULL) {
			size_t bucket;
			struct source_node *node = old->pending;
			old->pending = node->next[old->generation];
			bucket = (size_t)node->hash & (store->capacity - 1);
			unsigned int generation = store->current->generation;
			node->next[generation] =
			    store->current->buckets[bucket];
			store->current->buckets[bucket] = node;
			old->remaining--;
		}
		if (old->pending == NULL)
			old->cursor++;
		units++;
	}
	if (old != NULL && old->cursor == old->capacity) {
		old->next = store->retired;
		store->retired = old;
		store->retired_bytes += old->mapped_bytes;
		store->old = NULL;
	}
	store->last_units = units;
	if (units > store->max_units)
		store->max_units = units;
	return units;
}

static inline size_t
source_store_backlog(const struct source_store *store)
{
	return store->old == NULL ?
	    0 :
	    store->old->capacity - store->old->cursor + store->old->remaining;
}

/*
 * Reclaim only a bounded number of pages per scheduler pass, never in a
 * packet callback. Shutdown may destroy the remaining mappings directly.
 */
static inline int
source_store_release(struct source_store *store)
{
	size_t bytes;
	struct source_index *index = store->retired;
	if (index == NULL)
		return 0;
	bytes = index->mapped_bytes - index->released;
	size_t limit = store->page_size * SOURCE_STORE_RELEASE_PAGES;
	if (bytes > limit)
		bytes = limit;
	if (SOURCE_STORE_MUNMAP((char *)index->buckets + index->released,
		bytes) == -1) {
		store->release_failures++;
		return -1;
	}
	index->released += bytes;
	store->index_bytes -= bytes;
	store->retired_bytes -= bytes;
	if (index->released == index->mapped_bytes) {
		store->retired = index->next;
		free(index);
	}
	return 0;
}

static inline void
source_store_destroy(struct source_store *store)
{
	struct source_block *block;
	size_t i;
	struct source_index *indexes[3] = {store->current, store->old,
	    store->retired};
	for (i = 0; i < 3; i++) {
		struct source_index *index = indexes[i];
		while (index != NULL) {
			struct source_index *next = index->next;
			(void)SOURCE_STORE_MUNMAP((char *)index->buckets +
				index->released,
			    index->mapped_bytes - index->released);
			free(index);
			index = next;
		}
	}
	block = store->head;
	while (block != NULL) {
		struct source_block *next = block->next;
		free(block);
		block = next;
	}
	memset(store, 0, sizeof(*store));
}

#endif
