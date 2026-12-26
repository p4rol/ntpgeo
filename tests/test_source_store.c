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
/*
 * The address store against a simple model: random inserts, touches,
 * removals and index migration steps, with a hash that collides often. After
 * every step the store holds exactly the model's records, finds each of
 * them and nothing else, keeps them in the model's recency order, and its
 * census skips vacant slots.
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct item {
	uint32_t key;
};

/* Built with SOURCE_STORE_POISON: a damaged vacant record is counted. */
static size_t poison_failures;
#define SOURCE_STORE_POISON_FAILED() (poison_failures++)
#define SOURCE_STORE_VALUE struct item
#include "../src/source_store.h"

#define KEYS 1500
#define STEPS 60000

static struct source_store store;
/* The model: presence, and keys from oldest to newest. */
static int present[KEYS];
static uint32_t order[KEYS];
static size_t count;

static uint64_t
hash(uint32_t key)
{
	return (uint64_t)(key % 97) * 0x9e3779b97f4a7c15ULL;
}

static int
equal(const struct item *item, const void *key)
{
	return item->key == *(const uint32_t *)key;
}

static struct item *
find(uint32_t key)
{
	return source_store_find(&store, hash(key), &key, equal);
}

static void
model_remove(uint32_t key)
{
	size_t i;

	i = 0;
	while (i < count && order[i] != key)
		i++;
	assert(i < count);
	memmove(&order[i], &order[i + 1], (count - i - 1) * sizeof(order[0]));
	count--;
	present[key] = 0;
}

static void
check(void)
{
	struct source_cursor cursor = source_store_cursor(&store);
	const struct source_node *node;
	size_t i, seen = 0;
	uint32_t key;

	assert(store.count == count);
	for (node = store.oldest, i = 0; node != NULL; node = node->newer, i++)
		assert(
		    i < count && node->value.key == order[i] && !node->vacant);
	assert(i == count);
	while (source_census_next(&cursor) != NULL)
		seen++;
	assert(seen == count);
	for (key = 0; key < KEYS; key++) {
		struct item *item = find(key);
		assert(present[key] ? item != NULL && item->key == key :
				      item == NULL);
	}
}

/*
 * A write through a pointer kept to a removed record is caught when an
 * insert reuses its slot. After the model run, so no migration is pending.
 */
static void
test_stale_write(void)
{
	struct item *item, *stale;
	uint32_t key = KEYS;

	while (store.old != NULL)
		(void)source_store_step(&store, SOURCE_STORE_MIGRATE);
	item = source_store_insert(&store, hash(key));
	assert(item != NULL);
	item->key = key;
	stale = item;
	assert(source_store_remove(&store, item) == 0);
	assert(store.vacant == (struct source_node *)(void *)stale);
	/* Reuse untouched is clean; a write to the removed record is not. */
	item = source_store_insert(&store, hash(key));
	assert(item == stale && poison_failures == 0);
	assert(source_store_remove(&store, item) == 0);
	stale->key = 7;
	item = source_store_insert(&store, hash(key));
	assert(item == stale && poison_failures == 1);
	assert(source_store_remove(&store, item) == 0);
	poison_failures = 0;
}

int
main(void)
{
	size_t step, removed = 0, busy = 0;
	uint32_t key;
	struct item *item;

	for (step = 0; step < STEPS; step++) {
		key = arc4random_uniform(KEYS);
		switch (arc4random_uniform(8)) {
		case 0:
		case 1:
		case 2:
			if (present[key])
				break;
			assert(source_store_reserve(&store) == 0 ||
			    store.current != NULL);
			item = source_store_insert(&store, hash(key));
			assert(item != NULL);
			item->key = key;
			present[key] = 1;
			order[count++] = key;
			break;
		case 3:
		case 4:
			if (!present[key])
				break;
			source_store_touch(&store, find(key));
			model_remove(key);
			present[key] = 1;
			order[count++] = key;
			break;
		case 5:
		case 6:
			/* The oldest, as eviction does, or any record. */
			if (count == 0)
				break;
			if (arc4random_uniform(2))
				key = order[0];
			else if (!present[key])
				break;
			if (source_store_remove(&store, find(key)) == -1) {
				assert(store.old != NULL);
				busy++;
				break;
			}
			model_remove(key);
			removed++;
			break;
		default:
			(void)source_store_step(&store,
			    1 + arc4random_uniform(SOURCE_STORE_MIGRATE));
			if (store.retired != NULL)
				(void)source_store_release(&store);
			break;
		}
		if (step % 97 == 0 || step < 2000)
			check();
	}
	check();
	assert(removed > 1000 && store.growths > 1);
	assert(poison_failures == 0);
	test_stale_write();
	source_store_destroy(&store);
	printf("source store model tests passed: %zu steps, %zu removals, "
	       "%zu refused during migration, a stale write caught\n",
	    (size_t)STEPS, removed, busy);
	return 0;
}
