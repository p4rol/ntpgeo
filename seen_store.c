#include <sys/socket.h>

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "seen_store.h"

/* tests/test_accounting: an allocator that can fail on request. */
#ifdef SEEN_STORE_TEST_CALLOC
void *seen_store_test_calloc(size_t, size_t);
#define SOURCE_STORE_CALLOC seen_store_test_calloc
#endif
#define SOURCE_STORE_VALUE struct seen_record
#include "source_store.h"

struct seen_store {
	struct source_store store;
};

struct seen_key {
	int family;
	const void *address;
};

static int
seen_equal(const struct seen_record *record, const void *argument)
{
	const struct seen_key *key = argument;

	return record->family == key->family &&
	    memcmp(record->address, key->address,
		key->family == AF_INET ? 4 : 16) == 0;
}

struct seen_store *
seen_store_new(void)
{
	return calloc(1, sizeof(struct seen_store));
}

void
seen_store_free(struct seen_store *s)
{
	if (s == NULL)
		return;
	source_store_destroy(&s->store);
	free(s);
}

struct seen_record *
seen_store_find(struct seen_store *s, uint64_t hash, int family,
    const void *address)
{
	struct seen_key key = {family, address};

	return source_store_find(&s->store, hash, &key, seen_equal);
}

struct seen_record *
seen_store_add(struct seen_store *s, uint64_t hash)
{
	struct seen_record *record;

	(void)source_store_step(&s->store, SOURCE_STORE_CALLBACK);
	if (source_store_reserve(&s->store) == -1 && s->store.current == NULL)
		return NULL;
	if ((record = source_store_insert(&s->store, hash)) == NULL)
		return NULL;
	memset(record, 0, sizeof(*record));
	record->country = -1;
	return record;
}

void
seen_store_touch(struct seen_store *s, struct seen_record *record)
{
	source_store_touch(&s->store, record);
}

struct seen_record *
seen_store_oldest(struct seen_store *s)
{
	return source_store_oldest(&s->store);
}

int
seen_store_remove(struct seen_store *s, struct seen_record *record)
{
	return source_store_remove(&s->store, record);
}

void
seen_store_service(struct seen_store *s)
{
	(void)source_store_step(&s->store, SOURCE_STORE_MIGRATE);
	if (s->store.retired != NULL)
		(void)source_store_release(&s->store);
}

size_t
seen_store_count(const struct seen_store *s)
{
	return s->store.count;
}

size_t
seen_store_bytes(const struct seen_store *s)
{
	return s->store.blocks * sizeof(struct source_block) +
	    s->store.index_bytes;
}
