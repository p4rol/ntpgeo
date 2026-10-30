#ifndef NTPGEO_SEEN_STORE_H
#define NTPGEO_SEEN_STORE_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

struct live_source;

/*
 * The 24-hour record of addresses: one small record per address seen in the
 * last 24 hours, whether or not its full record is still in memory. Distinct
 * counts are kept by it: an address is counted when its record is made, not
 * again when it returns after its full record was dropped, and it leaves the
 * counts when its record expires. Records are kept in order of last seen.
 * The store is source_store.h instantiated for these records, so its index
 * grows a little at a time like the address store's.
 */
struct seen_record {
	struct live_source *live; /* the full record, or NULL */
	time_t last_seen;
	uint32_t asn; /* counted under this network; 0 none */
	int16_t country; /* counted under this country slot; -1 none */
	uint8_t family; /* AF_INET or AF_INET6 */
	uint8_t versions; /* NTP versions counted, bit v-1 */
	uint8_t asn_unknown; /* counted as without a network */
	uint32_t cloud_region; /* counted under cloud region - 1; 0 none */
	uint8_t address[16];
};

struct seen_store;

struct seen_store *seen_store_new(void);
void seen_store_free(struct seen_store *);
struct seen_record *seen_store_find(struct seen_store *, uint64_t hash,
    int family, const void *address);
/* A new, zeroed record, the newest; NULL when out of memory. */
struct seen_record *seen_store_add(struct seen_store *, uint64_t hash);
void seen_store_touch(struct seen_store *, struct seen_record *);
struct seen_record *seen_store_oldest(struct seen_store *);
int seen_store_remove(struct seen_store *, struct seen_record *);
/* Index growth and release, a bounded step at a time. */
void seen_store_service(struct seen_store *);
size_t seen_store_count(const struct seen_store *);
size_t seen_store_bytes(const struct seen_store *);

#endif
