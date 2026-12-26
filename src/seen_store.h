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
