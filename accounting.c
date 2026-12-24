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
#include <arpa/inet.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "accounting.h"
#include "log.h"

/* hll.h sketches for the last day while tracking is off: 6.4 MB. */
struct accounting_estimate {
	struct hll_day total;
	struct hll_day country[NCOUNTRY];
	struct hll_day *cloud; /* a->cloud_kinds of them */
};
/* Countries refreshed per service call, and how often a round starts. */
#define ESTIMATE_SLICE 16
#define ESTIMATE_ROUND_S 60

struct source_address_key {
	int family;
	const void *address;
	size_t length;
};

static uint64_t
accounting_minute(struct accounting *a)
{
	return (uint64_t)(a->hooks.wall(a->hooks.context) / 60);
}

static int country_slot(struct accounting *a, const char *code);
static int country_slot_live(struct accounting *a, const char *code);
static uint64_t live_source_hash(int family, const void *address,
    size_t address_len);
static int live_source_equal(const struct live_source *src,
    const void *argument);
static struct live_source *live_source_lookup(struct accounting *a, int family,
    const void *address, size_t address_len, uint64_t hash);
static size_t source_growth_migrate(struct accounting *a, size_t limit);
static int live_source_ensure_capacity(struct accounting *a);
static size_t asn_index_hash(uint32_t asn);
static int asn_index_rehash(struct accounting *a, size_t new_capacity);
static int asn_index_ensure_capacity(struct accounting *a);
static struct live_asn *live_asn_get_or_add(struct accounting *a, uint32_t asn,
    const char *country, const char *org);
static uint32_t attribute_udp123(struct accounting *a,
    const struct sockaddr *sa, enum packet_outcome outcome, int known_country,
    const char *country, unsigned int version, unsigned int mode);
static void attribute_nondata(struct accounting *a, const struct sockaddr *sa,
    enum packet_outcome outcome, unsigned int version, unsigned int mode);
static void track_source_version(struct accounting *a, struct live_source *src,
    unsigned int version);
static int top_source_worse(const struct live_source *a,
    const struct live_source *b);
static void live_top_swap(struct accounting *a, size_t i, size_t j);
static void live_top_sift_up(struct accounting *a, size_t index);
static void live_top_sift_down(struct accounting *a, size_t index);
static void live_top_update(struct accounting *a, struct live_source *src);
static int active_minute_touch(struct accounting *a, struct live_source *src);
static void live_top_remove(struct accounting *a, struct live_source *src);
static int accounting_evict_oldest(struct accounting *a);
static void seen_attach(struct accounting *a, struct live_source *src,
    uint64_t hash, const void *address, time_t seen);
static void seen_uncount(struct accounting *a,
    const struct seen_record *record);
static void seen_expire(struct accounting *a, time_t now, size_t limit);
static void accounting_estimate_add(struct accounting *a,
    const struct sockaddr *sa, int live_slot);
static void accounting_estimate_service(struct accounting *a);
static void accounting_cloud_packet(struct accounting *a,
    const struct sockaddr *sa, int live_slot, int request);
static void accounting_cloud_sources_clear(struct accounting *a);
static void accounting_registry_packet(struct accounting *a,
    const struct sockaddr *sa, const char *country, int live_slot);
static int account_packet(struct accounting *a, const struct sockaddr *sa,
    int request, unsigned int version, unsigned int mode);

static int
country_slot(struct accounting *a, const char *code)
{
	int key = accounting_country_key(code);
	uint16_t value = a->mem_country_index[key];
	int i;

	if (value != 0)
		return (int)value - 1;
	for (i = 0; i < NCOUNTRY; i++) {
		if (a->mem[i].total == 0) {
			strlcpy(a->mem[i].code, code, sizeof(a->mem[i].code));
			a->mem_country_index[key] = (uint16_t)(i + 1);
			return i;
		}
	}
	return -1;
}

static int
country_slot_live(struct accounting *a, const char *code)
{
	int key = accounting_country_key(code);
	uint16_t value = a->live_country_index[key];
	int i;

	if (value != 0)
		return (int)value - 1;
	for (i = 0; i < NCOUNTRY; i++) {
		if (a->live_mem[i].total == 0 &&
		    a->live_mem[i].code[0] == '\0') {
			strlcpy(a->live_mem[i].code, code,
			    sizeof(a->live_mem[i].code));
			a->live_country_index[key] = (uint16_t)(i + 1);
			return i;
		}
	}
	return -1;
}

static uint64_t
live_source_hash(int family, const void *address, size_t address_len)
{
	size_t i;
	const unsigned char *p = address;
	uint64_t hash = UINT64_C(1469598103934665603);

	hash ^= (unsigned char)family;
	hash *= UINT64_C(1099511628211);
	for (i = 0; i < address_len; i++) {
		hash ^= p[i];
		hash *= UINT64_C(1099511628211);
	}
	return hash;
}

static int
live_source_equal(const struct live_source *src, const void *argument)
{
	const struct source_address_key *key = argument;
	return src->family == key->family &&
	    ((key->family == AF_INET &&
		 memcmp(&src->addr4, key->address, key->length) == 0) ||
		(key->family == AF_INET6 &&
		    memcmp(&src->addr6, key->address, key->length) == 0));
}

static struct live_source *
live_source_lookup(struct accounting *a, int family, const void *address,
    size_t address_len, uint64_t hash)
{
	struct source_address_key key = {family, address, address_len};
	return source_store_find(&a->live_source_store, hash, &key,
	    live_source_equal);
}

/*
 * Record addresses, heap handles and dirty keys do
 * not change when the small pointer index migrates.
 */
static size_t
source_growth_migrate(struct accounting *a, size_t limit)
{
	uint64_t began;
	if (a->live_source_store.old == NULL)
		return 0;
	began = a->hooks.monotonic_ns(a->hooks.context);
	size_t units = source_store_step(&a->live_source_store, limit);
	a->source_growth_last_ns =
	    a->hooks.monotonic_ns(a->hooks.context) - began;
	if (a->source_growth_last_ns > a->source_growth_max_ns)
		a->source_growth_max_ns = a->source_growth_last_ns;
	return units;
}

/*
 * Links an address to its 24-hour record. One back within 24 hours keeps
 * its record and is not counted again; otherwise a record is made and the
 * address counted under its country, network and first appearance (its
 * versions are counted by track_source_version as they appear).
 */
static void
seen_attach(struct accounting *a, struct live_source *src, uint64_t hash,
    const void *address, time_t seen)
{
	struct seen_record *record = NULL;
	struct live_asn *asn;
	int country_index, unknown;

	if (a->seen == NULL)
		a->seen = seen_store_new();
	if (a->seen != NULL)
		record = seen_store_find(a->seen, hash, src->family, address);
	if (record != NULL && record->live == NULL) {
		record->live = src;
		record->last_seen = seen;
		seen_store_touch(a->seen, record);
		src->seen = record;
		src->version_mask = record->versions;
		return;
	}
	/*
	 * The record first: an address is counted only with a record to take
	 * it out again. Until 3.90.0 one without (short of memory) was counted
	 * again on each of its packets.
	 */
	if (a->seen == NULL ||
	    (record = seen_store_add(a->seen, hash)) == NULL) {
		a->seen_failures++;
		a->source_tracking_alloc_failures++;
		a->source_capacity.tracking_incomplete = 1;
		return;
	}
	country_index = country_slot_live(a, src->country);
	if (country_index >= 0)
		a->live_country_stats[country_index].sources++;
	if (a->packet_cloud != CLOUD_NONE) {
		a->live_clouds[a->packet_cloud].sources++;
		a->live_cloud_regions[a->packet_cloud_region - 1].sources++;
		if (country_index >= 0)
			a->live_cloud_countries[a->packet_cloud][country_index]
			    .sources++;
	}
	obs_bin_add(a->live_observation.first, OBS_SOURCE_SLOTS,
	    a->packet_mono_tick, 1);
	asn = src->asn != 0 ? accounting_asn(a, src->asn) : NULL;
	if (asn != NULL)
		asn->sources++;
	unknown = a->hooks.asn_enabled(a->hooks.context) && src->asn == 0;
	if (unknown)
		a->asn_unknown++;
	src->version_mask = 0;
	record->live = src;
	record->last_seen = seen;
	record->asn = asn != NULL ? src->asn : 0;
	record->country = (int16_t)country_index;
	record->family = (uint8_t)src->family;
	record->asn_unknown = (uint8_t)unknown;
	record->cloud_region = (uint32_t)a->packet_cloud_region;
	memcpy(record->address, address, src->family == AF_INET ? 4 : 16);
	src->seen = record;
}

/* Takes an expired record's address out of every distinct count. */
static void
seen_uncount(struct accounting *a, const struct seen_record *record)
{
	struct live_asn *asn =
	    record->asn != 0 ? accounting_asn(a, record->asn) : NULL;
	unsigned int v, versions = record->versions;

	if (record->country >= 0)
		a->live_country_stats[record->country].sources--;
	if (record->cloud_region != 0 &&
	    record->cloud_region <= a->cloud_region_count) {
		int p = a->cloud_region_provider[record->cloud_region - 1];

		a->live_clouds[p].sources--;
		a->live_cloud_regions[record->cloud_region - 1].sources--;
		if (record->country >= 0)
			a->live_cloud_countries[p][record->country].sources--;
	}
	if (asn != NULL)
		asn->sources--;
	if (record->asn_unknown)
		a->asn_unknown--;
	for (v = 1; v < NTP_VERSION_MAX; v++) {
		if (!(versions & (1U << (v - 1))))
			continue;
		a->live_phase4.population.distinct[v]--;
		if (record->country >= 0)
			a->live_country_stats[record->country]
			    .versions.sources[v]--;
		if (asn != NULL)
			asn->versions.sources[v]--;
		if ((versions & (versions - 1)) == 0)
			a->live_phase4.population.only[v]--;
	}
	if (versions != 0 && (versions & (versions - 1)) != 0)
		a->live_phase4.population.mixed--;
}

/*
 * Expires records not seen for 24 hours, at most limit of them. An address
 * still in memory loses its record and is counted afresh if it returns.
 * The store refuses a removal while its index migrates: nothing changes
 * until it is out, so the same record is not uncounted on each pass.
 */
static void
seen_expire(struct accounting *a, time_t now, size_t limit)
{
	struct seen_record *record, expired;
	size_t n;

	for (n = 0; a->seen != NULL && n < limit; n++) {
		record = seen_store_oldest(a->seen);
		if (record == NULL || now - record->last_seen < SEEN_WINDOW)
			return;
		expired = *record;
		if (seen_store_remove(a->seen, record) == -1)
			return;
		seen_uncount(a, &expired);
		if (expired.live != NULL)
			expired.live->seen = NULL;
		a->seen_expired++;
	}
}

/*
 * Drops the least recently seen address: out of the top heap and the
 * per-address distributions, then out of the store. Not one active in the
 * current minute, whose row is not written yet (-2), and not while the
 * index migrates (-1, briefly). 0 when one was dropped.
 */
static int
accounting_evict_oldest(struct accounting *a)
{
	struct live_source *src = source_store_oldest(&a->live_source_store);
	int bucket;

	if (src == NULL || a->live_source_store.old != NULL)
		return -1;
	if (src->minute == a->mem_minute) {
		a->source_budget_short = 1;
		return -2;
	}
	live_top_remove(a, src);
	if (src->seen != NULL)
		src->seen->live = NULL;
	if (src->requests_mode3 != 0) {
		bucket = obs_request_bucket(src->requests_mode3);
		a->live_request_buckets[bucket]--;
		a->live_bucket_requests[bucket] -= src->requests_mode3;
		a->live_bucket_packets[bucket] -= src->packets;
	}
	a->live_lifetime[obs_lifetime_bucket(
	    src->last_tick - src->first_tick)]--;
	if (source_store_remove(&a->live_source_store, src) == -1)
		return -1;
	a->source_evictions++;
	return 0;
}

/* The per-kind arrays, for kinds slots (or none). 0, or -1. */
static int
accounting_cloud_kinds(struct accounting *a, size_t kinds)
{
	free(a->live_clouds);
	free(a->live_cloud_nondata);
	free(a->live_cloud_countries);
	free(a->cloud_day);
	a->live_clouds = NULL;
	a->live_cloud_nondata = NULL;
	a->live_cloud_countries = NULL;
	a->cloud_day = NULL;
	a->cloud_kinds = 0;
	if (a->estimate != NULL) {
		free(a->estimate->cloud);
		a->estimate->cloud = NULL;
	}
	if (kinds == 0)
		return 0;
	if ((a->live_clouds = calloc(kinds, sizeof(*a->live_clouds))) ==
		NULL ||
	    (a->live_cloud_nondata = calloc(kinds,
		 sizeof(*a->live_cloud_nondata))) == NULL ||
	    (a->live_cloud_countries = calloc(kinds,
		 sizeof(*a->live_cloud_countries))) == NULL ||
	    (a->cloud_day = calloc(kinds, sizeof(*a->cloud_day))) == NULL ||
	    (a->estimate != NULL &&
		(a->estimate->cloud = calloc(kinds,
		     sizeof(*a->estimate->cloud))) == NULL)) {
		(void)accounting_cloud_kinds(a, 0);
		return -1;
	}
	a->cloud_kinds = kinds;
	return 0;
}

int
accounting_set_cloud_regions(struct accounting *a, size_t kinds,
    const uint8_t *providers, size_t count)
{
	size_t i;

	free(a->cloud_region_provider);
	free(a->live_cloud_regions);
	a->cloud_region_provider = NULL;
	a->live_cloud_regions = NULL;
	a->cloud_region_count = 0;
	if (count == 0)
		return accounting_cloud_kinds(a, 0);
	for (i = 0; i < count; i++)
		if (providers[i] == CLOUD_NONE || providers[i] >= kinds)
			return -1;
	if (accounting_cloud_kinds(a, kinds) == -1 ||
	    (a->cloud_region_provider = malloc(count)) == NULL ||
	    (a->live_cloud_regions = calloc(count,
		 sizeof(*a->live_cloud_regions))) == NULL) {
		free(a->cloud_region_provider);
		a->cloud_region_provider = NULL;
		(void)accounting_cloud_kinds(a, 0);
		return -1;
	}
	memcpy(a->cloud_region_provider, providers, count);
	a->cloud_region_count = count;
	return 0;
}

int
accounting_set_registry_countries(struct accounting *a,
    const char (*codes)[3], size_t count)
{
	free(a->registry_codes);
	free(a->live_registry_pairs);
	a->registry_codes = NULL;
	a->live_registry_pairs = NULL;
	a->registry_count = 0;
	if (count == 0)
		return 0;
	if ((a->registry_codes = calloc(count, 3)) == NULL ||
	    (a->live_registry_pairs = calloc((size_t)NCOUNTRY * count,
		 sizeof(*a->live_registry_pairs))) == NULL) {
		free(a->registry_codes);
		a->registry_codes = NULL;
		return -1;
	}
	memcpy(a->registry_codes, codes, count * 3);
	a->registry_count = count;
	return 0;
}

/*
 * Global unicast: what a registry can have delegated. IPv4 without this
 * network, private, shared, loopback, link-local and multicast and above;
 * IPv6 in 2000::/3.
 */
static int
global_address(const struct sockaddr *sa)
{
	const uint8_t *b;

	if (sa->sa_family == AF_INET6) {
		b = ((const struct sockaddr_in6 *)sa)->sin6_addr.s6_addr;
		return (b[0] & 0xe0) == 0x20;
	}
	b = (const uint8_t *)&((const struct sockaddr_in *)sa)->sin_addr;
	return !(b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224 ||
	    (b[0] == 100 && (b[1] & 0xc0) == 64) ||
	    (b[0] == 169 && b[1] == 254) ||
	    (b[0] == 172 && (b[1] & 0xf0) == 16) ||
	    (b[0] == 192 && b[1] == 168));
}

/*
 * The packet's registered country beside its located one: counted when
 * both are known, and by registered country when they differ. A global
 * address in no delegation is unallocated; a block registered to a region
 * (EU, AP) or ZZ is compared with nothing.
 */
static void
accounting_registry_packet(struct accounting *a, const struct sockaddr *sa,
    const char *country, int live_slot)
{
	struct registry_located *r = &a->live_registry[live_slot];
	const char *code;
	size_t id;

	a->packet_registry = 0;
	if (a->registry_count == 0 || a->hooks.registry == NULL ||
	    !global_address(sa))
		return;
	a->registry_checked++;
	if ((id = a->hooks.registry(a->hooks.context, sa)) == 0 ||
	    id > a->registry_count) {
		a->registry_unallocated++;
		return;
	}
	code = a->registry_codes + (id - 1) * 3;
	if (country[0] < 'A' || country[0] > 'Z' || country[1] < 'A' ||
	    country[1] > 'Z' || country[2] != '\0' ||
	    strcmp(code, "EU") == 0 || strcmp(code, "AP") == 0 ||
	    strcmp(code, "ZZ") == 0)
		return;
	r->known++;
	a->packet_registry = 1;
	if (memcmp(code, country, 2) == 0)
		return;
	a->packet_registry = 2;
	r->elsewhere++;
	a->live_registry_pairs[(size_t)live_slot * a->registry_count + id -
	    1]++;
}

/*
 * The packet's cloud region, and its counts: per provider, per region and
 * per provider and country. Left in packet_cloud for the address record.
 */
static void
accounting_cloud_packet(struct accounting *a, const struct sockaddr *sa,
    int live_slot, int request)
{
	size_t region = a->hooks.cloud != NULL ?
	    a->hooks.cloud(a->hooks.context, sa) :
	    0;
	int p;

	a->packet_cloud = CLOUD_NONE;
	a->packet_cloud_region = 0;
	if (region == 0 || region > a->cloud_region_count)
		return;
	p = a->cloud_region_provider[region - 1];
	if (p <= CLOUD_NONE || (size_t)p >= a->cloud_kinds)
		return;
	a->packet_cloud = p;
	a->packet_cloud_region = region;
	a->live_clouds[p].packets++;
	a->live_cloud_regions[region - 1].packets++;
	a->live_cloud_countries[p][live_slot].packets++;
	if (request) {
		a->live_clouds[p].requests++;
		a->live_cloud_regions[region - 1].requests++;
		day_ring_add(&a->cloud_day[p], accounting_day_hour(a),
		    DAY_RING_REQUESTS);
	}
}

/* A control or private packet: its kind, if any (abuse shows here). */
static void
accounting_cloud_nondata(struct accounting *a, const struct sockaddr *sa)
{
	size_t region = a->hooks.cloud != NULL ?
	    a->hooks.cloud(a->hooks.context, sa) :
	    0;
	int p;

	if (region == 0 || region > a->cloud_region_count)
		return;
	p = a->cloud_region_provider[region - 1];
	if (p > CLOUD_NONE && (size_t)p < a->cloud_kinds)
		a->live_cloud_nondata[p]++;
}

/* Address counts by cloud provider, region and country, all to zero. */
static void
accounting_cloud_sources_clear(struct accounting *a)
{
	size_t i;
	int p;

	for (p = 0; (size_t)p < a->cloud_kinds; p++) {
		a->live_clouds[p].sources = 0;
		for (i = 0; i < NCOUNTRY; i++)
			a->live_cloud_countries[p][i].sources = 0;
	}
	for (i = 0; i < a->cloud_region_count; i++)
		a->live_cloud_regions[i].sources = 0;
}

void
accounting_estimate_free(struct accounting *a)
{
	if (a->estimate != NULL)
		free(a->estimate->cloud);
	free(a->estimate);
	a->estimate = NULL;
	a->estimate_total = 0;
	a->estimate_next = 0;
	a->estimate_round = 0;
}

/* One untracked packet's address, in its hour's sketches. */
static void
accounting_estimate_add(struct accounting *a, const struct sockaddr *sa,
    int live_slot)
{
	const void *address;
	size_t length;
	uint64_t hash;
	int64_t hour;

	if (a->estimate == NULL)
		return;
	if (sa->sa_family == AF_INET) {
		address = &((const struct sockaddr_in *)sa)->sin_addr;
		length = sizeof(struct in_addr);
	} else if (sa->sa_family == AF_INET6) {
		address = &((const struct sockaddr_in6 *)sa)->sin6_addr;
		length = sizeof(struct in6_addr);
	} else
		return;
	hash = live_source_hash(sa->sa_family, address, length);
	hour = (int64_t)a->hooks.wall(a->hooks.context) / 3600;
	hll_add(hll_day_hour(&a->estimate->total, hour), hash);
	hll_add(hll_day_hour(&a->estimate->country[live_slot], hour), hash);
	if (a->packet_cloud > CLOUD_NONE &&
	    (size_t)a->packet_cloud < a->cloud_kinds &&
	    a->estimate->cloud != NULL)
		hll_add(hll_day_hour(&a->estimate->cloud[a->packet_cloud],
			    hour),
		    hash);
}

/*
 * A slice of countries' estimates into their address counts; after the
 * last, the total. A round starts at most once a minute, and takes a few
 * countries' merges at a time, so the loop is not held up.
 */
static void
accounting_estimate_service(struct accounting *a)
{
	time_t now;
	int64_t hour;
	size_t end;
	int p;

	if (a->estimate == NULL)
		return;
	now = a->hooks.wall(a->hooks.context);
	if (a->estimate_next == 0 && now - a->estimate_round < ESTIMATE_ROUND_S)
		return;
	if (a->estimate_next == 0)
		a->estimate_round = now;
	hour = (int64_t)now / 3600;
	end = a->estimate_next + ESTIMATE_SLICE;
	for (; a->estimate_next < end && a->estimate_next < NCOUNTRY;
	    a->estimate_next++)
		if (a->live_mem[a->estimate_next].total != 0)
			a->live_country_stats[a->estimate_next].sources =
			    hll_day_estimate(
				&a->estimate->country[a->estimate_next], hour);
	if (a->estimate_next == NCOUNTRY) {
		a->estimate_total = hll_day_estimate(&a->estimate->total, hour);
		for (p = CLOUD_NONE + 1; (size_t)p < a->cloud_kinds &&
		    a->estimate->cloud != NULL; p++)
			a->live_clouds[p].sources =
			    hll_day_estimate(&a->estimate->cloud[p], hour);
		a->estimate_next = 0;
	}
}

void
accounting_set_tracking(struct accounting *a, int on, time_t now)
{
	size_t i;

	/*
	 * Asked again for the state it is in (ntpgeoctl tracking on while on):
	 * nothing changes. On again would empty the distinct counts while the
	 * 24-hour records stay, and each record's expiry would then take its
	 * address from a count that no longer has it.
	 */
	if ((on != 0) == (a->tracking_disabled == 0))
		return;
	a->tracking_changed = now;
	a->source_capacity.tracking_incomplete = 1;
	if (on) {
		a->tracking_disabled = 0;
		/* The estimates give way to exact counts, from zero. */
		accounting_estimate_free(a);
		for (i = 0; i < NCOUNTRY; i++)
			a->live_country_stats[i].sources = 0;
		accounting_cloud_sources_clear(a);
		return;
	}
	a->tracking_disabled = 1;
	if (a->estimate == NULL &&
	    ((a->estimate = calloc(1, sizeof(*a->estimate))) == NULL ||
		(a->cloud_kinds != 0 &&
		    (a->estimate->cloud = calloc(a->cloud_kinds,
			 sizeof(*a->estimate->cloud))) == NULL))) {
		accounting_estimate_free(a);
		log_warnx("no memory for address estimates");
	}
	accounting_dispose_sources(a);
	/* Everything counted per address goes with the addresses. */
	for (i = 0; i < NCOUNTRY; i++) {
		a->live_country_stats[i].sources = 0;
		memset(a->live_country_stats[i].versions.sources, 0,
		    sizeof(a->live_country_stats[i].versions.sources));
	}
	accounting_cloud_sources_clear(a);
	for (i = 0; i < a->live_asn_count; i++) {
		a->live_asns[i].sources = 0;
		memset(a->live_asns[i].versions.sources, 0,
		    sizeof(a->live_asns[i].versions.sources));
	}
	memset(a->live_phase4.population.distinct, 0,
	    sizeof(a->live_phase4.population.distinct));
	memset(a->live_phase4.population.only, 0,
	    sizeof(a->live_phase4.population.only));
	a->live_phase4.population.mixed = 0;
	a->asn_unknown = 0;
	memset(a->live_request_buckets, 0, sizeof(a->live_request_buckets));
	memset(a->live_bucket_requests, 0, sizeof(a->live_bucket_requests));
	memset(a->live_bucket_packets, 0, sizeof(a->live_bucket_packets));
	memset(a->live_lifetime, 0, sizeof(a->live_lifetime));
}

size_t
accounting_source_record_bytes(void)
{
	/* The record, plus its index slot at 75% load during migration. */
	return sizeof(struct source_node) + 3 * sizeof(struct source_node *);
}

void
accounting_set_source_budget(struct accounting *a, uint64_t bytes)
{
	a->source_budget_bytes = bytes;
	a->source_budget_count =
	    bytes == 0 ? 0 : (size_t)(bytes / accounting_source_record_bytes());
	if (bytes != 0 && a->source_budget_count == 0)
		a->source_budget_count = 1;
}

void
accounting_service_sources(struct accounting *a)
{
	int dropped;

	(void)source_growth_migrate(a, SOURCE_STORE_MIGRATE);
	/* Catch up when a drop had to wait, a slice at a time. */
	for (dropped = 0; dropped < 256 && a->source_budget_count != 0 &&
	    a->live_source_store.count > a->source_budget_count;
	    dropped++)
		if (accounting_evict_oldest(a) != 0)
			break;
	seen_expire(a, a->seen_now, 256);
	if (a->seen != NULL)
		seen_store_service(a->seen);
	accounting_estimate_service(a);
	if (a->live_source_store.retired != NULL) {
		uint64_t began = a->hooks.monotonic_ns(a->hooks.context);
		if (source_store_release(&a->live_source_store) == -1 &&
		    a->live_source_store.release_failures == 1)
			log_warnx("source index retirement deferred: %s",
			    strerror(errno));
		a->source_release_last_ns =
		    a->hooks.monotonic_ns(a->hooks.context) - began;
		if (a->source_release_last_ns > a->source_release_max_ns)
			a->source_release_max_ns = a->source_release_last_ns;
	}
}

void
accounting_dispose_sources(struct accounting *a)
{
	source_store_destroy(&a->live_source_store);
	seen_store_free(a->seen);
	a->seen = NULL;
	free(a->active_minute_sources);
	a->active_minute_sources = NULL;
	a->active_minute_count = a->active_minute_capacity = 0;
	a->active_minute_tracking_failed = 0;
	memset(a->live_top_heap, 0, sizeof(a->live_top_heap));
	a->live_top_heap_count = 0;
	a->source_growth_last_ns = a->source_growth_max_ns = 0;
	a->source_release_last_ns = a->source_release_max_ns = 0;
	a->source_growth_callback_max_units = 0;
}

static int
live_source_ensure_capacity(struct accounting *a)
{
	if (source_store_reserve(&a->live_source_store) == 0)
		return 0;
	if (a->live_source_store.allocation_failures == 1)
		log_warnx("source index growth deferred: %s; existing "
			  "records retained",
		    strerror(errno));
	/*
	 * Chains can keep all new records even when index growth is
	 * unavailable.
	 */
	return a->live_source_store.current == NULL ? -1 : 0;
}

static size_t
asn_index_hash(uint32_t asn)
{
	uint32_t x = asn;

	x ^= x >> 16;
	x *= UINT32_C(0x7feb352d);
	x ^= x >> 15;
	x *= UINT32_C(0x846ca68b);
	x ^= x >> 16;
	return (size_t)x;
}

static int
asn_index_rehash(struct accounting *a, size_t new_capacity)
{
	size_t i;
	struct asn_index_entry *new_index;

	if (new_capacity < 128 ||
	    new_capacity > SIZE_MAX / sizeof(*new_index)) {
		errno = ENOMEM;
		return -1;
	}
	new_index = calloc(new_capacity, sizeof(*new_index));
	if (new_index == NULL)
		return -1;
	for (i = 0; i < a->live_asn_count; i++) {
		size_t slot =
		    asn_index_hash(a->live_asns[i].asn) & (new_capacity - 1);
		while (new_index[slot].used)
			slot = (slot + 1) & (new_capacity - 1);
		new_index[slot].used = 1;
		new_index[slot].asn = a->live_asns[i].asn;
		new_index[slot].index = i;
	}
	free(a->live_asn_index);
	a->live_asn_index = new_index;
	a->live_asn_index_capacity = new_capacity;
	return 0;
}

static int
asn_index_ensure_capacity(struct accounting *a)
{
	size_t new_capacity;

	if (a->live_asn_index_capacity != 0 &&
	    a->live_asn_count + 1 <=
		a->live_asn_index_capacity - a->live_asn_index_capacity / 4)
		return 0;
	if (a->live_asn_index_capacity == 0)
		new_capacity = 128;
	else {
		if (a->live_asn_index_capacity > SIZE_MAX / 2) {
			errno = ENOMEM;
			return -1;
		}
		new_capacity = a->live_asn_index_capacity * 2;
	}
	return asn_index_rehash(a, new_capacity);
}

struct live_asn *
accounting_asn(struct accounting *a, uint32_t asn)
{
	size_t slot;

	if (a->live_asn_index_capacity == 0)
		return NULL;
	slot = asn_index_hash(asn) & (a->live_asn_index_capacity - 1);
	for (;;) {
		struct asn_index_entry *entry = &a->live_asn_index[slot];
		if (!entry->used)
			return NULL;
		if (entry->asn == asn)
			return &a->live_asns[entry->index];
		slot = (slot + 1) & (a->live_asn_index_capacity - 1);
	}
}

static struct live_asn *
live_asn_get_or_add(struct accounting *a, uint32_t asn, const char *country,
    const char *org)
{
	struct live_asn *entry;

	entry = accounting_asn(a, asn);
	if (entry != NULL) {
		if (!entry->multi_country &&
		    strcmp(entry->country, country) != 0) {
			strlcpy(entry->country, "multi",
			    sizeof(entry->country));
			entry->multi_country = 1;
		}
		return entry;
	}
	if (a->live_asn_count == a->live_asn_capacity) {
		size_t cap;
		struct live_asn *v;

		if (a->live_asn_capacity == 0)
			cap = 64;
		else {
			if (a->live_asn_capacity > SIZE_MAX / 2) {
				errno = ENOMEM;
				return NULL;
			}
			cap = a->live_asn_capacity * 2;
		}
		v = reallocarray(a->live_asns, cap, sizeof(*v));
		if (v == NULL)
			return NULL;
		a->live_asns = v;
		a->live_asn_capacity = cap;
	}
	if (asn_index_ensure_capacity(a) == -1)
		return NULL;
	entry = &a->live_asns[a->live_asn_count];
	memset(entry, 0, sizeof(*entry));
	entry->activity = calloc(OBS_ASN_SLOTS, sizeof(*entry->activity));
	if (entry->activity == NULL)
		return NULL;
	if ((entry->ring = calloc(1, sizeof(*entry->ring))) == NULL) {
		free(entry->activity);
		entry->activity = NULL;
		return NULL;
	}
	entry->asn = asn;
	strlcpy(entry->country, country, sizeof(entry->country));
	strlcpy(entry->org, org, sizeof(entry->org));
	{
		size_t slot =
		    asn_index_hash(asn) & (a->live_asn_index_capacity - 1);
		while (a->live_asn_index[slot].used)
			slot = (slot + 1) & (a->live_asn_index_capacity - 1);
		a->live_asn_index[slot].used = 1;
		a->live_asn_index[slot].asn = asn;
		a->live_asn_index[slot].index = a->live_asn_count;
	}
	a->live_asn_count++;
	return entry;
}

struct live_source *
accounting_source_for(struct accounting *a, const struct sockaddr *sa)
{
	const void *address;
	size_t len;
	if (sa->sa_family == AF_INET) {
		address = &((const struct sockaddr_in *)sa)->sin_addr;
		len = 4;
	} else if (sa->sa_family == AF_INET6) {
		address = &((const struct sockaddr_in6 *)sa)->sin6_addr;
		len = 16;
	} else
		return NULL;
	return accounting_find_source(a, sa->sa_family, address, len);
}

/*
 * Called only after safe IP/UDP destination recognition. Aggregate attribution
 * is separate from successful source accounting; it never inserts a source.
 * Returns the packet's network, 0 for none: its number, since a later new
 * network can move the table.
 */
static uint32_t
attribute_udp123(struct accounting *a, const struct sockaddr *sa,
    enum packet_outcome outcome, int known_country, const char *country,
    unsigned int version, unsigned int mode)
{
	int index;
	index = (int)outcome - (int)PACKET_DATA;
	if (index < 0 || index >= VALIDATION_OUTCOMES)
		return 0;
	int slot = known_country ? country_slot_live(a, country) : -1;
	if (slot >= 0) {
		a->live_country_stats[slot].validation.outcomes[index]++;
		a->live_phase4.attributed[ATTR_COUNTRY].outcomes[index]++;
	} else
		a->live_phase4.unattributable[ATTR_COUNTRY].outcomes[index]++;
	struct live_asn *asn = NULL;
	if (a->hooks.asn_enabled(a->hooks.context)) {
		struct live_source *src = accounting_source_for(a, sa);
		if (src != NULL && src->asn != 0)
			asn = accounting_asn(a, src->asn);
		if (asn == NULL) {
			const struct asn_range *range =
			    a->hooks.asn(a->hooks.context, sa);
			if (range != NULL && range->asn != 0) {
				asn = live_asn_get_or_add(a, range->asn,
				    range->country, range->org);
				if (asn == NULL)
					a->asn_tracking_alloc_failures++;
			}
		}
	}
	if (asn != NULL) {
		asn->validation.outcomes[index]++;
		a->live_phase4.attributed[ATTR_ASN].outcomes[index]++;
	} else
		a->live_phase4.unattributable[ATTR_ASN].outcomes[index]++;
	(void)a->hooks.history(a->hooks.context, known_country ? country : "??",
	    asn ? asn->asn : 0, sa->sa_family, outcome, version, mode);
	return asn != NULL ? asn->asn : 0;
}

static void
attribute_nondata(struct accounting *a, const struct sockaddr *sa,
    enum packet_outcome outcome, unsigned int version, unsigned int mode)
{
	char country[CODELEN];
	struct live_source *src = accounting_source_for(a, sa);
	int known;
	if (src != NULL && strcmp(src->country, "??") != 0) {
		strlcpy(country, src->country, sizeof(country));
		known = 1;
	} else
		known = a->hooks.country(a->hooks.context, sa, country);
	if (outcome == PACKET_CONTROL || outcome == PACKET_PRIVATE)
		accounting_cloud_nondata(a, sa);
	(void)attribute_udp123(a, sa, outcome, known, country, version, mode);
}

static void
track_source_version(struct accounting *a, struct live_source *src,
    unsigned int version)
{
	uint16_t owner;
	unsigned int bit = 1U << (version - 1), old = src->version_mask;
	a->live_phase4.population.tracked_packets[version]++;
	/* Without a 24-hour record the address is in no distinct count. */
	if ((old & bit) || src->seen == NULL)
		return;
	a->live_phase4.population.distinct[version]++;
	if (old == 0)
		a->live_phase4.population.only[version]++;
	else if ((old & (old - 1)) == 0) {
		int v;
		for (v = 1; v < NTP_VERSION_MAX; v++)
			if (old == (1U << (v - 1)))
				a->live_phase4.population.only[v]--;
		a->live_phase4.population.mixed++;
	}
	src->version_mask = (unsigned char)(old | bit);
	if (src->seen != NULL)
		src->seen->versions = src->version_mask;
	owner = a->live_country_index[accounting_country_key(src->country)];
	if (owner != 0)
		a->live_country_stats[owner - 1].versions.sources[version]++;
	struct live_asn *asn = src->asn ? accounting_asn(a, src->asn) : NULL;
	if (asn != NULL)
		asn->versions.sources[version]++;
}

/* Every view receives one immutable epoch. */
void
accounting_phase4_copy(struct accounting *a, struct phase4_stats *copy)
{
	*copy = a->live_phase4;
	memcpy(copy->header_versions, a->packet_counts.versions,
	    sizeof(copy->header_versions));
	memcpy(copy->header_modes, a->packet_counts.modes,
	    sizeof(copy->header_modes));
	memcpy(copy->data_strata, a->packet_counts.strata,
	    sizeof(copy->data_strata));
	copy->seen = a->packet_counts.seen;
	copy->recognized = a->packet_counts.recognized;
	copy->accounted = a->packets_accounted;
	copy->data = a->packet_counts.data;
	copy->control = a->packet_counts.control;
	copy->private = a->packet_counts.private_msgs;
	copy->invalid = a->packet_counts.invalid;
	copy->truncated = a->packet_counts.truncated;
	copy->mode3 = a->packet_counts.requests;
	copy->ipv4 = a->packets_ipv4;
	copy->ipv6 = a->packets_ipv6;
	day_ring_sums(&a->live_day, accounting_day_hour(a), copy->day);
}

uint64_t
accounting_day_hour(struct accounting *a)
{
	time_t now = a->hooks.wall(a->hooks.context);

	return now > 0 ? (uint64_t)now / 3600 : 0;
}

void
accounting_country_copy(struct accounting *a, struct obs_country out[NCOUNTRY])
{
	uint64_t hour = accounting_day_hour(a);
	size_t i;

	memcpy(out, a->live_country_stats, sizeof(a->live_country_stats));
	for (i = 0; i < NCOUNTRY; i++)
		day_ring_sums(&a->live_country_day[i], hour, out[i].day);
}

static int
top_source_worse(const struct live_source *a, const struct live_source *b)
{
	if (a->packets != b->packets)
		return a->packets < b->packets;
	return live_source_address_compare(a, b) > 0;
}

static void
live_top_swap(struct accounting *a, size_t i, size_t j)
{
	struct live_source *src = a->live_top_heap[i];

	a->live_top_heap[i] = a->live_top_heap[j];
	a->live_top_heap[j] = src;
	a->live_top_heap[i]->top_heap_index = i;
	a->live_top_heap[j]->top_heap_index = j;
}

static void
live_top_sift_up(struct accounting *a, size_t index)
{
	while (index != 0) {
		size_t parent = (index - 1) / 2;
		if (!top_source_worse(a->live_top_heap[index],
			a->live_top_heap[parent]))
			break;
		live_top_swap(a, index, parent);
		index = parent;
	}
}

static void
live_top_sift_down(struct accounting *a, size_t index)
{
	for (;;) {
		size_t child = index * 2 + 1;

		if (child >= a->live_top_heap_count)
			return;
		if (child + 1 < a->live_top_heap_count &&
		    top_source_worse(a->live_top_heap[child + 1],
			a->live_top_heap[child]))
			child++;
		if (!top_source_worse(a->live_top_heap[child],
			a->live_top_heap[index]))
			return;
		live_top_swap(a, index, child);
		index = child;
	}
}

/* Takes a record out of the top heap, if it is there. */
static void
live_top_remove(struct accounting *a, struct live_source *src)
{
	size_t index = src->top_heap_index, last;

	if (index == SIZE_MAX)
		return;
	src->top_heap_index = SIZE_MAX;
	last = --a->live_top_heap_count;
	if (index == last)
		return;
	a->live_top_heap[index] = a->live_top_heap[last];
	a->live_top_heap[index]->top_heap_index = index;
	live_top_sift_up(a, index);
	live_top_sift_down(a, a->live_top_heap[index]->top_heap_index);
}

static void
live_top_update(struct accounting *a, struct live_source *src)
{
	if (src->top_heap_index != SIZE_MAX) {
		live_top_sift_down(a, src->top_heap_index);
		return;
	}
	if (a->live_top_heap_count < LIVE_SOURCE_CACHE_MAX) {
		src->top_heap_index = a->live_top_heap_count;
		a->live_top_heap[a->live_top_heap_count++] = src;
		live_top_sift_up(a, src->top_heap_index);
		return;
	}
	if (top_source_worse(a->live_top_heap[0], src)) {
		a->live_top_heap[0]->top_heap_index = SIZE_MAX;
		a->live_top_heap[0] = src;
		src->top_heap_index = 0;
		live_top_sift_down(a, 0);
	}
}

static int
active_minute_touch(struct accounting *a, struct live_source *src)
{
	if (a->active_minute_count == a->active_minute_capacity) {
		size_t capacity = a->active_minute_capacity ?
		    a->active_minute_capacity * 2 :
		    256;
		struct live_source **next =
		    reallocarray(a->active_minute_sources, capacity,
			sizeof(*next));
		if (next == NULL) {
			a->active_minute_tracking_failed = 1;
			return -1;
		}
		a->active_minute_sources = next;
		a->active_minute_capacity = capacity;
	}
	a->active_minute_sources[a->active_minute_count++] = src;
	return 0;
}

void
accounting_reset_minute_sources(struct accounting *a)
{
	a->active_minute_count = 0;
	a->active_minute_tracking_failed = 0;
}

/*
 * A new address's record, or NULL when it is not kept: past the record
 * limit, at a budget nothing can make room in, or short of memory.
 */
static struct live_source *
source_admit(struct accounting *a, const struct sockaddr *sa,
    const void *address, uint64_t hash, const char *country, time_t seen)
{
	struct live_source *src;

	if (source_capacity_reject(&a->source_capacity,
		a->live_source_store.count)) {
		a->source_capacity.limit_rejections++;
		a->source_capacity.tracking_incomplete = 1;
		return NULL;
	}
	/*
	 * At the budget the oldest address makes room. When none can
	 * go (every address active this minute, as in a flood of new
	 * addresses, or the index migrating), this one is not kept:
	 * the budget is a hard limit. Its packet still counts
	 * everywhere but in address figures.
	 */
	if (a->source_budget_count != 0 &&
	    a->live_source_store.count >= a->source_budget_count &&
	    accounting_evict_oldest(a) != 0) {
		a->source_budget_refused++;
		a->source_capacity.tracking_incomplete = 1;
		a->packets_untracked++;
		return NULL;
	}
	if (live_source_ensure_capacity(a) == -1 ||
	    (src = source_store_insert(&a->live_source_store, hash)) == NULL) {
		a->source_tracking_alloc_failures++;
		a->source_capacity.tracking_incomplete = 1;
		return NULL;
	}
	memset(src, 0, sizeof(*src));
	src->used = 1;
	src->top_heap_index = SIZE_MAX;
	src->family = sa->sa_family;
	if (sa->sa_family == AF_INET)
		memcpy(&src->addr4, address, sizeof(src->addr4));
	else
		memcpy(&src->addr6, address, sizeof(src->addr6));
	strlcpy(src->country, country, sizeof(src->country));
	src->first_seen = seen;
	src->first_tick = a->packet_mono_tick;
	if (a->hooks.asn_enabled(a->hooks.context)) {
		const struct asn_range *range =
		    a->hooks.asn(a->hooks.context, sa);
		/* src->asn stays 0 without a range. */
		if (range != NULL) {
			src->asn = range->asn;
			src->asn_org = range->org;
		}
		if (src->asn != 0 && live_asn_get_or_add(a, src->asn,
		    range->country, range->org) == NULL) {
			a->asn_tracking_alloc_failures++;
			src->asn = 0;
		}
	}
	return src;
}

/* The request and lifetime buckets, moved for this packet. */
static void
source_buckets(struct accounting *a, struct live_source *src, time_t seen,
    int request, int new_source)
{
	int old_bucket, new_bucket;

	if (src->requests_mode3 != 0) {
		old_bucket = obs_request_bucket(src->requests_mode3);
		a->live_request_buckets[old_bucket]--;
		a->live_bucket_requests[old_bucket] -= src->requests_mode3;
		a->live_bucket_packets[old_bucket] -= src->packets;
	}
	src->packets++;
	if (request)
		src->requests_mode3++;
	a->live_tracked_packets++;
	if (src->requests_mode3 != 0) {
		new_bucket = obs_request_bucket(src->requests_mode3);
		a->live_request_buckets[new_bucket]++;
		a->live_bucket_requests[new_bucket] += src->requests_mode3;
		a->live_bucket_packets[new_bucket] += src->packets;
	}
	old_bucket = obs_lifetime_bucket(
	    new_source ? 0 : src->last_tick - src->first_tick);
	if (!new_source)
		a->live_lifetime[old_bucket]--;
	src->last_seen = seen;
	new_bucket = obs_lifetime_bucket(a->packet_mono_tick - src->first_tick);
	a->live_lifetime[new_bucket]++;
}

/* The address's figures for the current minute, started over in a new one. */
static void
source_minute_packet(struct accounting *a, struct live_source *src,
    int request, unsigned int version)
{
	if (src->minute != a->mem_minute) {
		(void)active_minute_touch(a, src);
		src->minute = a->mem_minute;
		src->minute_packets = 0;
		src->minute_first_seen = a->packet_timestamp;
		src->interval_count = 0;
		src->interval_sum = src->interval_min = src->interval_max = 0.0;
		memset(src->interval_hist, 0, sizeof(src->interval_hist));
		src->minute_client_requests = 0;
		src->minute_client_first = src->minute_client_last = 0;
		src->minute_first_interval_prev = src->minute_first_interval =
		    0;
		src->minute_version_mask = 0;
	}
	src->minute_packets++;
	if (src->minute_packets == 1)
		src->minute_first_seen = a->packet_timestamp;
	src->minute_last_seen = a->packet_timestamp;
	src->minute_version_mask |= (unsigned char)(1U << (version - 1));
	if (request) {
		if (src->minute_client_requests == 0)
			src->minute_client_first = a->packet_timestamp;
		src->minute_client_last = a->packet_timestamp;
		src->minute_client_requests++;
	}
}

/*
 * The address in its network's five-minute activity. Its packets are
 * counted by network_packet, kept address or not.
 */
static void
source_asn_packet(struct accounting *a, const struct live_source *src,
    int new_source)
{
	struct live_asn *asn = accounting_asn(a, src->asn);

	if (asn == NULL)
		return;
	if (!new_source)
		obs_bin_remove(asn->activity, OBS_ASN_SLOTS, src->last_tick);
	obs_bin_add(asn->activity, OBS_ASN_SLOTS, a->packet_mono_tick, 1);
}

/*
 * The packet in its network's figures, whether or not its address is kept:
 * before 3.86.0 only kept addresses counted, so with tracking off, or past
 * the memory budget, a network's packets stopped while Share's total grew.
 */
static void
network_packet(struct accounting *a, uint32_t number, int request,
    unsigned int version, uint64_t hour)
{
	struct live_asn *asn = number != 0 ? accounting_asn(a, number) : NULL;

	if (asn == NULL)
		return;
	asn->packets++;
	if (a->packet_cloud != CLOUD_NONE)
		asn->cloud_packets++;
	asn->registry_known += a->packet_registry != 0;
	asn->registry_elsewhere += a->packet_registry == 2;
	asn->versions.packets[version]++;
	day_ring_add(asn->ring, hour, version);
	if (request)
		day_ring_add(asn->ring, hour, DAY_RING_REQUESTS);
}

void
accounting_track_source(struct accounting *a, const struct sockaddr *sa,
    const char *country, time_t seen, int request, unsigned int version)
{
	struct live_source *src;
	const void *address;
	size_t address_len;
	uint64_t hash;
	int new_source = 0;

	if (sa->sa_family == AF_INET) {
		address = &((const struct sockaddr_in *)sa)->sin_addr;
		address_len = sizeof(struct in_addr);
	} else if (sa->sa_family == AF_INET6) {
		address = &((const struct sockaddr_in6 *)sa)->sin6_addr;
		address_len = sizeof(struct in6_addr);
	} else
		return;

	size_t migration_units =
	    source_growth_migrate(a, SOURCE_STORE_CALLBACK);
	if (migration_units > a->source_growth_callback_max_units)
		a->source_growth_callback_max_units = migration_units;
	hash = live_source_hash(sa->sa_family, address, address_len);
	src = live_source_lookup(a, sa->sa_family, address, address_len, hash);
	if (src != NULL)
		source_store_touch(&a->live_source_store, src);
	else {
		src = source_admit(a, sa, address, hash, country, seen);
		if (src == NULL)
			return;
		new_source = 1;
	}
	/* Counted once per 24-hour record; kept current on every packet. */
	if (seen > a->seen_now)
		a->seen_now = seen;
	if (src->seen == NULL)
		seen_attach(a, src, hash, address, seen);
	else {
		src->seen->last_seen = seen;
		seen_store_touch(a->seen, src->seen);
	}
	track_source_version(a, src, version);
	if (!new_source)
		obs_bin_remove(a->live_observation.last, OBS_LAST_SLOTS,
		    src->last_tick);
	obs_bin_add(a->live_observation.last, OBS_LAST_SLOTS,
	    a->packet_mono_tick, 1);
	source_buckets(a, src, seen, request, new_source);
	source_minute_packet(a, src, request, version);
	if (request)
		a->hooks.poll_client(a->hooks.context, src);
	if (src->asn != 0)
		source_asn_packet(a, src, new_source);
	src->last_tick = a->packet_mono_tick;
	live_top_update(a, src);
}

/*
 * The country's slots this minute and live: -1, counted as an accounting
 * failure, when either is full.
 */
static int
account_slots(struct accounting *a, const char *country, int *slot,
    int *live_slot)
{
	*slot = country_slot(a, country);
	if (*slot < 0) {
		a->packets_accounting_failed++;
		a->accounting_rejection_events++;
		return -1;
	}
	*live_slot = country_slot_live(a, country);
	if (*live_slot < 0) {
		a->packets_accounting_failed++;
		a->accounting_rejection_events++;
		return -1;
	}
	return 0;
}

/*
 * A new minute: session history rolls over itself; otherwise flush here.
 * -1, counted as an accounting failure, when it cannot.
 */
static int
account_rollover(struct accounting *a)
{
	int rolled;

	if (a->mem_minute == 0 || a->mem_minute == accounting_minute(a))
		return 0;
	rolled = a->hooks.rollover(a->hooks.context);
	if (rolled == -1) {
		a->packets_accounting_failed++;
		a->rollover_events++;
		return -1;
	}
	if (rolled == 0) {
		a->rollover_count++;
		a->rollover_events++;
		a->mem_minute = accounting_minute(a);
	}
	return 0;
}

static int
account_packet(struct accounting *a, const struct sockaddr *sa, int request,
    unsigned int version, unsigned int mode)
{
	char country[CODELEN] = "??";
	int family = sa->sa_family;
	struct sockaddr_storage ss;
	int slot, live_slot, known_country;
	uint32_t network;
	uint64_t hour;

	if (a->mem_minute == 0)
		a->mem_minute = accounting_minute(a);
	memset(&ss, 0, sizeof(ss));
	if (family == AF_INET)
		memcpy(&ss, sa, sizeof(struct sockaddr_in));
	else if (family == AF_INET6)
		memcpy(&ss, sa, sizeof(struct sockaddr_in6));
	else {
		a->packets_unknown++;
		a->live_unknown++;
		a->packets_accounting_failed++;
		return -1;
	}

	known_country = a->hooks.country(a->hooks.context,
	    (const struct sockaddr *)&ss, country);
	if (!known_country) {
		a->packets_unknown++;
		a->live_unknown++;
	}
	network = attribute_udp123(a, sa, PACKET_DATA, known_country, country,
	    version, mode);

	if (account_rollover(a) == -1 ||
	    account_slots(a, country, &slot, &live_slot) == -1)
		return -1;
	a->mem[slot].total++;
	if (family == AF_INET)
		a->mem[slot].v4++;
	else
		a->mem[slot].v6++;
	accounting_cloud_packet(a, (const struct sockaddr *)&ss, live_slot,
	    request);
	accounting_registry_packet(a, (const struct sockaddr *)&ss, country,
	    live_slot);
	hour = accounting_day_hour(a);
	network_packet(a, network, request, version, hour);
	day_ring_add(&a->live_day, hour, version);
	day_ring_add(&a->live_country_day[live_slot], hour, version);
	if (request) {
		day_ring_add(&a->live_day, hour, DAY_RING_REQUESTS);
		day_ring_add(&a->live_country_day[live_slot], hour,
		    DAY_RING_REQUESTS);
	}
	a->live_mem[live_slot].total++;
	a->live_country_stats[live_slot].versions.packets[version]++;
	if (request)
		a->live_country_stats[live_slot].requests_mode3++;
	if (family == AF_INET)
		a->live_mem[live_slot].v4++;
	else
		a->live_mem[live_slot].v6++;
	/*
	 * Source tracking is part of capture persistence, not just live
	 * display.
	 */
	if (a->tracking_disabled) {
		a->packets_untracked++;
		accounting_estimate_add(a, sa, live_slot);
	} else if (a->hooks.tracking(a->hooks.context))
		accounting_track_source(a, sa, country,
		    a->hooks.wall(a->hooks.context), request, version);
	a->packets_accounted++;
	obs_rate_add(&a->live_observation.rates[1], a->packet_mono_tick, 1);
	a->last_accounted_packet = a->hooks.wall(a->hooks.context);
	a->last_accounted_minute = a->mem_minute;
	return 0;
}

/*
 * Counters and attribution for one decoded packet. Decoding happens in the
 * capture process (or packet_parse in-process for fixtures); this side only
 * applies a validated result.
 */
enum packet_outcome
accounting_apply(struct accounting *a, const struct packet_parse *r)
{
	enum packet_outcome outcome = r->outcome;
	packet_counters_parse(&a->packet_counts, r);
	if (!r->recognized)
		return outcome;
	a->last_parsed_packet = a->hooks.wall(a->hooks.context);
	a->last_parsed_minute = accounting_minute(a);
	if (outcome == PACKET_DATA) {
		a->live_phase4.cross.version_mode[r->version][r->mode]++;
		a->live_phase4.cross.stratum_mode[r->stratum][r->mode]++;
		a->live_phase4.cross.stratum_version[r->stratum][r->version]++;
		if (r->mode == 3)
			obs_rate_add(&a->live_observation.rates[0],
			    a->packet_mono_tick, 1);
		if (account_packet(a, &r->source.sa, r->mode == 3, r->version,
			r->mode) == 0) {
			if (r->source.sa.sa_family == AF_INET)
				a->packets_ipv4++;
			else
				a->packets_ipv6++;
		}
	} else {
		int header =
		    outcome == PACKET_CONTROL || outcome == PACKET_PRIVATE;
		attribute_nondata(a, &r->source.sa, outcome,
		    header ? r->version : 0, header ? r->mode : 0);
	}
	return outcome;
}

void
accounting_finish_packet(struct accounting *a, enum packet_outcome outcome)
{
	packet_counters_outcome(&a->packet_counts, outcome);
}

void
accounting_discrepancies(struct accounting *a, uint64_t gaps[8])
{
	int i;
	uint64_t countries = 0, modes = 0, strata = 0, versions = 0;
	for (i = 0; i < NCOUNTRY; i++)
		countries += a->live_mem[i].total;
	for (i = 1; i < NTP_MODE_MAX; i++)
		modes += a->packet_counts.modes[i];
	for (i = 0; i <= 16; i++)
		strata += a->packet_counts.strata[i];
	for (i = 1; i < NTP_VERSION_MAX; i++)
		versions += a->packet_counts.versions[i];
	gaps[0] = accounting_counter_gap(a->packet_counts.seen,
	    a->packet_counts.rejected + a->packet_counts.capture_truncated +
		a->packet_counts.ignored + a->packet_counts.recognized);
	gaps[1] = accounting_counter_gap(a->packet_counts.recognized,
	    a->packet_counts.data + a->packet_counts.control +
		a->packet_counts.private_msgs + a->packet_counts.invalid +
		a->packet_counts.truncated);
	gaps[2] = accounting_counter_gap(a->packet_counts.data,
	    a->packets_accounted + a->packets_accounting_failed);
	gaps[3] = accounting_counter_gap(a->packets_accounted, countries);
	gaps[4] = accounting_counter_gap(a->packets_accounted,
	    a->packets_ipv4 + a->packets_ipv6);
	gaps[5] = accounting_counter_gap(a->packets_accounted,
	    a->live_tracked_packets + a->packets_untracked);
	gaps[6] =
	    accounting_counter_gap(a->packet_counts.data +
		    a->packet_counts.control + a->packet_counts.private_msgs,
		modes) +
	    accounting_counter_gap(a->packet_counts.data +
		    a->packet_counts.control + a->packet_counts.private_msgs,
		versions);
	gaps[7] = accounting_counter_gap(a->packet_counts.data, strata);
}

void
accounting_phase4_discrepancies(struct accounting *a, uint64_t gaps[5])
{
	int v;
	int s;
	int kind;
	uint64_t vm = 0, sm = 0, sv = 0,
		 sources = a->live_phase4.population.mixed, tracked = 0;
	for (v = 0; v < NTP_VERSION_MAX; v++) {
		int m;
		for (m = 0; m < NTP_MODE_MAX; m++)
			vm += a->live_phase4.cross.version_mode[v][m];
		sources += a->live_phase4.population.only[v];
		tracked += a->live_phase4.population.tracked_packets[v];
	}
	for (s = 0; s < 17; s++) {
		int m;
		for (m = 0; m < NTP_MODE_MAX; m++)
			sm += a->live_phase4.cross.stratum_mode[s][m];
		for (v = 0; v < NTP_VERSION_MAX; v++)
			sv += a->live_phase4.cross.stratum_version[s][v];
	}
	gaps[0] = accounting_counter_gap(vm, a->packet_counts.data) +
	    accounting_counter_gap(sm, a->packet_counts.data) +
	    accounting_counter_gap(sv, a->packet_counts.data);
	/* Distinct by version: one count per 24-hour record. */
	gaps[1] = accounting_counter_gap(sources,
	    a->seen != NULL ? seen_store_count(a->seen) : 0);
	gaps[2] = accounting_counter_gap(tracked, a->live_tracked_packets);
	uint64_t outcomes[VALIDATION_OUTCOMES] = {a->packet_counts.data,
	    a->packet_counts.control, a->packet_counts.private_msgs,
	    a->packet_counts.invalid, a->packet_counts.truncated};
	for (kind = 0; kind < ATTR_KINDS; kind++) {
		int i;
		gaps[3 + kind] = 0;
		for (i = 0; i < VALIDATION_OUTCOMES; i++)
			gaps[3 + kind] += accounting_counter_gap(outcomes[i],
			    a->live_phase4.attributed[kind].outcomes[i] +
				a->live_phase4.unattributable[kind]
				    .outcomes[i]);
	}
}

void
accounting_begin_packet(struct accounting *a, int short_capture,
    uint64_t mono_tick, double timestamp)
{
	packet_counters_begin(&a->packet_counts, short_capture);
	a->packet_mono_tick = mono_tick;
	a->packet_timestamp = timestamp;
}

/*
 * Forget the live totals between capture sessions; sources are disposed
 * separately by accounting_dispose_sources().
 */
void
accounting_reset(struct accounting *a)
{
	size_t i;
	/* Its country slots are about to be forgotten. */
	accounting_estimate_free(a);
	memset(&a->live_observation, 0, sizeof(a->live_observation));
	memset(a->live_country_stats, 0, sizeof(a->live_country_stats));
	if (a->cloud_kinds != 0) {
		memset(a->live_clouds, 0,
		    a->cloud_kinds * sizeof(*a->live_clouds));
		memset(a->live_cloud_nondata, 0,
		    a->cloud_kinds * sizeof(*a->live_cloud_nondata));
		memset(a->live_cloud_countries, 0,
		    a->cloud_kinds * sizeof(*a->live_cloud_countries));
	}
	memset(a->live_registry, 0, sizeof(a->live_registry));
	a->registry_checked = a->registry_unallocated = 0;
	if (a->live_registry_pairs != NULL)
		memset(a->live_registry_pairs, 0,
		    (size_t)NCOUNTRY * a->registry_count *
			sizeof(*a->live_registry_pairs));
	if (a->live_cloud_regions != NULL)
		memset(a->live_cloud_regions, 0,
		    a->cloud_region_count * sizeof(*a->live_cloud_regions));
	memset(&a->live_phase4, 0, sizeof(a->live_phase4));
	memset(&a->live_day, 0, sizeof(a->live_day));
	memset(a->live_country_day, 0, sizeof(a->live_country_day));
	if (a->cloud_day != NULL)
		memset(a->cloud_day, 0, a->cloud_kinds * sizeof(*a->cloud_day));
	for (i = 0; i < a->live_asn_count; i++) {
		free(a->live_asns[i].activity);
		free(a->live_asns[i].ring);
	}
	free(a->live_asns);
	a->live_asns = NULL;
	a->live_asn_capacity = 0;
	a->live_asn_count = 0;
	free(a->live_asn_index);
	a->live_asn_index = NULL;
	a->live_asn_index_capacity = 0;
	a->live_top_heap_count = 0;
	memset(a->mem_country_index, 0, sizeof(a->mem_country_index));
	memset(a->live_country_index, 0, sizeof(a->live_country_index));
	memset(a->live_request_buckets, 0, sizeof(a->live_request_buckets));
	memset(a->live_bucket_requests, 0, sizeof(a->live_bucket_requests));
	memset(a->live_bucket_packets, 0, sizeof(a->live_bucket_packets));
	memset(a->live_lifetime, 0, sizeof(a->live_lifetime));
}

struct live_source *
accounting_find_source(struct accounting *a, int family, const void *address,
    size_t length)
{
	return live_source_lookup(a, family, address, length,
	    live_source_hash(family, address, length));
}

int
accounting_live_country_slot(struct accounting *a, const char *code)
{
	return country_slot_live(a, code);
}
