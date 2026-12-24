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
#ifndef NTPGEO_ACCOUNTING_H
#define NTPGEO_ACCOUNTING_H

#include <sys/socket.h>

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "analysis_types.h"
#ifndef SOURCE_STORE_VALUE
#define SOURCE_STORE_VALUE struct live_source
#define ACCOUNTING_DEFINED_SOURCE_STORE_VALUE
#endif
#include "source_store.h"
#ifdef ACCOUNTING_DEFINED_SOURCE_STORE_VALUE
#undef SOURCE_STORE_VALUE
#undef ACCOUNTING_DEFINED_SOURCE_STORE_VALUE
#endif
#include "asn_table.h"
#include "cloud_table.h"
#include "hll.h"
#include "packet_counters.h"
#include "packet_parse.h"
#include "seen_store.h"
#include "source_capacity.h"

/*
 * Live accounting: per-packet counters, country and network attribution,
 * the live source table and the top-source heap, and the minute counters the
 * history flush persists. It belongs to the main process's poll loop.
 *
 * Everything outside accounting reaches it through the hooks: GeoIP and ASN
 * lookups, the clocks, session history, minute rollover and poll evidence.
 */

#define LIVE_SOURCE_CACHE_MAX 1024
/* Distinct counts cover the last 24 hours. */
#define SEEN_WINDOW 86400

struct asn_index_entry {
	uint32_t asn;
	size_t index;
	unsigned char used;
};

struct accounting_hooks {
	void *context;
	int (*country)(void *, const struct sockaddr *,
	    char country[CODELEN]); /* 1: known */
	int (*asn_enabled)(void *);
	const struct asn_range *(*asn)(void *, const struct sockaddr *);
	int (*tracking)(void *); /* track sources (capture is open) */
	time_t (*wall)(void *);
	uint64_t (*monotonic_ns)(void *);
	int (*history)(void *, const char *country, uint32_t asn, int family,
	    enum packet_outcome, unsigned int version, unsigned int mode);
	/*
	 * The minute changed with no session history: flush it. -1 failed,
	 * 0 flushed, 1 session history owns the rollover.
	 */
	int (*rollover)(void *);
	/* a mode-3 request */
	void (*poll_client)(void *, struct live_source *);
	/*
	 * The address's cloud region (cloud_table.h) plus one, 0 none; may be
	 * NULL. accounting_set_cloud_regions says which provider each is.
	 */
	size_t (*cloud)(void *, const struct sockaddr *);
	/*
	 * The address's registered country (registry_table.h) plus one, 0
	 * when not listed; may be NULL. accounting_set_registry_countries
	 * gives the codes.
	 */
	size_t (*registry)(void *, const struct sockaddr *);
};

struct accounting {
	struct accounting_hooks hooks;
	/* Minute counters, read and reset by the history flush */
	struct mem_country mem[NCOUNTRY];
	uint16_t mem_country_index[UINT16_MAX + 1];
	uint64_t mem_minute;
	uint64_t rollover_count;
	uint64_t rollover_events;
	uint64_t accounting_rejection_events;
	/* Live totals */
	struct mem_country live_mem[NCOUNTRY];
	uint16_t live_country_index[UINT16_MAX + 1];
	struct obs_observation live_observation;
	struct obs_country live_country_stats[NCOUNTRY];
	/*
	 * The last 24 hours by the hour (day_ring.h), for ratios over the
	 * 24-hour address counts: in all, per live country slot, and per kind
	 * (cloud_kinds of them, or NULL).
	 */
	struct day_ring live_day;
	struct day_ring live_country_day[NCOUNTRY];
	struct day_ring *cloud_day;
	/*
	 * Per cloud provider; sources as the 24-hour record counts them.
	 * packet_cloud is the packet being accounted's provider.
	 */
	struct cloud_stats *live_clouds;
	/* Control and private packets from each kind's addresses. */
	uint64_t *live_cloud_nondata;
	struct cloud_country_stats (*live_cloud_countries)[NCOUNTRY];
	/*
	 * The length of each per-kind array: the kinds loaded plus one (0
	 * none); 0 without kinds, the arrays NULL.
	 */
	size_t cloud_kinds;
	/* Per cloud region: its provider and counts; set up at startup. */
	uint8_t *cloud_region_provider;
	struct cloud_stats *live_cloud_regions;
	size_t cloud_region_count;
	/*
	 * Registration beside location, per located country; and packets per
	 * located country (row) and other registered country (column).
	 */
	struct registry_located live_registry[NCOUNTRY];
	uint64_t *live_registry_pairs;
	char *registry_codes; /* 3 bytes each */
	size_t registry_count;
	/*
	 * Packets from global addresses looked up in the registration ranges,
	 * and those in no registry's delegations: unallocated, so spoofed.
	 */
	uint64_t registry_checked;
	uint64_t registry_unallocated;
	/* The packet's registration: 0 not compared, 1 same, 2 elsewhere. */
	int packet_registry;
	int packet_cloud;
	size_t packet_cloud_region; /* + 1; 0 none */
	struct phase4_stats live_phase4;
	struct packet_counters packet_counts;
	uint64_t packets_accounted;
	uint64_t packets_accounting_failed;
	/*
	 * Address tracking switched off (-N, or i in live): packets are
	 * counted in every total but no address is kept; packets_untracked
	 * counts them so the kept-address check still adds up.
	 */
	int tracking_disabled;
	time_t tracking_changed;
	uint64_t packets_untracked;
	/*
	 * While tracking is off: different addresses in the last 24 hours,
	 * estimated (hll.h, about 3% error) per country and in all. The
	 * country estimates go into live_country_stats[].sources a slice at
	 * a time; estimate_total after each round. NULL while tracking is on.
	 */
	struct accounting_estimate *estimate;
	uint64_t estimate_total;
	size_t estimate_next;
	time_t estimate_round;
	uint64_t packets_ipv4;
	uint64_t packets_ipv6;
	uint64_t packets_unknown;
	uint64_t live_unknown;
	uint64_t live_tracked_packets;
	uint64_t live_request_buckets[OBS_REQUEST_BUCKETS];
	uint64_t live_bucket_requests[OBS_REQUEST_BUCKETS];
	uint64_t live_bucket_packets[OBS_REQUEST_BUCKETS];
	uint64_t live_lifetime[OBS_LIFETIME_BUCKETS];
	/* Sources */
	struct source_store live_source_store;
	struct source_capacity_state source_capacity;
	/*
	 * Memory budget for address records: at source_budget_count records
	 * the least recently seen one is dropped, never one active in the
	 * current minute (source_budget_short says it had to wait).
	 */
	uint64_t source_budget_bytes;
	size_t source_budget_count;
	uint64_t source_evictions;
	/* New addresses not kept: the budget was full of this minute's. */
	uint64_t source_budget_refused;
	int source_budget_short;
	/*
	 * The 24-hour record: distinct counts (per country, network and
	 * version) cover addresses seen in the last 24 hours, counted once
	 * however often their full record is dropped and made again.
	 */
	struct seen_store *seen;
	/* The latest packet time: records expire against it, not the clock. */
	time_t seen_now;
	uint64_t seen_expired;
	uint64_t seen_failures;
	uint64_t source_tracking_alloc_failures;
	struct live_source **active_minute_sources;
	size_t active_minute_count;
	size_t active_minute_capacity;
	int active_minute_tracking_failed;
	uint64_t source_growth_last_ns;
	uint64_t source_growth_max_ns;
	uint64_t source_release_last_ns;
	uint64_t source_release_max_ns;
	size_t source_growth_callback_max_units;
	struct live_source *live_top_heap[LIVE_SOURCE_CACHE_MAX];
	size_t live_top_heap_count;
	/* Networks */
	struct live_asn *live_asns;
	size_t live_asn_count;
	size_t live_asn_capacity;
	struct asn_index_entry *live_asn_index;
	size_t live_asn_index_capacity;
	uint64_t asn_unknown;
	uint64_t asn_tracking_alloc_failures;
	/* The packet being applied */
	uint64_t packet_mono_tick;
	double packet_timestamp;
	time_t last_parsed_packet;
	uint64_t last_parsed_minute;
	time_t last_accounted_packet;
	uint64_t last_accounted_minute;
};

static inline int
accounting_country_key(const char *code)
{
	return ((unsigned char)code[0] << 8) | (unsigned char)code[1];
}

static inline uint64_t
accounting_counter_gap(uint64_t a, uint64_t b)
{
	return a > b ? a - b : b - a;
}

/* One packet: begin, apply the decoded result, finish. */
void accounting_begin_packet(struct accounting *, int short_capture,
    uint64_t mono_tick, double timestamp);
enum packet_outcome accounting_apply(struct accounting *,
    const struct packet_parse *);
void accounting_finish_packet(struct accounting *, enum packet_outcome);

/* Sources and networks */
void accounting_track_source(struct accounting *, const struct sockaddr *,
    const char *country, time_t seen, int request, unsigned int version);
struct live_source *accounting_find_source(struct accounting *, int family,
    const void *address, size_t length);
struct live_source *accounting_source_for(struct accounting *,
    const struct sockaddr *);
struct live_asn *accounting_asn(struct accounting *, uint32_t asn);
/*
 * The live country row for a code, created if needed; -1 when the table is
 * full.
 */
int accounting_live_country_slot(struct accounting *, const char *code);
void accounting_reset_minute_sources(struct accounting *);
/* Index migration and retirement in short steps. */
void accounting_service_sources(struct accounting *);
/* Memory one address record costs, store and index; for the budget. */
size_t accounting_source_record_bytes(void);
/*
 * Switches address tracking. Off discards every kept address and its
 * 24-hour record and empties the counts built from them; on starts again
 * from nothing. Either way address figures are marked incomplete. Asking
 * for the state it is already in changes nothing.
 */
void accounting_set_tracking(struct accounting *, int on, time_t now);
/* Sets the address memory budget in bytes; 0 is no budget. */
void accounting_set_source_budget(struct accounting *, uint64_t bytes);
void accounting_dispose_sources(struct accounting *);
/*
 * The cloud regions' providers, regions[i] for region i: counts per region
 * start from zero. 0, or -1 out of memory (no region counts then).
 */
int accounting_set_cloud_regions(struct accounting *, size_t kinds,
    const uint8_t *providers,
    size_t count);
/*
 * The registered countries' codes, codes[i] for country i + 1: counts per
 * located and registered country start from zero. 0, or -1 out of memory
 * (no counts by registered country then).
 */
int accounting_set_registry_countries(struct accounting *,
    const char (*codes)[3], size_t count);
/* Drops the address estimates kept while tracking is off. */
void accounting_estimate_free(struct accounting *);
void accounting_reset(struct accounting *);

/* Views */
void accounting_phase4_copy(struct accounting *, struct phase4_stats *);
/* The wall-clock hour the 24-hour rings are read at. */
uint64_t accounting_day_hour(struct accounting *);
/* The live country stats, with their last 24 hours filled in. */
void accounting_country_copy(struct accounting *,
    struct obs_country out[NCOUNTRY]);
/* Counter reconciliation gaps (all zero when consistent). */
void accounting_discrepancies(struct accounting *, uint64_t gaps[8]);
void accounting_phase4_discrepancies(struct accounting *, uint64_t gaps[5]);

#endif
