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
#include "state_lock.h"

/*
 * Live accounting: per-packet counters, country and network attribution,
 * the live source table and the top-source heap, and the minute counters the
 * history flush persists. All state is guarded by state_lock; functions
 * that change it require the lock, and the clang analysis checks both.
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
	struct mem_country mem[NCOUNTRY] GUARDED_BY(state_lock);
	uint16_t mem_country_index[UINT16_MAX + 1] GUARDED_BY(state_lock);
	uint64_t mem_minute GUARDED_BY(state_lock);
	uint64_t rollover_count GUARDED_BY(state_lock);
	uint64_t rollover_events GUARDED_BY(state_lock);
	uint64_t accounting_rejection_events GUARDED_BY(state_lock);
	/* Live totals */
	struct mem_country live_mem[NCOUNTRY] GUARDED_BY(state_lock);
	uint16_t live_country_index[UINT16_MAX + 1] GUARDED_BY(state_lock);
	struct obs_observation live_observation GUARDED_BY(state_lock);
	struct obs_country live_country_stats[NCOUNTRY] GUARDED_BY(state_lock);
	/*
	 * Per cloud provider; sources as the 24-hour record counts them.
	 * packet_cloud is the packet being accounted's provider.
	 */
	struct cloud_stats live_clouds[CLOUD_PROVIDERS] GUARDED_BY(state_lock);
	struct cloud_country_stats
	    live_cloud_countries[CLOUD_PROVIDERS][NCOUNTRY]
	    GUARDED_BY(state_lock);
	/* Per cloud region: its provider and counts; set up at startup. */
	uint8_t *cloud_region_provider GUARDED_BY(state_lock);
	struct cloud_stats *live_cloud_regions GUARDED_BY(state_lock);
	size_t cloud_region_count GUARDED_BY(state_lock);
	/*
	 * Registration beside location, per located country; and packets per
	 * located country (row) and other registered country (column).
	 */
	struct registry_located live_registry[NCOUNTRY] GUARDED_BY(state_lock);
	uint64_t *live_registry_pairs GUARDED_BY(state_lock);
	char *registry_codes GUARDED_BY(state_lock); /* 3 bytes each */
	size_t registry_count GUARDED_BY(state_lock);
	/*
	 * Packets from global addresses looked up in the registration ranges,
	 * and those in no registry's delegations: unallocated, so spoofed.
	 */
	uint64_t registry_checked GUARDED_BY(state_lock);
	uint64_t registry_unallocated GUARDED_BY(state_lock);
	/* The packet's registration: 0 not compared, 1 same, 2 elsewhere. */
	int packet_registry GUARDED_BY(state_lock);
	int packet_cloud GUARDED_BY(state_lock);
	size_t packet_cloud_region GUARDED_BY(state_lock); /* + 1; 0 none */
	struct phase4_stats live_phase4 GUARDED_BY(state_lock);
	struct packet_counters packet_counts GUARDED_BY(state_lock);
	uint64_t packets_accounted GUARDED_BY(state_lock);
	uint64_t packets_accounting_failed GUARDED_BY(state_lock);
	/*
	 * Address tracking switched off (-N, or i in live): packets are
	 * counted in every total but no address is kept; packets_untracked
	 * counts them so the kept-address check still adds up.
	 */
	int tracking_disabled GUARDED_BY(state_lock);
	time_t tracking_changed GUARDED_BY(state_lock);
	uint64_t packets_untracked GUARDED_BY(state_lock);
	/*
	 * While tracking is off: different addresses in the last 24 hours,
	 * estimated (hll.h, about 3% error) per country and in all. The
	 * country estimates go into live_country_stats[].sources a slice at
	 * a time; estimate_total after each round. NULL while tracking is on.
	 */
	struct accounting_estimate *estimate GUARDED_BY(state_lock);
	uint64_t estimate_total GUARDED_BY(state_lock);
	size_t estimate_next GUARDED_BY(state_lock);
	time_t estimate_round GUARDED_BY(state_lock);
	uint64_t packets_ipv4 GUARDED_BY(state_lock);
	uint64_t packets_ipv6 GUARDED_BY(state_lock);
	uint64_t packets_unknown GUARDED_BY(state_lock);
	uint64_t live_unknown GUARDED_BY(state_lock);
	uint64_t live_tracked_packets GUARDED_BY(state_lock);
	uint64_t live_request_buckets[OBS_REQUEST_BUCKETS]
	    GUARDED_BY(state_lock);
	uint64_t live_bucket_requests[OBS_REQUEST_BUCKETS]
	    GUARDED_BY(state_lock);
	uint64_t live_bucket_packets[OBS_REQUEST_BUCKETS]
	    GUARDED_BY(state_lock);
	uint64_t live_lifetime[OBS_LIFETIME_BUCKETS] GUARDED_BY(state_lock);
	/* Sources */
	struct source_store live_source_store GUARDED_BY(state_lock);
	struct source_capacity_state source_capacity GUARDED_BY(state_lock);
	/*
	 * Memory budget for address records: at source_budget_count records
	 * the least recently seen one is dropped, never one active in the
	 * current minute (source_budget_short says it had to wait).
	 */
	uint64_t source_budget_bytes GUARDED_BY(state_lock);
	size_t source_budget_count GUARDED_BY(state_lock);
	uint64_t source_evictions GUARDED_BY(state_lock);
	/* New addresses not kept: the budget was full of this minute's. */
	uint64_t source_budget_refused GUARDED_BY(state_lock);
	int source_budget_short GUARDED_BY(state_lock);
	/*
	 * The 24-hour record: distinct counts (per country, network and
	 * version) cover addresses seen in the last 24 hours, counted once
	 * however often their full record is dropped and made again.
	 */
	struct seen_store *seen GUARDED_BY(state_lock);
	/* The latest packet time: records expire against it, not the clock. */
	time_t seen_now GUARDED_BY(state_lock);
	uint64_t seen_expired GUARDED_BY(state_lock);
	uint64_t seen_failures GUARDED_BY(state_lock);
	uint64_t source_tracking_alloc_failures GUARDED_BY(state_lock);
	struct live_source **active_minute_sources GUARDED_BY(state_lock);
	size_t active_minute_count GUARDED_BY(state_lock);
	size_t active_minute_capacity GUARDED_BY(state_lock);
	int active_minute_tracking_failed GUARDED_BY(state_lock);
	uint64_t source_growth_last_ns GUARDED_BY(state_lock);
	uint64_t source_growth_max_ns GUARDED_BY(state_lock);
	uint64_t source_release_last_ns GUARDED_BY(state_lock);
	uint64_t source_release_max_ns GUARDED_BY(state_lock);
	size_t source_growth_callback_max_units GUARDED_BY(state_lock);
	struct live_source *live_top_heap[LIVE_SOURCE_CACHE_MAX]
	    GUARDED_BY(state_lock);
	size_t live_top_heap_count GUARDED_BY(state_lock);
	/* Networks */
	struct live_asn *live_asns GUARDED_BY(state_lock);
	size_t live_asn_count GUARDED_BY(state_lock);
	size_t live_asn_capacity GUARDED_BY(state_lock);
	struct asn_index_entry *live_asn_index GUARDED_BY(state_lock);
	size_t live_asn_index_capacity GUARDED_BY(state_lock);
	uint64_t asn_unknown GUARDED_BY(state_lock);
	uint64_t asn_tracking_alloc_failures GUARDED_BY(state_lock);
	/* The packet being applied */
	uint64_t packet_mono_tick GUARDED_BY(state_lock);
	double packet_timestamp GUARDED_BY(state_lock);
	time_t last_parsed_packet GUARDED_BY(state_lock);
	uint64_t last_parsed_minute GUARDED_BY(state_lock);
	time_t last_accounted_packet GUARDED_BY(state_lock);
	uint64_t last_accounted_minute GUARDED_BY(state_lock);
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
    uint64_t mono_tick, double timestamp) REQUIRES(state_lock);
enum packet_outcome accounting_apply(struct accounting *,
    const struct packet_parse *) REQUIRES(state_lock);
void accounting_finish_packet(struct accounting *, enum packet_outcome)
    REQUIRES(state_lock);

/* Sources and networks */
void accounting_track_source(struct accounting *, const struct sockaddr *,
    const char *country, time_t seen, int request, unsigned int version)
    REQUIRES(state_lock);
struct live_source *accounting_find_source(struct accounting *, int family,
    const void *address, size_t length) REQUIRES(state_lock);
struct live_source *accounting_source_for(struct accounting *,
    const struct sockaddr *) REQUIRES(state_lock);
struct live_asn *accounting_asn(struct accounting *, uint32_t asn)
    REQUIRES(state_lock);
/*
 * The live country row for a code, created if needed; -1 when the table is
 * full.
 */
int accounting_live_country_slot(struct accounting *, const char *code)
    REQUIRES(state_lock);
void accounting_reset_minute_sources(struct accounting *) REQUIRES(state_lock);
/* Index migration and retirement in short locked steps; takes the lock. */
void accounting_service_sources(struct accounting *) EXCLUDES(state_lock);
/* Memory one address record costs, store and index; for the budget. */
size_t accounting_source_record_bytes(void);
/*
 * Switches address tracking. Off discards every kept address and its
 * 24-hour record and empties the counts built from them; on starts again
 * from nothing. Either way address figures are marked incomplete.
 */
void accounting_set_tracking(struct accounting *, int on, time_t now)
    REQUIRES(state_lock);
/* Sets the address memory budget in bytes; 0 is no budget. */
void accounting_set_source_budget(struct accounting *, uint64_t bytes)
    REQUIRES(state_lock);
void accounting_dispose_sources(struct accounting *) REQUIRES(state_lock);
/*
 * The cloud regions' providers, regions[i] for region i: counts per region
 * start from zero. 0, or -1 out of memory (no region counts then).
 */
int accounting_set_cloud_regions(struct accounting *, const uint8_t *providers,
    size_t count) REQUIRES(state_lock);
/*
 * The registered countries' codes, codes[i] for country i + 1: counts per
 * located and registered country start from zero. 0, or -1 out of memory
 * (no counts by registered country then).
 */
int accounting_set_registry_countries(struct accounting *,
    const char (*codes)[3], size_t count) REQUIRES(state_lock);
/* Drops the address estimates kept while tracking is off. */
void accounting_estimate_free(struct accounting *) REQUIRES(state_lock);
void accounting_reset(struct accounting *) REQUIRES(state_lock);

/* Views */
void accounting_phase4_copy(struct accounting *, struct phase4_stats *)
    REQUIRES(state_lock);
/* Counter reconciliation gaps (all zero when consistent); take the lock. */
void accounting_discrepancies(struct accounting *, uint64_t gaps[8])
    EXCLUDES(state_lock);
void accounting_phase4_discrepancies(struct accounting *, uint64_t gaps[5])
    EXCLUDES(state_lock);

#endif
