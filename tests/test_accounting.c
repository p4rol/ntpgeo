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
 * Live accounting on its own: accounting.o with fake hooks, no coordinator.
 * Checks the hook contract (country, ASN, tracking, history, rollover, poll
 * evidence) and that every counter reconciles.
 */
#include <arpa/inet.h>

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/accounting.h"

static time_t now = 1760000000;
static int asn_enabled = 1, tracking = 1, rollover_result;
static unsigned int history_calls, rollover_calls, poll_calls;
static enum packet_outcome last_history_outcome;
static char last_history_country[CODELEN];
static uint32_t last_history_asn;
static const struct asn_range network = {.family = AF_INET,
    .asn = 64500,
    .country = "US",
    .org = "Example Net"};

/* 192.0.2.0/24 is the United States, AS64500; anything else is unknown. */
static int
country(void *c, const struct sockaddr *sa, char code[CODELEN])
{
	const struct sockaddr_in *sin;
	(void)c;
	sin = (const struct sockaddr_in *)sa;
	int known = sa->sa_family == AF_INET &&
	    (ntohl(sin->sin_addr.s_addr) >> 8) == 0xc00002;
	strlcpy(code, known ? "US" : "??", CODELEN);
	return known;
}
static int
asn_on(void *c)
{
	(void)c;
	return asn_enabled;
}
static const struct asn_range *
asn(void *c, const struct sockaddr *sa)
{
	char code[CODELEN];
	return country(c, sa, code) ? &network : NULL;
}
static int
track(void *c)
{
	(void)c;
	return tracking;
}
static time_t
wall(void *c)
{
	(void)c;
	return now;
}
static uint64_t
monotonic(void *c)
{
	(void)c;
	return (uint64_t)now * 1000000000ULL;
}
static int
history(void *c, const char *cc, uint32_t as, int family, enum packet_outcome o,
    unsigned int v, unsigned int m)
{
	(void)c;
	(void)family;
	(void)v;
	(void)m;
	history_calls++;
	last_history_outcome = o;
	last_history_asn = as;
	strlcpy(last_history_country, cc, sizeof(last_history_country));
	return 0;
}
static int
rollover(void *c)
{
	(void)c;
	rollover_calls++;
	return rollover_result;
}
static void
poll_client(void *c, struct live_source *src)
{
	(void)c;
	assert(src->requests_mode3 != 0);
	poll_calls++;
}

static struct accounting accounting = {.hooks = {.country = country,
					   .asn_enabled = asn_on,
					   .asn = asn,
					   .tracking = track,
					   .wall = wall,
					   .monotonic_ns = monotonic,
					   .history = history,
					   .rollover = rollover,
					   .poll_client = poll_client}};

static struct packet_parse
packet(const char *address, enum packet_outcome outcome, unsigned int mode)
{
	struct packet_parse r;
	memset(&r, 0, sizeof(r));
	r.outcome = outcome;
	r.recognized = outcome != PACKET_REJECT && outcome != PACKET_IGNORED;
	r.source.sin.sin_family = AF_INET;
	assert(inet_pton(AF_INET, address, &r.source.sin.sin_addr) == 1);
	r.version = 4;
	r.mode = mode;
	r.stratum = 2;
	return r;
}

static enum packet_outcome
apply(const char *address, enum packet_outcome outcome, unsigned int mode)
{
	struct packet_parse r = packet(address, outcome, mode);
	accounting_begin_packet(&accounting, 0, (uint64_t)now, (double)now);
	enum packet_outcome result = accounting_apply(&accounting, &r);
	accounting_finish_packet(&accounting, result);
	return result;
}

/* untracked: packets accounted while source tracking was off (gap 5). */
static void
assert_reconciled(uint64_t untracked)
{
	int i;
	uint64_t gaps[8], extra[5];
	accounting_discrepancies(&accounting, gaps);
	accounting_phase4_discrepancies(&accounting, extra);
	for (i = 0; i < 8; i++)
		assert(gaps[i] == (i == 5 ? untracked : 0));
	for (i = 0; i < 5; i++)
		assert(extra[i] == 0);
}

/* Distinct addresses over every country: the 24-hour count. */
static uint64_t distinct_sources(void);

static uint64_t
distinct_sources(void)
{
	uint64_t total = 0;
	size_t i;

	for (i = 0; i < NCOUNTRY; i++)
		total += accounting.live_country_stats[i].sources;
	return total;
}

static int
kept(const char *address)
{
	struct in_addr in;
	int found;

	assert(inet_pton(AF_INET, address, &in) == 1);
	found = accounting_find_source(&accounting, AF_INET, &in, sizeof(in)) !=
	    NULL;
	return found;
}

/*
 * A budget of three addresses: a new address makes room by dropping the
 * least recently seen one, never one active in the current minute; a later
 * service pass catches up; the top heap and the checks stay consistent.
 */
static void
test_budget(void)
{
	size_t i;

	rollover_result = 0;
	accounting.mem_minute = (uint64_t)now / 60;
	accounting_set_source_budget(&accounting,
	    3 * accounting_source_record_bytes());
	assert(accounting.source_budget_count == 3);
	assert(apply("198.51.100.1", PACKET_DATA, 3) == PACKET_DATA);
	assert(apply("198.51.100.2", PACKET_DATA, 3) == PACKET_DATA);
	assert(apply("198.51.100.3", PACKET_DATA, 3) == PACKET_DATA);
	/*
	 * All active this minute: the budget is a hard limit, so .4 is not
	 * kept, and its packet is counted as untracked.
	 */
	assert(apply("198.51.100.4", PACKET_DATA, 3) == PACKET_DATA);
	assert(accounting.live_source_store.count == 3 &&
	    accounting.source_evictions == 0 &&
	    accounting.source_budget_short &&
	    accounting.source_budget_refused == 1 &&
	    accounting.packets_untracked == 1);
	assert(!kept("198.51.100.4"));
	/* The next minute: .2 is seen again, so .1 is the oldest. */
	now += 60;
	assert(apply("198.51.100.2", PACKET_DATA, 3) == PACKET_DATA);
	assert(apply("198.51.100.5", PACKET_DATA, 3) == PACKET_DATA);
	accounting_service_sources(&accounting);
	assert(!kept("198.51.100.1") && kept("198.51.100.3") &&
	    kept("198.51.100.2") && kept("198.51.100.5"));
	assert(accounting.live_source_store.count == 3 &&
	    accounting.source_evictions == 1 &&
	    accounting.live_top_heap_count == 3);
	for (i = 0; i < accounting.live_top_heap_count; i++)
		assert(accounting.live_top_heap[i]->top_heap_index == i);
	accounting_set_source_budget(&accounting, 0);
	/*
	 * .5 took the slot .1 left; a dropped address that returns is a new
	 * record, in the same block.
	 */
	assert(accounting.live_source_store.vacant_count == 0);
	assert(apply("198.51.100.1", PACKET_DATA, 3) == PACKET_DATA &&
	    kept("198.51.100.1"));
	assert(accounting.live_source_store.count == 4 &&
	    accounting.live_source_store.blocks == 1);
}

/*
 * After test_budget: the 24-hour record. .1 came back after being dropped
 * and is not counted again; .4 was never kept, so four addresses, four
 * records, four distinct.
 */
static void
test_seen_window(void)
{
	uint64_t extra[5];

	assert(
	    distinct_sources() == 4 && seen_store_count(accounting.seen) == 4);
	accounting_phase4_discrepancies(&accounting, extra);
	assert(extra[1] == 0);
	/*
	 * A day later, by packet time: the five records expire, leaving the
	 * new address's alone.
	 */
	now += SEEN_WINDOW;
	assert(apply("198.51.100.9", PACKET_DATA, 3) == PACKET_DATA);
	accounting_service_sources(&accounting);
	assert(distinct_sources() == 1 &&
	    seen_store_count(accounting.seen) == 1 &&
	    accounting.seen_expired == 4 &&
	    accounting.live_phase4.population.only[4] == 1);
	/* An address still in memory that returns is counted afresh. */
	assert(apply("198.51.100.2", PACKET_DATA, 3) == PACKET_DATA);
	assert(distinct_sources() == 2 &&
	    seen_store_count(accounting.seen) == 2 &&
	    accounting.live_phase4.population.only[4] == 2);
	accounting_dispose_sources(&accounting);
	accounting_reset(&accounting);
}

/*
 * For these tests 203.0.113.0/25 is AWS's region 0 and 203.0.113.128/25
 * Google's region 1; nothing else is in a cloud.
 */
static size_t
cloud(void *c, const struct sockaddr *sa)
{
	const struct sockaddr_in *in = (const struct sockaddr_in *)sa;
	const unsigned char *b = (const unsigned char *)&in->sin_addr;

	(void)c;
	if (sa->sa_family != AF_INET || b[0] != 203 || b[1] != 0 ||
	    b[2] != 113)
		return 0;
	return b[3] < 128 ? 1 : 2;
}

/*
 * Per cloud provider: every packet and request, each address once in the
 * 24-hour record, and out again when its record expires.
 */
static void
test_clouds(void)
{
	static const uint8_t providers[] = {CLOUD_AWS, CLOUD_GOOGLE};
	uint64_t day[DAY_RING_LANES];
	int slot;

	rollover_result = 0;
	accounting.hooks.cloud = cloud;
	accounting.mem_minute = (uint64_t)now / 60;
	assert(accounting_set_cloud_regions(&accounting, CLOUD_BUILTIN_KINDS,
		   providers, 2) == 0);
	assert(apply("203.0.113.5", PACKET_DATA, 3) == PACKET_DATA);
	assert(apply("203.0.113.5", PACKET_DATA, 3) == PACKET_DATA);
	assert(apply("203.0.113.6", PACKET_DATA, 3) == PACKET_DATA);
	assert(apply("198.51.100.1", PACKET_DATA, 3) == PACKET_DATA);
	assert(accounting.live_clouds[CLOUD_AWS].packets == 3 &&
	    accounting.live_clouds[CLOUD_AWS].requests == 3 &&
	    accounting.live_clouds[CLOUD_AWS].sources == 2 &&
	    accounting.live_clouds[CLOUD_GOOGLE].packets == 0 &&
	    accounting.live_clouds[CLOUD_NONE].packets == 0);
	/* Per region, and per provider and the addresses' country. */
	assert(accounting.live_cloud_regions[0].packets == 3 &&
	    accounting.live_cloud_regions[0].sources == 2 &&
	    accounting.live_cloud_regions[1].packets == 0);
	/* The fake country hook knows 192.0.2.0/24 only: these are "??". */
	slot = accounting_live_country_slot(&accounting, "??");
	assert(slot >= 0 &&
	    accounting.live_cloud_countries[CLOUD_AWS][slot].packets == 3 &&
	    accounting.live_cloud_countries[CLOUD_AWS][slot].sources == 2);
	assert(apply("203.0.113.200", PACKET_DATA, 4) == PACKET_DATA);
	assert(accounting.live_clouds[CLOUD_GOOGLE].packets == 1 &&
	    accounting.live_clouds[CLOUD_GOOGLE].requests == 0 &&
	    accounting.live_cloud_regions[1].sources == 1);
	/* Reqs/addr's requests are the last 24 hours', as its addresses. */
	day_ring_sums(&accounting.cloud_day[CLOUD_AWS],
	    accounting_day_hour(&accounting), day);
	assert(day[DAY_RING_REQUESTS] == 3);
	/* A day later the records expire; the packets stay counted. */
	now += SEEN_WINDOW;
	assert(apply("198.51.100.2", PACKET_DATA, 3) == PACKET_DATA);
	accounting_service_sources(&accounting);
	day_ring_sums(&accounting.cloud_day[CLOUD_AWS],
	    accounting_day_hour(&accounting), day);
	assert(day[DAY_RING_REQUESTS] == 0 &&
	    accounting.live_clouds[CLOUD_AWS].requests == 3);
	assert(accounting.live_clouds[CLOUD_AWS].sources == 0 &&
	    accounting.live_clouds[CLOUD_AWS].packets == 3 &&
	    accounting.live_cloud_regions[0].sources == 0 &&
	    accounting.live_cloud_countries[CLOUD_AWS][slot].sources == 0 &&
	    accounting.live_cloud_regions[1].sources == 0);
	accounting_dispose_sources(&accounting);
	accounting_reset(&accounting);
	assert(accounting.live_clouds[CLOUD_AWS].packets == 0 &&
	    accounting.live_cloud_regions[0].packets == 0);
	assert(accounting_set_cloud_regions(&accounting, 0, NULL, 0) == 0 &&
	    accounting.cloud_kinds == 0 && accounting.live_clouds == NULL);
	accounting.hooks.cloud = NULL;
}

/*
 * For these tests 192.0.2.0/25 is registered in Canada (country 1) and
 * 192.0.2.128/25 in the United States (2), where all of 192.0.2.0/24 is
 * located; 198.51.100.0/24 is registered in Canada but not located.
 */
static size_t
registry(void *c, const struct sockaddr *sa)
{
	const struct sockaddr_in *in = (const struct sockaddr_in *)sa;
	const unsigned char *b = (const unsigned char *)&in->sin_addr;

	(void)c;
	if (sa->sa_family != AF_INET)
		return 0;
	if (b[0] == 198 && b[1] == 51 && b[2] == 100)
		return 1;
	if (b[0] != 192 || b[1] != 0 || b[2] != 2)
		return 0;
	return b[3] < 128 ? 1 : 2;
}

/*
 * Registration beside location: counted when both are known, and by the
 * other registered country when they differ; reset clears it.
 */
static void
test_registry(void)
{
	static const char codes[2][3] = {"CA", "US"};
	int us;

	rollover_result = 0;
	accounting.hooks.registry = registry;
	accounting.mem_minute = (uint64_t)now / 60;
	assert(accounting_set_registry_countries(&accounting, codes, 2) == 0);
	assert(apply("192.0.2.10", PACKET_DATA, 3) == PACKET_DATA);
	assert(apply("192.0.2.11", PACKET_DATA, 3) == PACKET_DATA);
	assert(apply("192.0.2.200", PACKET_DATA, 3) == PACKET_DATA);
	assert(apply("198.51.100.1", PACKET_DATA, 3) == PACKET_DATA);
	assert(apply("203.0.113.1", PACKET_DATA, 3) == PACKET_DATA);
	/* Private: not looked up at all. */
	assert(apply("10.0.0.1", PACKET_DATA, 3) == PACKET_DATA);
	/* 203.0.113.1 is global and in no delegation here: unallocated. */
	assert(accounting.registry_checked == 5 &&
	    accounting.registry_unallocated == 1);
	/* Per network too: 192.0.2.0/24 is AS64500. */
	{
		struct live_asn *n = accounting_asn(&accounting, 64500);
		assert(n != NULL && n->registry_known == 3 &&
		    n->registry_elsewhere == 2);
	}
	us = accounting_live_country_slot(&accounting, "US");
	assert(us >= 0 && accounting.live_registry[us].known == 3 &&
	    accounting.live_registry[us].elsewhere == 2);
	assert(accounting.live_registry_pairs[(size_t)us * 2] == 2 &&
	    accounting.live_registry_pairs[(size_t)us * 2 + 1] == 0);
	/* Not located ("??"): not counted. */
	us = accounting_live_country_slot(&accounting, "??");
	assert(us >= 0 && accounting.live_registry[us].known == 0);
	accounting_dispose_sources(&accounting);
	accounting_reset(&accounting);
	us = accounting_live_country_slot(&accounting, "US");
	assert(us < 0 || (accounting.live_registry[us].known == 0 &&
			     accounting.live_registry_pairs[(size_t)us * 2] ==
				 0));
	assert(accounting.registry_checked == 0 &&
	    accounting.registry_unallocated == 0);
	assert(accounting_set_registry_countries(&accounting, NULL, 0) == 0);
	accounting.hooks.registry = NULL;
}

/*
 * Tracking off: kept addresses and every count built from them go, packets
 * are still counted and the kept-address check still adds up; on again
 * starts from nothing.
 */
static void
test_tracking_switch(void)
{
	uint64_t gaps[8], before[8], accounted, untracked;
	int rounds;

	rollover_result = 0;
	accounting.mem_minute = (uint64_t)now / 60;
	assert(apply("203.0.113.1", PACKET_DATA, 3) == PACKET_DATA);
	assert(apply("203.0.113.2", PACKET_DATA, 3) == PACKET_DATA);
	assert(
	    accounting.live_source_store.count == 2 && distinct_sources() == 2);
	accounting_set_tracking(&accounting, 0, now);
	assert(accounting.live_source_store.count == 0 &&
	    accounting.seen == NULL && distinct_sources() == 0 &&
	    accounting.live_phase4.population.only[4] == 0 &&
	    accounting.source_capacity.tracking_incomplete);
	accounted = accounting.packets_accounted;
	untracked = accounting.packets_untracked;
	/* An untracked packet leaves the kept-address check unchanged. */
	accounting_discrepancies(&accounting, before);
	assert(apply("203.0.113.3", PACKET_DATA, 3) == PACKET_DATA);
	assert(accounting.packets_accounted == accounted + 1 &&
	    accounting.packets_untracked == untracked + 1 &&
	    accounting.live_source_store.count == 0);
	accounting_discrepancies(&accounting, gaps);
	assert(gaps[5] == before[5]);
	/*
	 * Untracked addresses are estimated: .3 twice and .4 are two, once a
	 * round of the service has gone through every country.
	 */
	assert(apply("203.0.113.3", PACKET_DATA, 3) == PACKET_DATA);
	assert(apply("203.0.113.4", PACKET_DATA, 3) == PACKET_DATA);
	for (rounds = 0; rounds < NCOUNTRY / 16 + 1; rounds++)
		accounting_service_sources(&accounting);
	assert(accounting.estimate != NULL && accounting.estimate_total == 2 &&
	    distinct_sources() == 2);
	/* On again: exact counts from nothing, the estimates gone. */
	accounting_set_tracking(&accounting, 1, now);
	assert(accounting.estimate == NULL && distinct_sources() == 0);
	assert(apply("203.0.113.3", PACKET_DATA, 3) == PACKET_DATA);
	assert(
	    accounting.live_source_store.count == 1 && distinct_sources() == 1);
	accounting_dispose_sources(&accounting);
	accounting_reset(&accounting);
}

/* Every kept address's 24-hour record names it back. */
static int
links_intact(void)
{
	struct source_cursor cursor =
	    source_store_cursor(&accounting.live_source_store);
	struct live_source *src;

	while ((src = source_census_next(&cursor)) != NULL)
		if (src->seen != NULL && src->seen->live != src)
			return 0;
	return 1;
}

/*
 * Records due to expire while the 24-hour store's index migrates: the store
 * refuses each removal until the migration is done, and nothing may be
 * uncounted or unlinked before it is removed. 768 records is three
 * quarters of the first index, so a day later the next new address grows
 * it, and every record is due.
 */
static void
test_seen_expiry_while_migrating(void)
{
	char address[32];
	unsigned int i, n = 768, passes;
	uint64_t expired = accounting.seen_expired; /* a running total */

	accounting_dispose_sources(&accounting);
	accounting_reset(&accounting);
	rollover_result = 0;
	accounting.mem_minute = (uint64_t)now / 60;
	for (i = 0; i < n; i++) {
		snprintf(address, sizeof(address), "10.0.%u.%u", i / 256,
		    i % 256);
		assert(apply(address, PACKET_DATA, 3) == PACKET_DATA);
	}
	assert(distinct_sources() == n &&
	    seen_store_count(accounting.seen) == n);
	now += SEEN_WINDOW;
	assert(apply("10.1.0.1", PACKET_DATA, 3) == PACKET_DATA);
	for (passes = 0; passes < 1000 && seen_store_count(accounting.seen) > 1;
	    passes++) {
		accounting_service_sources(&accounting);
		assert(distinct_sources() == seen_store_count(accounting.seen));
		assert(links_intact());
	}
	assert(seen_store_count(accounting.seen) == 1 &&
	    distinct_sources() == 1 && accounting.seen_expired - expired == n);
	/* An address whose record expired is counted again when it returns. */
	assert(apply("10.0.0.1", PACKET_DATA, 3) == PACKET_DATA);
	assert(distinct_sources() == 2 && links_intact());
	accounting_dispose_sources(&accounting);
	accounting_reset(&accounting);
}

/*
 * Tracking on while it is on (ntpgeoctl tracking on, asked twice) changes
 * nothing: the distinct counts stay with their 24-hour records, and a day
 * later their expiry takes them back to zero, not below it.
 */
static void
test_tracking_on_again(void)
{
	uint64_t gaps[5];

	rollover_result = 0;
	accounting.mem_minute = (uint64_t)now / 60;
	assert(apply("203.0.113.21", PACKET_DATA, 3) == PACKET_DATA);
	assert(apply("203.0.113.22", PACKET_DATA, 3) == PACKET_DATA);
	accounting_set_tracking(&accounting, 1, now);
	assert(distinct_sources() == 2 &&
	    seen_store_count(accounting.seen) == 2 &&
	    accounting.live_source_store.count == 2 && links_intact());
	now += SEEN_WINDOW;
	assert(apply("203.0.113.23", PACKET_DATA, 3) == PACKET_DATA);
	accounting_service_sources(&accounting);
	assert(distinct_sources() == 1 &&
	    seen_store_count(accounting.seen) == 1);
	accounting_phase4_discrepancies(&accounting, gaps);
	assert(gaps[1] == 0);
	accounting_dispose_sources(&accounting);
	accounting_reset(&accounting);
}

/*
 * A network's five-minute activity counts its addresses, not their
 * packets: the Networks page labelled it "Packets 5m" until 3.85.0.
 */
static void
test_active_five_minutes(void)
{
	struct live_asn *as64500;
	int i;

	rollover_result = 0;
	accounting.mem_minute = (uint64_t)now / 60;
	for (i = 0; i < 100; i++)
		assert(apply("192.0.2.20", PACKET_DATA, 3) == PACKET_DATA);
	assert(apply("192.0.2.21", PACKET_DATA, 3) == PACKET_DATA);
	as64500 = accounting_asn(&accounting, 64500);
	assert(as64500 != NULL && as64500->packets == 101);
	assert(obs_bin_sum(as64500->activity, OBS_ASN_SLOTS, (uint64_t)now,
		   300) == 2);
	/* Still two a minute later, and none once five minutes pass. */
	now += 60;
	assert(apply("192.0.2.20", PACKET_DATA, 3) == PACKET_DATA);
	as64500 = accounting_asn(&accounting, 64500);
	assert(obs_bin_sum(as64500->activity, OBS_ASN_SLOTS, (uint64_t)now,
		   300) == 2);
	now += 300;
	assert(obs_bin_sum(as64500->activity, OBS_ASN_SLOTS, (uint64_t)now,
		   300) == 0);
	accounting_dispose_sources(&accounting);
	accounting_reset(&accounting);
}

/*
 * A network's packets count whether or not its address is kept: with
 * tracking off, and for an address the memory budget refuses. Before
 * 3.86.0 both left the network's Packets behind while Share's total grew.
 */
static void
test_network_untracked(void)
{
	struct live_asn *as64500;
	uint64_t accounted;

	rollover_result = 0;
	accounting.mem_minute = (uint64_t)now / 60;
	accounted = accounting.packets_accounted;
	assert(apply("192.0.2.30", PACKET_DATA, 3) == PACKET_DATA);
	accounting_set_tracking(&accounting, 0, now);
	assert(apply("192.0.2.30", PACKET_DATA, 3) == PACKET_DATA);
	assert(apply("192.0.2.31", PACKET_DATA, 4) == PACKET_DATA);
	as64500 = accounting_asn(&accounting, 64500);
	assert(as64500 != NULL && as64500->packets == 3 &&
	    as64500->versions.packets[4] == 3 &&
	    accounting.live_source_store.count == 0);
	accounting_set_tracking(&accounting, 1, now);
	/* A budget of one address, both new this minute: .33 is not kept. */
	accounting_set_source_budget(&accounting,
	    accounting_source_record_bytes());
	assert(apply("192.0.2.32", PACKET_DATA, 3) == PACKET_DATA);
	assert(apply("192.0.2.33", PACKET_DATA, 3) == PACKET_DATA);
	assert(!kept("192.0.2.33") && accounting.source_budget_refused != 0);
	as64500 = accounting_asn(&accounting, 64500);
	assert(as64500->packets == 5 &&
	    accounting.packets_accounted - accounted == 5);
	accounting_set_source_budget(&accounting, 0);
	accounting_dispose_sources(&accounting);
	accounting_reset(&accounting);
}

/*
 * Ten addresses, each sending one request an hour for 30 days: the ratios
 * stay at 24 requests per address, as the last day's are. Before 3.86.0
 * they divided every request since the start by the last day's addresses
 * and reached 720.
 */
static void
test_day_ratios(void)
{
	char address[32];
	struct obs_country countries[NCOUNTRY];
	struct phase4_stats copy;
	uint64_t day[DAY_RING_LANES];
	int hour, i, us;

	rollover_result = 0;
	accounting.mem_minute = (uint64_t)now / 60;
	for (hour = 0; hour < 30 * 24; hour++) {
		for (i = 0; i < 10; i++) {
			snprintf(address, sizeof(address), "192.0.2.%d",
			    40 + i);
			assert(apply(address, PACKET_DATA, 3) == PACKET_DATA);
		}
		accounting_service_sources(&accounting);
		now += 3600;
	}
	now -= 3600;
	us = accounting.live_country_index[accounting_country_key("US")];
	assert(us != 0);
	accounting_country_copy(&accounting, countries);
	assert(countries[us - 1].sources == 10 &&
	    countries[us - 1].requests_mode3 == 7200);
	assert(countries[us - 1].day[DAY_RING_REQUESTS] == 240 &&
	    countries[us - 1].day[4] == 240);
	day_ring_sums(accounting_asn(&accounting, 64500)->ring,
	    accounting_day_hour(&accounting), day);
	assert(day_ring_packets(day) == 240 &&
	    accounting_asn(&accounting, 64500)->sources == 10);
	accounting_phase4_copy(&accounting, &copy);
	assert(copy.day[4] == 240 && copy.population.distinct[4] == 10);
	/* A day without traffic empties the window. */
	now += SEEN_WINDOW;
	accounting_country_copy(&accounting, countries);
	assert(countries[us - 1].day[DAY_RING_REQUESTS] == 0);
	accounting_dispose_sources(&accounting);
	accounting_reset(&accounting);
	accounting_country_copy(&accounting, countries);
	assert(countries[us - 1].day[4] == 0);
}

/* The 24-hour store's allocator (seen_store.c built for this test). */
static int seen_fail;

void *seen_store_test_calloc(size_t, size_t);

void *
seen_store_test_calloc(size_t count, size_t size)
{
	if (seen_fail) {
		errno = ENOMEM;
		return NULL;
	}
	return calloc(count, size);
}

/*
 * An address whose 24-hour record cannot be made is in no distinct count,
 * and the failure shows; with memory back it is counted once. Until 3.90.0
 * it was counted again on each of its packets.
 */
static void
test_seen_alloc_failure(void)
{
	struct phase4_stats copy;
	uint64_t failures;
	int us, i;

	accounting_dispose_sources(&accounting);
	accounting_reset(&accounting);
	failures = accounting.source_tracking_alloc_failures;
	seen_fail = 1;
	for (i = 0; i < 3; i++)
		assert(apply("192.0.2.60", PACKET_DATA, 3) == PACKET_DATA);
	seen_fail = 0;
	us = accounting.live_country_index[accounting_country_key("US")];
	assert(us != 0 && accounting.live_country_stats[us - 1].sources == 0);
	assert(accounting.live_country_stats[us - 1].versions.sources[4] == 0);
	assert(accounting_asn(&accounting, 64500)->sources == 0);
	accounting_phase4_copy(&accounting, &copy);
	assert(copy.population.distinct[4] == 0 &&
	    copy.population.only[4] == 0);
	assert(accounting.source_tracking_alloc_failures == failures + 3 &&
	    accounting.source_capacity.tracking_incomplete);
	assert(apply("192.0.2.60", PACKET_DATA, 3) == PACKET_DATA);
	assert(accounting.live_country_stats[us - 1].sources == 1 &&
	    accounting.live_country_stats[us - 1].versions.sources[4] == 1);
	assert(accounting_asn(&accounting, 64500)->sources == 1);
	accounting_phase4_copy(&accounting, &copy);
	assert(copy.population.distinct[4] == 1 &&
	    copy.population.only[4] == 1 &&
	    seen_store_count(accounting.seen) == 1);
	accounting_dispose_sources(&accounting);
	accounting_reset(&accounting);
}

int
main(void)
{
	int us;
	accounting.mem_minute = (uint64_t)now / 60;

	/*
	 * A known client request: country, network, source, poll evidence,
	 * history.
	 */
	assert(apply("192.0.2.10", PACKET_DATA, 3) == PACKET_DATA);
	assert(
	    accounting.packets_accounted == 1 && accounting.packets_ipv4 == 1);
	us = accounting.live_country_index[accounting_country_key("US")];
	assert(us != 0 && accounting.live_mem[us - 1].total == 1);
	struct sockaddr_in sin = {.sin_family = AF_INET};
	assert(inet_pton(AF_INET, "192.0.2.10", &sin.sin_addr) == 1);
	struct live_source *src =
	    accounting_source_for(&accounting, (struct sockaddr *)&sin);
	assert(src != NULL && src->asn == 64500 && src->requests_mode3 == 1);
	assert(accounting_asn(&accounting, 64500) != NULL &&
	    accounting_asn(&accounting, 64500)->sources == 1);
	assert(poll_calls == 1 && history_calls == 1);
	assert(last_history_outcome == PACKET_DATA &&
	    last_history_asn == 64500 &&
	    strcmp(last_history_country, "US") == 0);

	/* Server replies (mode 4) are counted but are not poll evidence. */
	assert(apply("192.0.2.10", PACKET_DATA, 4) == PACKET_DATA &&
	    poll_calls == 1);
	/* Unknown country and network: counted as unknown, no ASN entry. */
	assert(apply("198.51.100.7", PACKET_DATA, 3) == PACKET_DATA);
	assert(accounting.packets_unknown == 1 && accounting.asn_unknown == 1);
	/* Non-data outcomes are attributed, never accounted as traffic. */
	assert(apply("192.0.2.11", PACKET_CONTROL, 6) == PACKET_CONTROL);
	assert(last_history_outcome == PACKET_CONTROL && history_calls == 4);
	assert_reconciled(0);

	/*
	 * With ASN data off, sources carry no network and nothing counts
	 * unknown.
	 */
	asn_enabled = 0;
	assert(apply("192.0.2.12", PACKET_DATA, 3) == PACKET_DATA);
	assert(accounting.asn_unknown == 1);
	asn_enabled = 1;

	/* Without capture open, packets count but sources are not tracked. */
	tracking = 0;
	assert(apply("192.0.2.13", PACKET_DATA, 3) == PACKET_DATA);
	sin.sin_addr.s_addr = htonl(0xc000020d);
	assert(accounting_source_for(&accounting, (struct sockaddr *)&sin) ==
	    NULL);
	tracking = 1;

	/*
	 * A new minute: history owns it (1), the flush succeeds (0) or fails
	 * (-1).
	 */
	uint64_t minute;
	now += 60;
	rollover_result = 1;
	assert(apply("192.0.2.10", PACKET_DATA, 3) == PACKET_DATA &&
	    rollover_calls == 1);
	minute = accounting.mem_minute;
	assert(minute == (uint64_t)(now - 60) / 60 &&
	    accounting.rollover_count == 0);
	rollover_result = 0;
	assert(apply("192.0.2.10", PACKET_DATA, 3) == PACKET_DATA &&
	    rollover_calls == 2);
	assert(accounting.mem_minute == (uint64_t)now / 60 &&
	    accounting.rollover_count == 1);
	uint64_t failed = accounting.packets_accounting_failed;
	now += 60;
	rollover_result = -1;
	assert(apply("192.0.2.10", PACKET_DATA, 3) == PACKET_DATA &&
	    rollover_calls == 3);
	assert(accounting.packets_accounting_failed == failed + 1 &&
	    accounting.rollover_events == 2);
	assert_reconciled(1);

	/*
	 * Phase 4 copy agrees with the counters; reset and dispose leave it
	 * empty.
	 */
	struct phase4_stats copy;
	accounting_phase4_copy(&accounting, &copy);
	assert(copy.data == accounting.packet_counts.data &&
	    copy.accounted == accounting.packets_accounted);
	accounting_dispose_sources(&accounting);
	accounting_reset(&accounting);
	assert(accounting.live_source_store.count == 0 &&
	    accounting.live_asn_count == 0);
	test_budget();
	test_seen_window();
	test_tracking_switch();
	test_clouds();
	test_registry();
	test_seen_expiry_while_migrating();
	test_tracking_on_again();
	test_active_five_minutes();
	test_network_untracked();
	test_day_ratios();
	test_seen_alloc_failure();
	puts("accounting module tests passed: hooks, attribution, tracking, "
	     "rollover, reconciliation, memory budget, a 24-hour record short "
	     "of memory");
	return 0;
}
