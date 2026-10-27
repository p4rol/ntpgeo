#include <sys/mman.h>
#include <sys/resource.h>

#include <assert.h>
#include <stdatomic.h>
#include <time.h>
#ifdef __OpenBSD__
#include <sys/sysctl.h>

#include <uvm/uvmexp.h>
#endif

int replay_clock(clockid_t, struct timespec *);
time_t replay_time(time_t *);
int replay_unmap(void *, size_t);
static double cpu_seconds(const struct timeval *);

/*
 * Offline whitebox replay. Only dead pcap, synthetic GeoIP/ASN ranges, and an
 * optional freshly created temporary SQLite database are used. BENCH_BASELINE
 * builds this same traffic generator against the committed pre-phase source.
 */
#define SOURCE_STORE_MUNMAP replay_unmap
#include "../coordinator.h"
#include "coordinator_fixture.h"

/* geoip.o is linked, not included: these replace its MaxMind calls (--wrap). */
MMDB_lookup_result_s __wrap_MMDB_lookup_sockaddr(const MMDB_s *,
    const struct sockaddr *, int *);
int __wrap_MMDB_get_value(MMDB_entry_s *, MMDB_entry_data_s *, ...);

#define GROUPS 32
#define COUNTRIES 8
#define NS_SECOND 1000000000ULL
#define U64(value) ((unsigned long long)(value))

static const char *const country_codes[COUNTRIES] = {"US", "GB", "JP", "AU",
    "CA", "DE", "FR", "BR"};
static atomic_uint_fast64_t replay_mono = 1000000000000ULL;
static atomic_uint_fast64_t replay_real = 1700000000000000000ULL;
static atomic_int clock_runs;
static uint64_t clock_anchor;
static const char *lookup_code;
static uint32_t stub_drops;
static int measure_unmaps;
static uint64_t unmap_calls, unmap_ns, unmap_max_ns;
static size_t unmap_max_bytes;

static uint64_t
wall_ns(void)
{
	struct timespec ts;
	assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
	return (uint64_t)ts.tv_sec * NS_SECOND + (uint64_t)ts.tv_nsec;
}

int
replay_unmap(void *address, size_t bytes)
{
	uint64_t began = measure_unmaps ? wall_ns() : 0;
	int rc = munmap(address, bytes);
	if (measure_unmaps) {
		uint64_t elapsed = wall_ns() - began;
		unmap_calls++;
		unmap_ns += elapsed;
		if (elapsed > unmap_max_ns)
			unmap_max_ns = elapsed;
		if (bytes > unmap_max_bytes)
			unmap_max_bytes = bytes;
	}
	return rc;
}

int
replay_clock(clockid_t clock, struct timespec *ts)
{
	uint64_t ns =
	    atomic_load(clock == CLOCK_REALTIME ? &replay_real : &replay_mono);
	if (atomic_load(&clock_runs))
		ns += wall_ns() - clock_anchor;
	ts->tv_sec = (time_t)(ns / NS_SECOND);
	ts->tv_nsec = (long)(ns % NS_SECOND);
	return 0;
}

time_t
replay_time(time_t *out)
{
	struct timespec ts;
	replay_clock(CLOCK_REALTIME, &ts);
	if (out != NULL)
		*out = ts.tv_sec;
	return ts.tv_sec;
}

int
replay_pcap_stats(pcap_t *handle, struct pcap_stat *stats)
{
	assert(handle == capture_state.io.handle);
	memset(stats, 0, sizeof(*stats));
	stats->ps_drop = stub_drops;
	/*
	 * Deliberately no ps_recv: replay callbacks are not measured BPF
	 * receive.
	 */
	return 0;
}

MMDB_lookup_result_s
__wrap_MMDB_lookup_sockaddr(const MMDB_s *database, const struct sockaddr *sa,
    int *error)
{
	MMDB_lookup_result_s result = {0};
	unsigned int group;
	assert(database == &geoip.mmdb);
	if (sa->sa_family == AF_INET)
		group =
		    (ntohl(((const struct sockaddr_in *)sa)->sin_addr.s_addr) >>
			19) &
		    31U;
	else {
		assert(sa->sa_family == AF_INET6);
		group = ((const struct sockaddr_in6 *)sa)->sin6_addr.s6_addr[4];
	}
	lookup_code = country_codes[group % COUNTRIES];
	*error = MMDB_SUCCESS;
	result.found_entry = 1;
	return result;
}

int
__wrap_MMDB_get_value(MMDB_entry_s *entry, MMDB_entry_data_s *data, ...)
{
	(void)entry;
	memset(data, 0, sizeof(*data));
	data->has_data = 1;
	data->type = MMDB_DATA_TYPE_UTF8_STRING;
	data->utf8_string = lookup_code;
	data->data_size = 2;
	return MMDB_SUCCESS;
}

struct reference_source {
	uint64_t packets, requests, first_tick, last_tick, intervals;
	double previous, interval_sum, first_client, first_packet, last_packet;
	uint64_t hist[3];
	double sums[3];
	unsigned int versions;
	int same_second;
};

struct reference {
	struct reference_source *sources;
	size_t capacity;
	uint64_t seen, data, control, private, invalid, truncated, ignored,
	    rejected, pre_truncated;
	uint64_t requests, population, clients, ipv4, ipv6, intervals,
	    same_second;
	uint64_t hist[11], versions[5], modes[8], strata[17];
	uint64_t country_packets[COUNTRIES], country_sources[COUNTRIES];
	uint64_t country_requests[COUNTRIES], country_outcomes[COUNTRIES][5];
	uint64_t asn_packets[GROUPS], asn_sources[GROUPS],
	    asn_outcomes[GROUPS][5];
	uint64_t second_ticks[64], second_data[64], second_requests[64];
	double interval_sum;
};

struct bench_options {
	size_t population;
	uint64_t packets;
	unsigned int rate, seconds, poll_every, sqlite_cache_kib;
	int sqlite, basic, large, self_test, all_callbacks;
};

struct fixture {
	u_char bytes[128];
	struct pcap_pkthdr header;
	unsigned int version, mode, stratum;
	int family, outcome;
};

static int
source_family(size_t id)
{
	return (id / GROUPS) % 8 == 7 ? AF_INET6 : AF_INET;
}

static void
source_address(size_t id, struct in_addr *v4, struct in6_addr *v6)
{
	uint32_t tail = htonl((uint32_t)(id / GROUPS));
	v4->s_addr = htonl(0x0a000000U + ((uint32_t)(id % GROUPS) << 19) +
	    (uint32_t)(id / GROUPS));
	memset(v6, 0, sizeof(*v6));
	v6->s6_addr[0] = 0x20;
	v6->s6_addr[1] = 1;
	v6->s6_addr[2] = 0x0d;
	v6->s6_addr[3] = 0xb8;
	v6->s6_addr[4] = (unsigned char)(id % GROUPS);
	memcpy(v6->s6_addr + 12, &tail, sizeof(tail));
}

static void
put16(u_char *at, size_t value)
{
	at[0] = (u_char)(value >> 8);
	at[1] = (u_char)value;
}

/*
 * Expected outcomes are selected by the generator, not by the real parser.
 * Codes 0..8 test invalid VN/mode/stratum, NTP capture truncation, control,
 * private, ignored destination, pre-NTP truncation, and malformed IPv4/IPv6.
 */
static struct fixture
make_fixture(size_t id, uint64_t ordinal, int mixed, uint64_t real_ns)
{
	struct fixture f = {0};
	struct in_addr v4;
	struct in6_addr v6;
	size_t udp, payload = 48;
	unsigned int kind = mixed ? (unsigned int)(ordinal % 100) : 99;
	f.family = source_family(id);
	f.version = 1U + (unsigned int)(ordinal % 4);
	f.mode = kind == 9 ? 4U : 3U;
	f.stratum = (unsigned int)(ordinal % 17);
	f.outcome = 0;
	if (kind <= 2) {
		f.outcome = 3;
		if (!kind)
			f.version = 0;
		else if (kind == 1)
			f.mode = 0;
		else
			f.stratum = 17;
	}
	if (kind == 3)
		f.outcome = 4;
	if (kind == 4) {
		f.outcome = 1;
		f.mode = 6;
		payload = 12;
	}
	if (kind == 5) {
		f.outcome = 2;
		f.mode = 7;
		payload = 8;
	}
	if (kind == 6)
		f.outcome = 5;
	if (kind == 7)
		f.outcome = 7;
	if (kind == 8)
		f.outcome = 6;
	source_address(id, &v4, &v6);
	if (f.family == AF_INET) {
		struct ip ip = {0};
		ip.ip_v = 4;
		ip.ip_hl = 5;
		ip.ip_len = htons((uint16_t)(28 + payload));
		ip.ip_p = IPPROTO_UDP;
		ip.ip_src = v4;
		memcpy(f.bytes + 14, &ip, sizeof(ip));
		put16(f.bytes + 12, ETHERTYPE_IP);
		udp = 34;
	} else {
		struct ip6_hdr ip6 = {0};
		ip6.ip6_vfc = 0x60;
		ip6.ip6_plen = htons((uint16_t)(8 + payload));
		ip6.ip6_nxt = IPPROTO_UDP;
		ip6.ip6_src = v6;
		memcpy(f.bytes + 14, &ip6, sizeof(ip6));
		put16(f.bytes + 12, ETHERTYPE_IPV6);
		udp = 54;
	}
	put16(f.bytes + udp, 40000);
	put16(f.bytes + udp + 2, kind == 6 ? 124 : 123);
	put16(f.bytes + udp + 4, 8 + payload);
	f.bytes[udp + 8] = (u_char)((f.version << 3) | f.mode);
	f.bytes[udp + 9] = (u_char)f.stratum;
	f.header.len = f.header.caplen = (bpf_u_int32)(udp + 8 + payload);
	if (kind == 3)
		f.header.caplen = (bpf_u_int32)(udp + 8 + 20);
	if (kind == 7)
		f.header.caplen = (bpf_u_int32)(udp + 4);
	if (kind == 8)
		f.header.len = f.header.caplen = 24;
	f.header.ts.tv_sec = (bpf_u_int32)(real_ns / NS_SECOND);
	f.header.ts.tv_usec = (bpf_u_int32)((real_ns % NS_SECOND) / 1000);
	return f;
}

static void
reference_add(struct reference *ref, size_t id, const struct fixture *f,
    uint64_t mono)
{
	struct reference_source *src;
	unsigned int group = (unsigned int)(id % GROUPS),
		     country = group % COUNTRIES;
	ref->seen++;
	if (f->outcome < 5) {
		ref->country_outcomes[country][f->outcome]++;
		ref->asn_outcomes[group][f->outcome]++;
	}
	switch (f->outcome) {
	case 1:
		ref->control++;
		break;
	case 2:
		ref->private ++;
		break;
	case 3:
		ref->invalid++;
		break;
	case 4:
		ref->truncated++;
		break;
	case 5:
		ref->ignored++;
		break;
	case 6:
		ref->rejected++;
		break;
	case 7:
		ref->pre_truncated++;
		break;
	default:
		ref->data++;
		break;
	}
	if (f->outcome <= 2) {
		ref->versions[f->version]++;
		ref->modes[f->mode]++;
	}
	if (f->outcome != 0)
		return;
	assert(id < ref->capacity);
	src = &ref->sources[id];
	uint64_t tick = mono / NS_SECOND;
	ref->second_ticks[tick % 64] = tick;
	ref->second_data[tick % 64]++;
	double timestamp = (double)f->header.ts.tv_sec +
	    (double)f->header.ts.tv_usec / 1000000.0;
	if (!src->packets) {
		ref->population++;
		ref->country_sources[country]++;
		ref->asn_sources[group]++;
		src->first_tick = tick;
		src->first_packet = timestamp;
	}
	src->packets++;
	src->last_tick = tick;
	src->last_packet = timestamp;
	src->versions |= 1U << (f->version - 1);
	ref->strata[f->stratum]++;
	ref->country_packets[country]++;
	ref->asn_packets[group]++;
	if (f->family == AF_INET)
		ref->ipv4++;
	else
		ref->ipv6++;
	if (f->mode != 3)
		return;
	ref->requests++;
	ref->country_requests[country]++;
	ref->second_requests[tick % 64]++;
	if (!src->requests) {
		ref->clients++;
		src->first_client = timestamp;
	} else {
		double interval = timestamp - src->previous;
		assert(interval >= 0 && interval <= 86400);
		/* Independent, explicit bin bounds rather than poll_bin(). */
		static const double upper[] = {8, 16, 32, 64, 128, 256, 512,
		    1024, 2048, 3600};
		int bin = 0;
		while (bin < 10 && interval >= upper[bin])
			bin++;
		/* Generated intervals fit the first three bins. */
		assert(bin < 3);
		ref->hist[bin]++;
		src->hist[bin]++;
		src->sums[bin] += interval;
		ref->intervals++;
		src->intervals++;
		ref->interval_sum += interval;
		src->interval_sum += interval;
		if (interval < 1) {
			ref->same_second++;
			src->same_second = 1;
		}
	}
	src->requests++;
	src->previous = timestamp;
}

static void
init_ranges(void)
{
	unsigned int family;
	unsigned int group;
	asn_table.count = GROUPS * 2;
	asn_table.ranges = calloc(asn_table.count, sizeof(*asn_table.ranges));
	assert(asn_table.ranges != NULL);
	strlcpy(options.asn_mode, "offline-replay", sizeof(options.asn_mode));
	for (family = 0; family < 2; family++)
		for (group = 0; group < GROUPS; group++) {
			struct asn_range *range =
			    &asn_table.ranges[family * GROUPS + group];
			range->family = family ? AF_INET6 : AF_INET;
			range->asn = 64512 + group;
			strlcpy(range->country,
			    country_codes[group % COUNTRIES],
			    sizeof(range->country));
			snprintf(range->org, sizeof(range->org),
			    "Offline ASN %u", group);
			if (!family) {
				uint32_t start =
					     htonl(0x0a000000U + (group << 19)),
					 end = htonl(0x0a000000U +
					     (group << 19) + 0x7ffffU);
				memcpy(range->start, &start, 4);
				memcpy(range->end, &end, 4);
			} else {
				struct in_addr v4;
				struct in6_addr v6;
				source_address(group, &v4, &v6);
				memcpy(range->start, &v6, 16);
				memcpy(range->end, &v6, 16);
				memset(range->end + 5, 255, 11);
			}
		}
}

#ifndef BENCH_BASELINE
static int
request_bucket(uint64_t n)
{
	return n <= 1  ? 0 :
	    n <= 5     ? 1 :
	    n <= 20    ? 2 :
	    n <= 100   ? 3 :
	    n <= 1000  ? 4 :
	    n <= 10000 ? 5 :
			 6;
}

static size_t
source_id(const struct live_source *src)
{
	uint32_t address;
	if (src->family == AF_INET) {
		address = ntohl(src->addr4.s_addr);
		return (size_t)(address & 0x7ffffU) * GROUPS +
		    ((address >> 19) & 31U);
	}
	memcpy(&address, src->addr6.s6_addr + 12, sizeof(address));
	return (size_t)ntohl(address) * GROUPS + src->addr6.s6_addr[4];
}

static void
reconcile(const struct reference *ref, int history)
{
	uint64_t gaps[8], extra[5], buckets[7] = {0}, requests[7] = {0},
				    packets[7] = {0};
	uint64_t lifetime[9] = {0}, total = 0, intervals = 0,
		 client_sources = 0;
	uint64_t cohort_requests[POLL_COHORTS] = {0},
		 cohort_intervals[POLL_COHORTS] = {0};
	uint64_t oracle_votes[11] = {0}, oracle_common[9] = {0}, oracle_low = 0,
		 oracle_requests = 0, oracle_intervals = 0;
	assert(accounting.packet_counts.seen == ref->seen &&
	    accounting.packets_accounted == ref->data &&
	    accounting.packet_counts.data == ref->data);
	assert(accounting.packet_counts.control == ref->control &&
	    accounting.packet_counts.private_msgs == ref->private &&
	    accounting.packet_counts.invalid == ref->invalid);
	assert(accounting.packet_counts.truncated == ref->truncated &&
	    accounting.packet_counts.ignored == ref->ignored &&
	    accounting.packet_counts.rejected == ref->rejected);
	assert(
	    accounting.packet_counts.capture_truncated == ref->pre_truncated &&
	    accounting.packet_counts.requests == ref->requests);
	assert(accounting.packets_ipv4 == ref->ipv4 &&
	    accounting.packets_ipv6 == ref->ipv6 &&
	    accounting.live_source_store.count == ref->population);
	assert(polls.live_polling.observations == ref->requests &&
	    polls.live_polling.client_sources == ref->clients);
	assert(polls.live_polling.first == ref->clients &&
	    polls.live_polling.same_second == ref->same_second);
	assert(polls.live_polling.reversed == 0 &&
	    polls.live_polling.late == 0 && polls.live_polling.gap == 0 &&
	    polls.live_polling.overlong == 0);
	assert(polls.live_interval_count == ref->intervals);
	assert(accounting.live_observation.rates[0].total == ref->requests &&
	    accounting.live_observation.rates[1].total == ref->data);
	assert(polls.live_interval_sum >= ref->interval_sum - 0.001 &&
	    polls.live_interval_sum <= ref->interval_sum + 0.001);
	assert(memcmp(polls.live_interval_hist, ref->hist, sizeof(ref->hist)) ==
	    0);
	assert(memcmp(accounting.packet_counts.versions, ref->versions,
		   sizeof(ref->versions)) == 0);
	assert(memcmp(accounting.packet_counts.modes, ref->modes,
		   sizeof(ref->modes)) == 0);
	assert(memcmp(accounting.packet_counts.strata, ref->strata,
		   sizeof(ref->strata)) == 0);
	accounting_discrepancies(&accounting, gaps);
	accounting_phase4_discrepancies(&accounting, extra);
	for (int i = 0; i < 8; i++)
		assert(gaps[i] == 0);
	for (int i = 0; i < 5; i++)
		assert(extra[i] == 0);
#ifdef SOURCE_STORE_H
	struct source_cursor cursor =
	    source_store_cursor(&accounting.live_source_store);
	const struct live_source *src;
	while ((src = source_census_next(&cursor)) != NULL) {
		assert(src->used);
#else
	for (size_t i = 0; i < accounting.live_source_store.capacity; i++)
		if (live_sources[i].used) {
			const struct live_source *src = &live_sources[i];
#endif
		size_t id = source_id(src);
		assert(id < ref->capacity);
		const struct reference_source *expected = &ref->sources[id];
		assert(src->packets == expected->packets &&
		    src->requests_mode3 == expected->requests);
		assert(src->version_mask == expected->versions &&
		    src->poll.count == expected->intervals);
		for (int b = 0; b < 11; b++) {
			assert(src->poll.hist[b] ==
			    (b < 3 ? expected->hist[b] : 0));
			assert(src->interval_hist[b] ==
			    (b < 3 ? expected->hist[b] : 0));
		}
		assert(src->first_tick == expected->first_tick &&
		    src->last_tick == expected->last_tick);
		assert(src->minute_packets == expected->packets &&
		    src->interval_count == expected->intervals);
		assert(src->minute_first_seen == expected->first_packet &&
		    src->minute_last_seen == expected->last_packet);
#ifdef HISTORY_SOURCE_FORMAT
		if (history)
			assert(
			    src->minute_client_requests == expected->requests &&
			    src->minute_version_mask == expected->versions);
#endif
		total += src->packets;
		intervals += src->poll.count;
		if (expected->requests) {
			int bucket = request_bucket(expected->requests);
			buckets[bucket]++;
			requests[bucket] += expected->requests;
			packets[bucket] += expected->packets;
			client_sources++;
		}
		static const uint64_t lower[] = {0, 60, 300, 900, 1800, 3600,
		    21600, 43200, 86401};
		int bucket = 8;
		while (bucket &&
		    expected->last_tick - expected->first_tick < lower[bucket])
			bucket--;
		lifetime[bucket]++;
#ifdef SOURCE_STORE_H
		if (src->top_heap_index != SIZE_MAX) {
			assert(src->top_heap_index <
				accounting.live_top_heap_count &&
			    accounting.live_top_heap[src->top_heap_index] ==
				src);
		} else {
			const struct live_source *worst =
			    accounting.live_top_heap[0];
			assert(accounting.live_top_heap_count ==
			    LIVE_SOURCE_CACHE_MAX);
			assert(expected->packets < worst->packets ||
			    (expected->packets == worst->packets &&
				strcmp(src->text, worst->text) >= 0));
		}
#endif
		for (int c = 0; c < POLL_COHORTS; c++)
			if (src->poll.vote_mask & (1U << c)) {
				cohort_requests[c] += src->poll.vote_requests;
				cohort_intervals[c] += src->poll.vote_intervals;
			}
		if (expected->requests >= 5 && expected->intervals >= 4) {
			uint64_t rank = (expected->intervals - 1) / 2;
			int b = 0;
			while (b < 2 && rank >= expected->hist[b])
				rank -= expected->hist[b++];
			double mean =
			    expected->sums[b] / (double)expected->hist[b];
			int common = 8;
			static const unsigned int nominal[] = {16, 32, 64, 128,
			    256, 512, 1024, 2048};
			for (int n = 0; n < 8; n++)
				if (mean >= 0.9 * nominal[n] &&
				    mean <= 1.1 * nominal[n]) {
					common = n;
					break;
				}
			oracle_votes[b]++;
			oracle_common[common]++;
			oracle_low += (uint64_t)expected->same_second;
			oracle_requests += expected->requests;
			oracle_intervals += expected->intervals;
			if (!polls.live_polling.pending)
				assert(src->poll.vote_mask == 1 &&
				    src->poll.vote_bin == b &&
				    src->poll.vote_common ==
					(common == 8 ? -1 : common));
		} else if (!polls.live_polling.pending)
			assert(src->poll.vote_mask == 0);
	}
	assert(total == ref->data && intervals == ref->intervals &&
	    client_sources == ref->clients);
#ifdef SOURCE_STORE_H
	assert(accounting.live_top_heap_count ==
	    (ref->population < LIVE_SOURCE_CACHE_MAX ? ref->population :
						       LIVE_SOURCE_CACHE_MAX));
	for (size_t i = 0; i < accounting.live_top_heap_count; i++) {
		const struct live_source *heap_src =
		    accounting.live_top_heap[i];
		assert(heap_src != NULL && heap_src->top_heap_index == i);
		size_t id = source_id(heap_src);
		assert(id < ref->capacity &&
		    heap_src->packets == ref->sources[id].packets);
		struct in_addr v4;
		struct in6_addr v6;
		source_address(id, &v4, &v6);
		const void *address = heap_src->family == AF_INET ?
		    (const void *)&v4 :
		    (const void *)&v6;
		size_t bytes =
		    heap_src->family == AF_INET ? sizeof(v4) : sizeof(v6);
		assert(accounting_find_source(&accounting, heap_src->family,
			   address, bytes) == heap_src);
		if (i) {
			const struct live_source *parent =
			    accounting.live_top_heap[(i - 1) / 2];
			assert(parent->packets < heap_src->packets ||
			    (parent->packets == heap_src->packets &&
				strcmp(parent->text, heap_src->text) >= 0));
		}
	}
#endif
	assert(memcmp(buckets, accounting.live_request_buckets,
		   sizeof(buckets)) == 0);
	assert(memcmp(requests, accounting.live_bucket_requests,
		   sizeof(requests)) == 0);
	assert(memcmp(packets, accounting.live_bucket_packets,
		   sizeof(packets)) == 0);
	assert(
	    memcmp(lifetime, accounting.live_lifetime, sizeof(lifetime)) == 0);
	assert(memcmp(cohort_requests, polls.live_polling.requests,
		   sizeof(cohort_requests)) == 0);
	assert(memcmp(cohort_intervals, polls.live_polling.intervals,
		   sizeof(cohort_intervals)) == 0);
	if (!polls.live_polling.pending) {
		assert(polls.live_polling.analyzed_sources == ref->clients);
		assert(memcmp(oracle_votes, polls.live_polling.votes[0],
			   sizeof(oracle_votes)) == 0);
		assert(memcmp(oracle_common, polls.live_polling.common[0],
			   sizeof(oracle_common)) == 0);
		assert(polls.live_polling.low_confidence[0] == oracle_low &&
		    polls.live_polling.requests[0] == oracle_requests &&
		    polls.live_polling.intervals[0] == oracle_intervals);
		for (int c = 1; c < POLL_COHORTS; c++)
			assert(polls.live_polling.requests[c] == 0 &&
			    polls.live_polling.intervals[c] == 0);
	}
	for (int c = 0; c < COUNTRIES; c++) {
		int slot =
		    accounting_live_country_slot(&accounting, country_codes[c]);
		assert(slot >= 0);
		assert(
		    accounting.live_mem[slot].total == ref->country_packets[c]);
		assert(accounting.live_country_stats[slot].sources ==
		    ref->country_sources[c]);
		assert(accounting.live_country_stats[slot].requests_mode3 ==
		    ref->country_requests[c]);
		assert(memcmp(accounting.live_country_stats[slot]
				  .validation.outcomes,
			   ref->country_outcomes[c],
			   sizeof(ref->country_outcomes[c])) == 0);
	}
	for (unsigned int a = 0; a < GROUPS; a++) {
		struct live_asn *asn = accounting_asn(&accounting, 64512 + a);
		assert(asn != NULL);
		assert(asn->sources == ref->asn_sources[a] &&
		    asn->packets == ref->asn_packets[a]);
		assert(memcmp(asn->validation.outcomes, ref->asn_outcomes[a],
			   sizeof(ref->asn_outcomes[a])) == 0);
	}
	if (history) {
		assert(history_session.session_history.delta.requests ==
			ref->requests &&
		    history_session.session_history.delta.outcomes[0] ==
			ref->data);
		assert(history_session.session_history.delta.outcomes[1] ==
			ref->control &&
		    history_session.session_history.delta.outcomes[2] ==
			ref->private);
		assert(history_session.session_history.delta.outcomes[3] ==
			ref->invalid &&
		    history_session.session_history.delta.outcomes[4] ==
			ref->truncated);
		assert(memcmp(history_session.session_history.delta.versions,
			   ref->versions, sizeof(ref->versions)) == 0);
		assert(memcmp(history_session.session_history.delta.modes,
			   ref->modes, sizeof(ref->modes)) == 0);
	}
	assert(accounting.packets_accounting_failed == 0 &&
	    accounting.source_tracking_alloc_failures == 0 &&
	    accounting.asn_tracking_alloc_failures == 0);
}

static void
take_snapshot(const struct reference *ref, const char *label, int drained)
{
	uint64_t began = wall_ns();
	clock_anchor = began;
	atomic_store(&clock_runs, 1);
	workers_stop = 0;
	assert(
	    pthread_create(&analysis_thread, NULL, analysis_once, NULL) == 0);
	for (;;) {
		ts_mutex_lock(&analysis_state.analysis_lock);
		const struct analysis_result *r =
		    analysis_state.published_analysis;
		if (r != NULL) {
			assert(r->requests == ref->data &&
			    r->mode3_requests == ref->requests &&
			    r->source_total == ref->population);
			assert(r->rates[0].total == ref->requests &&
			    r->rates[1].total == ref->data);
			uint64_t asof_tick = r->asof_ns / NS_SECOND,
				 current_requests = 0, current_data = 0;
			for (int s = 0; s < 64; s++)
				if (ref->second_ticks[s] + 1 == asof_tick) {
					current_requests +=
					    ref->second_requests[s];
					current_data += ref->second_data[s];
				}
			assert(r->rates[0].current_count == current_requests &&
			    r->rates[1].current_count == current_data);
			for (int w = 0; w < OBS_WINDOWS; w++) {
				assert(
				    r->active_windows[w] == ref->population &&
				    r->new_windows[w] == ref->population);
				assert(r->departed_windows[w] == 0);
			}
			static const unsigned int widths[] = {60, 300, 900};
			for (int w = 0; w < 3; w++) {
				uint64_t data = 0, requests = 0,
					 asof = r->asof_ns / NS_SECOND;
				for (int s = 0; s < 64; s++)
					if (ref->second_ticks[s] < asof &&
					    asof - ref->second_ticks[s] <=
						widths[w]) {
						data += ref->second_data[s];
						requests +=
						    ref->second_requests[s];
					}
				assert(r->rates[0].counts[w] == requests &&
				    r->rates[1].counts[w] == data);
			}
			assert(r->intervals == ref->intervals &&
			    memcmp(r->hist, ref->hist, sizeof(ref->hist)) == 0);
			assert(r->source_count <= LIVE_SOURCE_CACHE_MAX &&
			    r->asn_count == GROUPS);
			assert(r->phase4.data == ref->data &&
			    r->phase4.invalid == ref->invalid);
			assert(memcmp(r->request_buckets,
				   accounting.live_request_buckets,
				   sizeof(r->request_buckets)) == 0);
			assert(memcmp(r->bucket_requests,
				   accounting.live_bucket_requests,
				   sizeof(r->bucket_requests)) == 0);
			assert(memcmp(r->bucket_packets,
				   accounting.live_bucket_packets,
				   sizeof(r->bucket_packets)) == 0);
			for (int c = 0; c < COUNTRIES; c++) {
				int slot =
				    accounting_live_country_slot(&accounting,
					country_codes[c]);
				assert(slot >= 0);
				assert(r->countries[slot].total ==
				    ref->country_packets[c]);
				assert(r->country_stats[slot].sources ==
				    ref->country_sources[c]);
				assert(r->country_stats[slot].requests_mode3 ==
				    ref->country_requests[c]);
			}
			for (size_t a = 0; a < r->asn_count; a++) {
				assert(r->asns[a].asn >= 64512 &&
				    r->asns[a].asn < 64512 + GROUPS);
				unsigned int group = r->asns[a].asn - 64512;
				assert(r->asns[a].sources ==
					ref->asn_sources[group] &&
				    r->asns[a].packets ==
					ref->asn_packets[group]);
			}
			for (size_t s = 0; s < r->source_count; s++) {
				size_t id = source_id(&r->sources[s]);
				assert(id < ref->capacity);
				assert(r->sources[s].packets ==
					ref->sources[id].packets &&
				    r->sources[s].requests_mode3 ==
					ref->sources[id].requests);
			}
			if (drained)
				assert(r->polling.pending == 0 &&
				    !r->polling.rescan);
			struct association_result model =
			    association_evaluate(&r->polling, r->start_ns,
				r->asof_ns, r->asof_ns, 0);
			assert(model.status ==
			    (r->polling.pending || r->polling.rescan ?
				    ASSOCIATION_PARTIAL :
				    ASSOCIATION_TOO_YOUNG));
			printf("snapshot=%s latency_ms=%.3f processing_ms=%.3f "
			       "copied_sources=%zu source_total=%llu "
			       "top_bounded=%d polling_partial=%d pending=%llu "
			       "model=%s\n",
			    label, (double)(wall_ns() - began) / 1000000.0,
			    r->duration_ms, r->source_count,
			    U64(r->source_total),
			    r->source_count < r->source_total,
			    r->polling.pending != 0 || r->polling.rescan,
			    U64(r->polling.pending),
			    association_reasons[model.status]);
			ts_mutex_unlock(&analysis_state.analysis_lock);
			break;
		}
		ts_mutex_unlock(&analysis_state.analysis_lock);
		assert(wall_ns() - began < 10 * NS_SECOND);
		struct timespec pause = {0, 1000000};
		nanosleep(&pause, NULL);
	}
	workers_stop = 1;
	assert(pthread_join(analysis_thread, NULL) == 0);
	atomic_store(&clock_runs, 0);
	ts_mutex_lock(&analysis_state.analysis_lock);
	analysis_result_free(analysis_state.published_analysis);
	analysis_state.published_analysis = NULL;
	ts_mutex_unlock(&analysis_state.analysis_lock);
}

static uint64_t
scalar(const char *sql)
{
	sqlite3_stmt *st = NULL;
	assert(sqlite3_prepare_v2(history_session.database_state.handle, sql,
		   -1, &st, NULL) == SQLITE_OK);
	assert(sqlite3_step(st) == SQLITE_ROW);
	uint64_t n = (uint64_t)sqlite3_column_int64(st, 0);
	sqlite3_finalize(st);
	return n;
}

static void
commit_snapshot(const struct reference *ref, unsigned int cache_kib)
{
	char path[] = "/tmp/ntpgeo-bench-replay.XXXXXX";
	int fd = mkstemp(path);
	assert(fd >= 0);
	close(fd);
	strlcpy(options.db_path, path, sizeof(options.db_path));
	assert(db_open() == 0);
	if (cache_kib) {
		char pragma[96];
		snprintf(pragma, sizeof(pragma), "PRAGMA cache_size=-%u",
		    cache_kib);
		assert(db_exec(pragma) == 0);
	}
	sqlite3_stmt *setting = NULL;
	assert(sqlite3_prepare_v2(history_session.database_state.handle,
		   "PRAGMA cache_size", -1, &setting, NULL) == SQLITE_OK);
	assert(sqlite3_step(setting) == SQLITE_ROW);
	sqlite3_int64 cache_setting = sqlite3_column_int64(setting, 0);
	sqlite3_finalize(setting);
	assert(sqlite3_prepare_v2(history_session.database_state.handle,
		   "PRAGMA journal_mode", -1, &setting, NULL) == SQLITE_OK);
	assert(sqlite3_step(setting) == SQLITE_ROW &&
	    strcmp((const char *)sqlite3_column_text(setting, 0), "wal") == 0);
	sqlite3_finalize(setting);
	printf("sqlite_settings cache_size=%lld page_size=%llu "
	       "synchronous=%llu journal=WAL source_without_rowid=%llu\n",
	    (long long)cache_setting, U64(scalar("PRAGMA page_size")),
	    U64(scalar("PRAGMA synchronous")),
#ifdef HISTORY_SOURCE_FORMAT
	    U64(scalar("SELECT instr(upper(sql),'WITHOUT ROWID')>0 FROM "
		       "sqlite_master WHERE name='source_history'")));
#else
	    0ULL);
#endif
	history_session.session_history.shutdown = 1;
	history_session.db_writer_context.queue.stop_requested = 0;
	uint64_t began = wall_ns();
	assert(session_flush_enqueue(&history_session, 1) == 0 &&
	    history_session.db_writer_context.queue.count == 1);
	struct flush_job job;
	assert(db_writer_queue_take(&history_session.db_writer_context.queue,
		   &job) == 0);
	uint64_t copied = wall_ns();
	assert(job.source_count == ref->population && job.packets == ref->data);
	static const int status[] = {SQLITE_DBSTATUS_CACHE_SPILL,
	    SQLITE_DBSTATUS_CACHE_MISS, SQLITE_DBSTATUS_CACHE_WRITE};
	int counts[3], highwater, cache_used;
	for (int i = 0; i < 3; i++)
		assert(sqlite3_db_status(history_session.database_state.handle,
			   status[i], &counts[i], &highwater, 1) == SQLITE_OK);
	struct rusage write_before, write_after;
	assert(getrusage(RUSAGE_SELF, &write_before) == 0);
	assert(db_write_job(&job) == 0);
	uint64_t committed = wall_ns();
	assert(getrusage(RUSAGE_SELF, &write_after) == 0);
	for (int i = 0; i < 3; i++)
		assert(sqlite3_db_status(history_session.database_state.handle,
			   status[i], &counts[i], &highwater, 0) == SQLITE_OK);
	assert(sqlite3_db_status(history_session.database_state.handle,
		   SQLITE_DBSTATUS_CACHE_USED, &cache_used, &highwater,
		   0) == SQLITE_OK);
	struct stat main_file, wal_file;
	assert(stat(path, &main_file) == 0);
	char wal_path[PATH_MAX];
	snprintf(wal_path, sizeof(wal_path), "%s-wal", path);
	off_t wal_bytes = stat(wal_path, &wal_file) == 0 ? wal_file.st_size : 0;
	printf("sqlite_write user_s=%.6f sys_s=%.6f cache_spills=%d "
	       "cache_misses=%d cache_writes=%d cache_used_bytes=%d "
	       "db_bytes=%lld wal_bytes=%lld\n",
	    cpu_seconds(&write_after.ru_utime) -
		cpu_seconds(&write_before.ru_utime),
	    cpu_seconds(&write_after.ru_stime) -
		cpu_seconds(&write_before.ru_stime),
	    counts[0], counts[1], counts[2], cache_used,
	    (long long)main_file.st_size, (long long)wal_bytes);
	assert(scalar("SELECT COALESCE(SUM(packets),0) FROM traffic") ==
	    ref->data);
	/* One copy of each address row: the legacy table is never written. */
	assert(scalar("SELECT COUNT(*) FROM sqlite_master WHERE "
		      "name='source_minute'") == 0);
	assert(scalar("SELECT SUM(seen) FROM capture_minute") == ref->seen);
	assert(scalar("SELECT SUM(requests) FROM capture_minute") ==
	    ref->requests);
	assert(scalar("SELECT SUM(data) FROM capture_minute") == ref->data);
	assert(
	    scalar("SELECT SUM(invalid) FROM capture_minute") == ref->invalid);
	assert(scalar("SELECT SUM(requests) FROM capture_dimension") ==
	    ref->requests);
	assert(scalar("SELECT COALESCE(SUM(count),0) FROM capture_interval") ==
	    ref->intervals);
#ifdef HISTORY_SOURCE_FORMAT
	assert(scalar("SELECT COUNT(*) FROM source_rows") == ref->population);
	assert(scalar("SELECT SUM(packets) FROM source_rows") == ref->data);
	assert(scalar("SELECT SUM(client_requests) FROM source_rows") ==
	    ref->requests);
	assert(scalar("SELECT SUM(interval_count) FROM source_rows") ==
	    ref->intervals);
	sqlite3_stmt *rows = NULL;
	assert(sqlite3_prepare_v2(history_session.database_state.handle,
		   "SELECT "
		   "family,source,packets,client_requests,interval_count,"
		   "version_mask,interval_hist,client_first,client_last,first_"
		   "seen,last_seen,poll_flags FROM source_rows",
		   -1, &rows, NULL) == SQLITE_OK);
	int rc;
	uint64_t visited = 0;
	while ((rc = sqlite3_step(rows)) == SQLITE_ROW) {
		int family = sqlite3_column_int(rows, 0);
		const unsigned char *address = sqlite3_column_blob(rows, 1);
		assert(address != NULL);
		uint32_t word;
		size_t id;
		if (family == AF_INET) {
			assert(sqlite3_column_bytes(rows, 1) == 4);
			memcpy(&word, address, 4);
			word = ntohl(word);
			id = (size_t)(word & 0x7ffffU) * GROUPS +
			    ((word >> 19) & 31U);
		} else {
			assert(family == AF_INET6 &&
			    sqlite3_column_bytes(rows, 1) == 16);
			memcpy(&word, address + 12, 4);
			id = (size_t)ntohl(word) * GROUPS + address[4];
		}
		assert(id < ref->capacity);
		const struct reference_source *expected = &ref->sources[id];
		assert((uint64_t)sqlite3_column_int64(rows, 2) ==
		    expected->packets);
		assert((uint64_t)sqlite3_column_int64(rows, 3) ==
		    expected->requests);
		assert((uint64_t)sqlite3_column_int64(rows, 4) ==
		    expected->intervals);
		assert((unsigned int)sqlite3_column_int(rows, 5) ==
		    expected->versions);
		uint64_t hist[HIST_BINS];
		assert(sqlite3_column_type(rows, 6) == SQLITE_BLOB);
		assert(history_hist_unpack(sqlite3_column_blob(rows, 6),
			   (size_t)sqlite3_column_bytes(rows, 6), hist) == 0);
		for (int b = 0; b < HIST_BINS; b++)
			assert(hist[b] == (b < 3 ? expected->hist[b] : 0));
		assert(
		    sqlite3_column_double(rows, 7) == expected->first_client);
		assert(sqlite3_column_double(rows, 8) == expected->previous);
		assert(
		    sqlite3_column_double(rows, 9) == expected->first_packet &&
		    sqlite3_column_double(rows, 10) == expected->last_packet);
		assert(sqlite3_column_int(rows, 11) ==
		    (expected->same_second ? 1 : 0));
		visited++;
	}
	assert(rc == SQLITE_DONE && visited == ref->population);
	sqlite3_finalize(rows);
	printf("sqlite=session-source-history rows=%llu "
	       "per_source_requests_versions_histograms=passed "
	       "lifetimes_poll_flags=passed\n",
	    U64(visited));
#endif
	/*
	 * Short synthetic capture is partial, never a fabricated measured rate.
	 */
	assert(scalar("SELECT SUM(complete) FROM capture_minute") == 0);
	printf("sqlite=temp-after-replay snapshot_ms=%.3f commit_ms=%.3f "
	       "source_rows=%zu path=%s\n",
	    (double)(copied - began) / 1000000.0,
	    (double)(committed - copied) / 1000000.0, job.source_count, path);
	free(job.sources);
	free(job.persist_rows);
	free(job.groups);
	db_close();
	assert(unlink(path) == 0);
	char sidecar[PATH_MAX];
	snprintf(sidecar, sizeof(sidecar), "%s-wal", path);
	unlink(sidecar);
	snprintf(sidecar, sizeof(sidecar), "%s-shm", path);
	unlink(sidecar);
	printf("sqlite=temp-removed history_partial=1 counter_checks=passed\n");
}
#endif

static double
cpu_seconds(const struct timeval *tv)
{
	return (double)tv->tv_sec + (double)tv->tv_usec / 1000000.0;
}

static uint64_t
number(const char *text)
{
	const char *errstr;
	long long value = strtonum(text, 0, LLONG_MAX, &errstr);
	if (errstr != NULL) {
		fprintf(stderr, "invalid number: %s\n", text);
		exit(2);
	}
	return (uint64_t)value;
}

static int
memory_safe(const struct bench_options *opt, size_t reference_count)
{
	size_t capacity = INITIAL_LIVE_SOURCE_CAPACITY;
	while (reference_count > capacity * 3 / 4)
		capacity *= 2;
#ifdef SOURCE_STORE_H
	uint64_t blocks = ((uint64_t)reference_count + SOURCE_STORE_BLOCK - 1) /
	    SOURCE_STORE_BLOCK;
	uint64_t page = (uint64_t)getpagesize();
	uint64_t block_bytes =
	    ((uint64_t)sizeof(struct source_block) + page - 1) / page * page +
	    page;
	uint64_t estimate = blocks * block_bytes +
	    (uint64_t)capacity * sizeof(struct source_node *) * 2 +
	    (uint64_t)reference_count * sizeof(struct reference_source) +
	    32 * 1024 * 1024;
#else
	uint64_t estimate =
	    (uint64_t)capacity * sizeof(struct live_source) * 3 / 2 +
	    (uint64_t)reference_count * sizeof(struct reference_source) +
	    32 * 1024 * 1024;
#endif
	if (opt->sqlite) {
		estimate +=
		    (uint64_t)reference_count * sizeof(struct live_source);
		/* Pager allocations can occupy the next malloc size class. */
		estimate +=
		    (uint64_t)(opt->sqlite_cache_kib ? opt->sqlite_cache_kib :
						       32768) *
		    2048;
	}
	uint64_t physical = 0, available = 0;
#ifdef __OpenBSD__
	int mib[] = {CTL_HW, HW_PHYSMEM64};
	size_t size = sizeof(physical);
	if (sysctl(mib, 2, &physical, &size, NULL, 0) != 0)
		physical = 0;
	struct uvmexp vm;
	int vm_mib[] = {CTL_VM, VM_UVMEXP};
	size = sizeof(vm);
	if (sysctl(vm_mib, 2, &vm, &size, NULL, 0) == 0 &&
	    vm.free > vm.reserve_kernel && vm.pagesize > 0)
		available = (uint64_t)(vm.free - vm.reserve_kernel) *
		    (uint64_t)vm.pagesize;
#elif defined(_SC_PHYS_PAGES)
	long pages = sysconf(_SC_PHYS_PAGES), page_size = sysconf(_SC_PAGESIZE);
	if (pages > 0 && page_size > 0)
		physical = (uint64_t)pages * (uint64_t)page_size;
#ifdef _SC_AVPHYS_PAGES
	long free_pages = sysconf(_SC_AVPHYS_PAGES);
	if (free_pages > 0 && page_size > 0)
		available = (uint64_t)free_pages * (uint64_t)page_size;
#endif
#endif
	struct rlimit limit;
	assert(getrlimit(RLIMIT_DATA, &limit) == 0);
	printf("memory_estimate_mib=%.1f physical_mib=%.1f "
	       "currently_free_mib=%.1f source_size=%zu asn_size=%zu "
	       "reference_size=%zu\n",
	    (double)estimate / 1048576.0, (double)physical / 1048576.0,
	    (double)available / 1048576.0, sizeof(struct live_source),
	    sizeof(struct live_asn), sizeof(struct reference_source));
	if ((physical && estimate > physical / 2) ||
	    (available && estimate > available / 2) ||
	    (limit.rlim_cur != RLIM_INFINITY &&
		estimate > limit.rlim_cur * 3 / 4)) {
		fprintf(stderr,
		    "refusing replay: conservative peak exceeds memory "
		    "budget\n");
		return 0;
	}
	if (opt->population > 1000000 && (!opt->large || !available)) {
		fprintf(stderr,
		    "over 1m sources requires --large and a measurable safe "
		    "free-memory budget\n");
		return 0;
	}
	return 1;
}

int
main(int argc, char **argv)
{
	coordinator_clock.gettime = replay_clock;
	coordinator_clock.time = replay_time;
	setvbuf(stdout, NULL, _IOLBF, 0);
	struct bench_options opt = {.population = 100000,
	    .seconds = 5,
	    .poll_every = 4096};
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--sqlite"))
			opt.sqlite = 1;
		else if (!strcmp(argv[i], "--basic"))
			opt.basic = 1;
		else if (!strcmp(argv[i], "--large"))
			opt.large = 1;
		else if (!strcmp(argv[i], "--self-test"))
			opt.self_test = 1;
		else if (!strcmp(argv[i], "--all-callbacks"))
			opt.all_callbacks = 1;
		else if (i + 1 < argc && !strcmp(argv[i], "--sources"))
			opt.population = (size_t)number(argv[++i]);
		else if (i + 1 < argc && !strcmp(argv[i], "--packets"))
			opt.packets = number(argv[++i]);
		else if (i + 1 < argc && !strcmp(argv[i], "--rate")) {
			uint64_t n = number(argv[++i]);
			if (n > 10000)
				return 2;
			opt.rate = (unsigned int)n;
		} else if (i + 1 < argc && !strcmp(argv[i], "--seconds")) {
			uint64_t n = number(argv[++i]);
			if (n > 30)
				return 2;
			opt.seconds = (unsigned int)n;
		} else if (i + 1 < argc && !strcmp(argv[i], "--poll-every")) {
			uint64_t n = number(argv[++i]);
			if (n > UINT_MAX)
				return 2;
			opt.poll_every = (unsigned int)n;
		} else if (i + 1 < argc &&
		    !strcmp(argv[i], "--sqlite-cache-kib")) {
			uint64_t n = number(argv[++i]);
			if (n > 131072)
				return 2;
			opt.sqlite_cache_kib = (unsigned int)n;
			opt.sqlite = 1;
		} else {
			fprintf(stderr,
			    "usage: %s [--self-test] [--sources "
			    "100000|1000000|5000000] [--large]\n"
			    "  [--rate 0|2500|5000|10000] [--seconds 5..30] "
			    "[--packets N]\n"
			    "  [--poll-every N] [--sqlite] [--sqlite-cache-kib "
			    "N] [--basic] [--all-callbacks]\n",
			    argv[0]);
			return 2;
		}
	}
	if (opt.self_test) {
		opt.population = 64;
		opt.packets = 2000;
		opt.rate = 0;
		opt.sqlite = 1;
	}
	if (opt.population < GROUPS || opt.population > 5000000 ||
	    !opt.seconds ||
	    (opt.rate && opt.rate != 2500 && opt.rate != 5000 &&
		opt.rate != 10000) ||
	    (opt.rate && opt.packets) || (opt.basic && opt.sqlite))
		return 2;
	if (!opt.packets)
		opt.packets = opt.rate ? (uint64_t)opt.rate * opt.seconds :
					 (uint64_t)opt.population * 5 / 2;
	if (opt.packets > 100000000)
		return 2;
#ifdef BENCH_BASELINE
	if (!opt.basic || opt.sqlite || opt.rate || opt.self_test) {
		fprintf(stderr, "baseline supports unpaced --basic only\n");
		return 2;
	}
#endif
	size_t reference_count = opt.population + (size_t)(opt.packets / 5) + 1;
	if (reference_count / GROUPS >= 0x80000U ||
	    !memory_safe(&opt, reference_count))
		return 2;
	struct reference ref = {0};
	ref.capacity = reference_count;
	ref.sources = calloc(reference_count, sizeof(*ref.sources));
	assert(ref.sources != NULL);
	capture_state.io.handle = pcap_open_dead(DLT_EN10MB, 512);
	assert(capture_state.io.handle != NULL);
	capture_state.io.dlt = DLT_EN10MB;
	init_ranges();
	measure_unmaps = 1;
	/*
	 * All replay modes intentionally stay inside one synthetic UTC minute.
	 * This isolates callback/polling from rollover copies and SQLite I/O.
	 */
	uint64_t real_start = 1700000040000000000ULL + 10 * NS_SECOND;
	uint64_t mono_start = 1000000000000ULL;
	atomic_store(&replay_real, real_start);
	atomic_store(&replay_mono, mono_start);
	accounting.mem_minute = now_minute();
#ifndef BENCH_BASELINE
	capture_start_ns = mono_start;
	poll_capture_check(mono_start);
	if (!opt.basic)
		session_flush_begin(&history_session, real_start / 1000,
		    mono_start);
	struct poll_work *work = calloc(POLL_WORK_BATCH, sizeof(*work));
	assert(work != NULL);
	uint64_t pending_peak = 0, dirty_peak = 0;
#endif
	struct rusage seed_before, seed_after;
	assert(getrusage(RUSAGE_SELF, &seed_before) == 0);
	uint64_t seed_began = wall_ns();
	uint64_t rehash_max = 0, rehash_count = 0;
	uint64_t seed_samples = 0, seed_sample_ns = 0, seed_sample_max = 0;
	uint64_t allocation_samples = 0, allocation_max = 0;
#ifdef SOURCE_STORE_H
	uint64_t migration_samples = 0, migration_ns = 0, migration_max = 0;
#endif
	for (size_t id = 0; id < opt.population; id++) {
		uint64_t offset = (uint64_t)id * NS_SECOND / opt.population;
		atomic_store(&replay_real, real_start + offset);
		atomic_store(&replay_mono, mono_start + offset);
		struct fixture f = make_fixture(id, 99, 0, real_start + offset);
		size_t old_capacity = accounting.live_source_store.capacity;
		int growth = accounting.live_source_store.capacity == 0 ||
		    accounting.live_source_store.count + 1 >
			accounting.live_source_store.capacity -
			    accounting.live_source_store.capacity / 4;
		int allocation = accounting.live_source_store.count % 32 == 0;
		int sampled = opt.all_callbacks || growth || allocation;
#ifdef SOURCE_STORE_H
		int migrating = accounting.live_source_store.old != NULL;
#endif
		uint64_t service = sampled ? wall_ns() : 0;
		packet_cb(NULL, &f.header, f.bytes);
		if (sampled) {
			service = wall_ns() - service;
			seed_samples++;
			seed_sample_ns += service;
			if (service > seed_sample_max)
				seed_sample_max = service;
		}
#ifdef SOURCE_STORE_H
		if (sampled &&
		    (migrating || accounting.live_source_store.old != NULL)) {
			migration_samples++;
			migration_ns += service;
			if (service > migration_max)
				migration_max = service;
		}
#endif
		if (allocation) {
			allocation_samples++;
			if (service > allocation_max)
				allocation_max = service;
		}
		if (accounting.live_source_store.capacity != old_capacity) {
			assert(growth);
			rehash_count++;
			if (service > rehash_max)
				rehash_max = service;
			printf("source_rehash phase=seed sources=%zu "
			       "old_slots=%zu new_slots=%zu callback_ms=%.3f\n",
			    accounting.live_source_store.count, old_capacity,
			    accounting.live_source_store.capacity,
			    (double)service / 1000000.0);
		}
		reference_add(&ref, id, &f, mono_start + offset);
#ifndef BENCH_BASELINE
		if (polls.live_polling.pending > pending_peak)
			pending_peak = polls.live_polling.pending;
		if (polls.poll_queue_count > dirty_peak)
			dirty_peak = polls.poll_queue_count;
		if (!opt.basic && opt.poll_every &&
		    (id + 1) % opt.poll_every == 0)
			poll_scheduler_analyze(&polls, &accounting, work);
#endif
	}
	uint64_t seed_done = wall_ns();
	assert(getrusage(RUSAGE_SELF, &seed_after) == 0);
	printf("population_seed sources=%zu callbacks=%zu wall_s=%.6f "
	       "user_s=%.6f sys_s=%.6f\n",
	    opt.population, opt.population,
	    (double)(seed_done - seed_began) / NS_SECOND,
	    cpu_seconds(&seed_after.ru_utime) -
		cpu_seconds(&seed_before.ru_utime),
	    cpu_seconds(&seed_after.ru_stime) -
		cpu_seconds(&seed_before.ru_stime));
	printf("population_seed rehash_callbacks=%llu "
	       "rehash_callback_max_ms=%.3f\n",
	    U64(rehash_count), (double)rehash_max / 1000000.0);
	printf("population_seed callback_sampling=%s count=%llu mean_us=%.3f "
	       "max_us=%.3f\n",
	    opt.all_callbacks ? "all" : "growth+32-record-boundary",
	    U64(seed_samples),
	    (double)seed_sample_ns / (double)seed_samples / 1000.0,
	    (double)seed_sample_max / 1000.0);
	struct rusage before, after;
	assert(getrusage(RUSAGE_SELF, &before) == 0);
	uint64_t began = wall_ns(), samples = 0, sample_ns = 0, sample_max = 0,
		 late_max = 0;
	uint64_t sample_bins[6] = {0}, next_new = opt.population, poll_ns = 0;
	for (uint64_t i = 0; i < opt.packets; i++) {
		uint64_t offset = opt.rate ? i * NS_SECOND / opt.rate :
					     i * 10 * NS_SECOND / opt.packets;
		if (opt.rate) {
			uint64_t target = began + offset, now = wall_ns();
			while (now < target) {
				uint64_t wait = target - now;
				struct timespec pause = {(time_t)(wait /
							     NS_SECOND),
				    (long)(wait % NS_SECOND)};
				if (nanosleep(&pause, NULL) != 0)
					assert(errno == EINTR);
				now = wall_ns();
			}
			if (now - target > late_max)
				late_max = now - target;
		}
		uint64_t mono = mono_start + NS_SECOND + offset,
			 real = real_start + NS_SECOND + offset;
		atomic_store(&replay_mono, mono);
		atomic_store(&replay_real, real);
		size_t id = i % 5 == 4 ? (size_t)next_new++ :
					 (size_t)((i * 33) % opt.population);
		struct fixture f = make_fixture(id, i, !opt.basic, real);
		size_t old_capacity = accounting.live_source_store.capacity;
		int growth = f.outcome == 0 && !ref.sources[id].packets &&
		    (accounting.live_source_store.count + 1 >
			accounting.live_source_store.capacity -
			    accounting.live_source_store.capacity / 4);
		int allocation = f.outcome == 0 && !ref.sources[id].packets &&
		    accounting.live_source_store.count % 32 == 0;
		int sampled =
		    opt.all_callbacks || i % 257 == 0 || growth || allocation;
#ifdef SOURCE_STORE_H
		int migrating = accounting.live_source_store.old != NULL;
#endif
		uint64_t service = 0;
		if (sampled)
			service = wall_ns();
		packet_cb(NULL, &f.header, f.bytes);
		if (sampled) {
			service = wall_ns() - service;
			sample_ns += service;
			samples++;
			if (service > sample_max)
				sample_max = service;
			int bin = service < 1000 ? 0 :
			    service < 5000       ? 1 :
			    service < 10000      ? 2 :
			    service < 50000      ? 3 :
			    service < 100000     ? 4 :
						   5;
			sample_bins[bin]++;
		}
		if (allocation) {
			allocation_samples++;
			if (service > allocation_max)
				allocation_max = service;
		}
#ifdef SOURCE_STORE_H
		if (sampled &&
		    (migrating || accounting.live_source_store.old != NULL)) {
			migration_samples++;
			migration_ns += service;
			if (service > migration_max)
				migration_max = service;
		}
#endif
		if (accounting.live_source_store.capacity != old_capacity) {
			assert(growth);
			rehash_count++;
			if (service > rehash_max)
				rehash_max = service;
			printf("source_rehash phase=replay sources=%zu "
			       "old_slots=%zu new_slots=%zu callback_ms=%.3f\n",
			    accounting.live_source_store.count, old_capacity,
			    accounting.live_source_store.capacity,
			    (double)service / 1000000.0);
		}
		reference_add(&ref, id, &f, mono);
#ifndef BENCH_BASELINE
		if (polls.live_polling.pending > pending_peak)
			pending_peak = polls.live_polling.pending;
		if (polls.poll_queue_count > dirty_peak)
			dirty_peak = polls.poll_queue_count;
		if (!opt.basic && opt.poll_every &&
		    (i + 1) % opt.poll_every == 0) {
			uint64_t started = wall_ns();
			poll_scheduler_analyze(&polls, &accounting, work);
			poll_ns += wall_ns() - started;
		}
#endif
	}
	if (opt.rate) {
		uint64_t target = began + (uint64_t)opt.seconds * NS_SECOND,
			 now = wall_ns();
		if (now < target) {
			uint64_t wait = target - now;
			struct timespec pause = {(time_t)(wait / NS_SECOND),
			    (long)(wait % NS_SECOND)};
			nanosleep(&pause, NULL);
		}
	}
	uint64_t ended = wall_ns();
	assert(getrusage(RUSAGE_SELF, &after) == 0);
	double elapsed = (double)(ended - began) / NS_SECOND;
	printf("replay=%s traffic=%s target_callbacks_s=%u packets=%llu "
	       "wall_s=%.6f throughput_callbacks_s=%.1f user_s=%.6f sys_s=%.6f "
	       "poll_ms=%.3f pace_lateness_max_ms=%.3f peak_rss_kib=%ld\n",
	    opt.rate ? "paced" : "unpaced", opt.basic ? "basic-valid" : "mixed",
	    opt.rate, U64(opt.packets), elapsed, (double)opt.packets / elapsed,
	    cpu_seconds(&after.ru_utime) - cpu_seconds(&before.ru_utime),
	    cpu_seconds(&after.ru_stime) - cpu_seconds(&before.ru_stime),
	    (double)poll_ns / 1000000.0, (double)late_max / 1000000.0,
	    after.ru_maxrss);
	printf("throughput_scope=generator+callback+reference+bounded-poll "
	       "seed_excluded=1 virtual_capture_span_s=%u\n",
	    opt.rate ? opt.seconds + 1 : 11);
	printf("callback_sample sampling=%s count=%llu mean_us=%.3f "
	       "max_us=%.3f "
	       "bins_us_lt1_lt5_lt10_lt50_lt100_ge100=%llu,%llu,%llu,%llu,%llu,"
	       "%llu\n",
	    opt.all_callbacks ? "all" : "257+rehash+32-record-boundary",
	    U64(samples), (double)sample_ns / (double)samples / 1000.0,
	    (double)sample_max / 1000.0, U64(sample_bins[0]),
	    U64(sample_bins[1]), U64(sample_bins[2]), U64(sample_bins[3]),
	    U64(sample_bins[4]), U64(sample_bins[5]));
	printf("source_rehash total_callbacks=%llu callback_max_ms=%.3f "
	       "analysis=manual-poll-during-replay snapshots=post-capture\n",
	    U64(rehash_count), (double)rehash_max / 1000000.0);
	printf("source_block_boundary samples=%llu callback_max_ms=%.3f "
	       "includes_seed=1\n",
	    U64(allocation_samples), (double)allocation_max / 1000000.0);
#ifdef SOURCE_STORE_H
	printf("migration_callbacks sampling=%s count=%llu mean_us=%.3f "
	       "max_us=%.3f includes_seed=1 "
	       "production_chunk_ns=clock-injected-not-measured\n",
	    opt.all_callbacks ? "all" : "sampled", U64(migration_samples),
	    migration_samples ?
		(double)migration_ns / (double)migration_samples / 1000.0 :
		0.0,
	    (double)migration_max / 1000.0);
#endif
	if (opt.self_test) {
		size_t id = ref.capacity - 1;
		assert(ref.sources[id].packets == 0);
		for (unsigned int n = 0; n < 5; n++) {
			uint64_t offset = (11ULL + (uint64_t)n * 8) * NS_SECOND;
			atomic_store(&replay_mono, mono_start + offset);
			atomic_store(&replay_real, real_start + offset);
			struct fixture f =
			    make_fixture(id, 99, 0, real_start + offset);
			packet_cb(NULL, &f.header, f.bytes);
			reference_add(&ref, id, &f, mono_start + offset);
#ifndef BENCH_BASELINE
			if (polls.live_polling.pending > pending_peak)
				pending_peak = polls.live_polling.pending;
			if (polls.poll_queue_count > dirty_peak)
				dirty_peak = polls.poll_queue_count;
#endif
		}
		assert(ref.sources[id].requests == 5 &&
		    ref.sources[id].hist[1] == 4 &&
		    !ref.sources[id].same_second);
		printf(
		    "self_semantics additional_callbacks=5 interval_seconds=8 "
		    "virtual_capture_span_s=43 expected_cohort0_vote_bin=1\n");
	}
	printf("reference seen=%llu data=%llu client_mode3=%llu control=%llu "
	       "private=%llu invalid=%llu truncated=%llu ignored=%llu "
	       "rejected=%llu pre_truncated=%llu sources=%llu intervals=%llu\n",
	    U64(ref.seen), U64(ref.data), U64(ref.requests), U64(ref.control),
	    U64(ref.private), U64(ref.invalid), U64(ref.truncated),
	    U64(ref.ignored), U64(ref.rejected), U64(ref.pre_truncated),
	    U64(ref.population), U64(ref.intervals));
#ifndef BENCH_BASELINE
	reconcile(&ref, !opt.basic);
	printf("online counter_checks=passed source_size=%zu "
	       "allocated_slots=%zu table_mib=%.1f new_sources=%llu "
	       "alloc_loss=%llu dirty_queue=%zu dirty_peak=%llu pending=%llu "
	       "pending_peak=%llu overflows=%llu rescan=%d\n",
	    sizeof(struct live_source), accounting.live_source_store.capacity,
#ifdef SOURCE_STORE_H
	    ((double)accounting.live_source_store.blocks *
		    sizeof(struct source_block) +
		(double)accounting.live_source_store.index_bytes) /
		1048576.0,
#else
	    (double)accounting.live_source_store.capacity *
		sizeof(struct live_source) / 1048576.0,
#endif
	    U64(ref.population - opt.population),
	    U64(accounting.source_tracking_alloc_failures +
		accounting.asn_tracking_alloc_failures),
	    polls.poll_queue_count, U64(dirty_peak),
	    U64(polls.live_polling.pending), U64(pending_peak),
	    U64(polls.live_polling.overflows), polls.live_polling.rescan);
#ifdef SOURCE_STORE_H
	printf("source_store node_size=%zu block_size=%zu blocks=%zu "
	       "index_bytes=%zu retired_bytes=%zu growth_backlog=%zu "
	       "last_units=%zu max_units=%zu growths=%llu "
	       "allocation_failures=%llu release_failures=%llu\n",
	    sizeof(struct source_node), sizeof(struct source_block),
	    accounting.live_source_store.blocks,
	    accounting.live_source_store.index_bytes,
	    accounting.live_source_store.retired_bytes,
	    source_store_backlog(&accounting.live_source_store),
	    accounting.live_source_store.last_units,
	    accounting.live_source_store.max_units,
	    U64(accounting.live_source_store.growths),
	    U64(accounting.live_source_store.allocation_failures),
	    U64(accounting.live_source_store.release_failures));
	assert(accounting.live_source_store.max_units <= SOURCE_STORE_MIGRATE &&
	    accounting.live_source_store.allocation_failures == 0 &&
	    accounting.live_source_store.release_failures == 0);
	assert(accounting.live_source_store.count == ref.population);
	assert(accounting.source_growth_callback_max_units <=
	    SOURCE_STORE_CALLBACK);
	printf("source_work callback_max_units=%zu callback_limit=%d "
	       "service_limit=%d retirement_limit_bytes=%zu "
	       "clock_ns=not-measured\n",
	    accounting.source_growth_callback_max_units, SOURCE_STORE_CALLBACK,
	    SOURCE_STORE_MIGRATE,
	    accounting.live_source_store.page_size *
		SOURCE_STORE_RELEASE_PAGES);
#endif
	take_snapshot(&ref, "before-drain", 0);
	uint64_t drained_at = wall_ns(), rounds = 0;
	while (polls.live_polling.pending) {
		poll_scheduler_analyze(&polls, &accounting, work);
		assert(
		    ++rounds < accounting.live_source_store.capacity * 4 + 100);
	}
	printf("poll_drain wall_ms=%.3f calls=%llu pending=%llu queue=%zu "
	       "rescan=%d\n",
	    (double)(wall_ns() - drained_at) / 1000000.0, U64(rounds),
	    U64(polls.live_polling.pending), polls.poll_queue_count,
	    polls.live_polling.rescan);
	assert(polls.poll_queue_count == 0 && !polls.live_polling.rescan);
	reconcile(&ref, !opt.basic);
	take_snapshot(&ref, "drained", 1);
#ifdef SOURCE_STORE_H
	{
		struct owned_lock_stats lock;
		owned_lock_stats(&state_lock, &lock);
		printf("state_lock acquisitions=%llu contended=%llu "
		       "wait_max_ms=%.3f hold_max_ms=%.3f\n",
		    (unsigned long long)lock.acquisitions,
		    (unsigned long long)lock.contended,
		    (double)lock.wait_max_ns / 1000000.0,
		    (double)lock.hold_max_ns / 1000000.0);
	}
	printf("source_store_final growth_backlog=%zu index_bytes=%zu "
	       "retired_bytes=%zu migration_incomplete=%d\n",
	    source_store_backlog(&accounting.live_source_store),
	    accounting.live_source_store.index_bytes,
	    accounting.live_source_store.retired_bytes,
	    accounting.live_source_store.old != NULL);
	printf("source_retirement calls=%llu wall_ms=%.3f syscall_max_us=%.3f "
	       "max_bytes=%zu remaining_bytes=%zu\n",
	    U64(unmap_calls), (double)unmap_ns / 1000000.0,
	    (double)unmap_max_ns / 1000.0, unmap_max_bytes,
	    accounting.live_source_store.retired_bytes);
	assert(unmap_max_bytes <= accounting.live_source_store.page_size *
		SOURCE_STORE_RELEASE_PAGES);
#endif
	if (opt.sqlite)
		commit_snapshot(&ref, opt.sqlite_cache_kib);
	printf("db_loss jobs=%llu packets=%llu queue_rejections=%llu "
	       "write_failures=%llu\n",
	    U64(history_session.db_jobs_dropped),
	    U64(history_session.db_packets_lost),
	    U64(history_session.db_queue_rejections),
	    U64(history_session.db_write_failures));
	assert(history_session.db_jobs_dropped == 0 &&
	    history_session.db_packets_lost == 0 &&
	    history_session.db_write_failures == 0 &&
	    history_session.db_queue_rejections == 0);
	free(work);
#else
	assert(accounting.packet_counts.seen == ref.seen &&
	    accounting.packets_accounted == ref.data &&
	    accounting.packets_ipv4 == ref.ipv4 &&
	    accounting.packets_ipv6 == ref.ipv6);
	assert(accounting.live_source_store.count == ref.population &&
	    accounting.source_tracking_alloc_failures == 0 &&
	    accounting.asn_tracking_alloc_failures == 0);
	printf("baseline counter_checks=basic-passed source_size=%zu "
	       "allocated_slots=%zu\n",
	    sizeof(struct live_source), accounting.live_source_store.capacity);
#endif
	assert(getrusage(RUSAGE_SELF, &after) == 0);
	printf("complete peak_rss_kib=%ld measured_bpf_receive=unavailable "
	       "measured_bpf_drops=unavailable synthetic_pcap_stats=zero\n",
	    after.ru_maxrss);
	for (size_t i = 0; i < accounting.live_asn_count; i++) {
#ifndef BENCH_BASELINE
		free(accounting.live_asns[i].activity);
#endif
	}
	pcap_close(capture_state.io.handle);
	measure_unmaps = 0;
#ifdef SOURCE_STORE_H
	live_source_dispose();
	assert(accounting.live_source_store.count == 0 &&
	    accounting.live_source_store.capacity == 0 &&
	    accounting.live_top_heap_count == 0);
#else
	free(live_sources);
#endif
	free(accounting.live_asns);
	free(asn_table.ranges);
	free(ref.sources);
	return 0;
}
