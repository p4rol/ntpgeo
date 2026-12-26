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
#include <assert.h>

/*
 * Deterministic mutation fuzzing of the production packet decoder, the GeoIP
 * country validation and live accounting, plus the source-limit parser. No
 * capture device, MMDB file, network, or database is used: accounting.o runs
 * with its own hooks and geoip.o's MaxMind calls are replaced at link time.
 * Built with -fsanitize=undefined -fsanitize-trap=undefined and run with
 * guard-page malloc options; any UB or bounds fault traps.
 */
#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <limits.h>

#include "../src/accounting.h"
#include "../src/geoip.h"
#include "../src/packet_parse.h"
#include "../src/source_capacity.h"

#ifndef ETHERTYPE_IP
#define ETHERTYPE_IP 0x0800
#endif
#ifndef ETHERTYPE_IPV6
#define ETHERTYPE_IPV6 0x86dd
#endif
#ifndef DLT_PPP_ETHER
#define DLT_PPP_ETHER 51
#endif
#ifndef DLT_LOOP
#define DLT_LOOP 108
#endif

/* geoip.o is linked, not included: these replace its MaxMind calls (--wrap). */
MMDB_lookup_result_s __wrap_MMDB_lookup_sockaddr(const MMDB_s *,
    const struct sockaddr *, int *);
int __wrap_MMDB_get_value(MMDB_entry_s *, MMDB_entry_data_s *, ...);

static struct geoip geoip;
static int
country(void *c, const struct sockaddr *sa, char code[CODELEN])
{
	int known;
	(void)c;
	known = geoip_country(&geoip, sa, code);
	assert(known ? code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' &&
		code[1] <= 'Z' && code[2] == '\0' :
		       strcmp(code, "??") == 0);
	return known;
}
static int
asn_off(void *c)
{
	(void)c;
	return 0;
}
static const struct asn_range *
no_asn(void *c, const struct sockaddr *sa)
{
	(void)c;
	(void)sa;
	return NULL;
}
static int
tracking(void *c)
{
	(void)c;
	return 1;
}
static time_t
wall(void *c)
{
	(void)c;
	return time(NULL);
}
static uint64_t
monotonic(void *c)
{
	struct timespec ts;
	(void)c;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
static int
history(void *c, const char *cc, uint32_t asn, int family,
    enum packet_outcome o, unsigned int v, unsigned int m)
{
	(void)c;
	(void)cc;
	(void)asn;
	(void)family;
	(void)o;
	(void)v;
	(void)m;
	return 0;
}
static int
rollover(void *c)
{
	(void)c;
	return 0;
}
static void
poll_client(void *c, struct live_source *src)
{
	(void)c;
	(void)src;
}
static struct accounting accounting = {.hooks = {.country = country,
					   .asn_enabled = asn_off,
					   .asn = no_asn,
					   .tracking = tracking,
					   .wall = wall,
					   .monotonic_ns = monotonic,
					   .history = history,
					   .rollover = rollover,
					   .poll_client = poll_client}};

#ifdef NDEBUG
#error "fuzz_parsers requires assertions"
#endif

static uint64_t state = UINT64_C(0x243f6a8885a308d3);

static uint64_t
next(void)
{
	state ^= state << 13;
	state ^= state >> 7;
	state ^= state << 17;
	return state;
}

MMDB_lookup_result_s
__wrap_MMDB_lookup_sockaddr(const MMDB_s *database, const struct sockaddr *sa,
    int *error)
{
	MMDB_lookup_result_s result = {0};
	(void)database;
	assert(sa->sa_family == AF_INET || sa->sa_family == AF_INET6);
	*error = MMDB_SUCCESS;
	result.found_entry = (int)(next() & 1);
	return result;
}

int
__wrap_MMDB_get_value(MMDB_entry_s *entry, MMDB_entry_data_s *data, ...)
{
	static const char *const codes[] = {"US", "GB", "gb", "D", "XYZ", "",
	    "??", "12", "A\177", "\033[", "\342\200"};
	const char *code = codes[next() % (sizeof(codes) / sizeof(codes[0]))];
	(void)entry;
	memset(data, 0, sizeof(*data));
	data->has_data = (int)(next() % 4 != 0);
	data->type =
	    next() % 5 ? MMDB_DATA_TYPE_UTF8_STRING : MMDB_DATA_TYPE_UINT32;
	data->utf8_string = code;
	data->data_size = (uint32_t)strlen(code);
	return MMDB_SUCCESS;
}

static void
put16(u_char *p, size_t value)
{
	p[0] = (u_char)(value >> 8);
	p[1] = (u_char)value;
}

/* A structurally valid seed for one link type and family. */
static size_t
seed_frame(int dlt, int family, u_char *bytes, size_t capacity)
{
	size_t udp;
	size_t ip, header = family == AF_INET ? 20 : 40, payload = 48;
	uint16_t proto = family == AF_INET ? 0x0021 : 0x0057;
	memset(bytes, 0, capacity);
	if (dlt == DLT_PPP_ETHER) {
		ip = 8;
		bytes[0] = 0x11;
		put16(bytes + 6, proto);
	} else if (dlt == DLT_PPP) {
		ip = 2;
		put16(bytes, proto);
	} else if (dlt == DLT_LOOP) {
		uint32_t af = htonl((uint32_t)family);
		ip = 4;
		memcpy(bytes, &af, 4);
	} else {
		ip = 14;
		put16(bytes + 12,
		    family == AF_INET ? ETHERTYPE_IP : ETHERTYPE_IPV6);
	}
	if (family == AF_INET) {
		bytes[ip] = 0x45;
		put16(bytes + ip + 2, header + 8 + payload);
		bytes[ip + 9] = IPPROTO_UDP;
		bytes[ip + 12] = 192;
		bytes[ip + 15] = (u_char)next();
	} else {
		bytes[ip] = 0x60;
		put16(bytes + ip + 4, 8 + payload);
		bytes[ip + 6] = IPPROTO_UDP;
		bytes[ip + 8] = 0x20;
		bytes[ip + 9] = 0x01;
		bytes[ip + 23] = (u_char)next();
	}
	udp = ip + header;
	put16(bytes + udp, 49152);
	put16(bytes + udp + 2, 123);
	put16(bytes + udp + 4, 8 + payload);
	bytes[udp + 8] = (u_char)(0xc0 | (4 << 3) | 3);
	bytes[udp + 9] = 2;
	if (dlt == DLT_PPP_ETHER)
		put16(bytes + 4, header + 8 + payload + 2);
	return udp + 8 + payload;
}

static void
mutate(u_char *bytes, size_t *length, size_t capacity)
{
	unsigned int r;
	static const u_char interesting[] = {0x00, 0x01, 0x05, 0x06, 0x11, 0x2b,
	    0x2c, 0x33, 0x3c, 0x45, 0x46, 0x4f, 0x60, 0x7b, 0x7f, 0x80, 0x86,
	    0xdd, 0xfe, 0xff};
	unsigned int rounds = 1 + (unsigned int)(next() % 8);
	for (r = 0; r < rounds; r++) {
		size_t at = *length ? (size_t)(next() % *length) : 0;
		switch (next() % 7) {
		case 0:
			if (*length)
				bytes[at] ^= (u_char)(1U << (next() % 8));
			break;
		case 1:
			if (*length)
				bytes[at] =
				    interesting[next() % sizeof(interesting)];
			break;
		case 2:
			if (*length)
				bytes[at] = (u_char)next();
			break;
		case 3:
			*length =
			    *length ? (size_t)(next() % (*length + 1)) : 0;
			break;
		case 4:
			if (*length < capacity) {
				size_t i;
				size_t grow = 1 + (size_t)(next() % 64);
				if (grow > capacity - *length)
					grow = capacity - *length;
				for (i = 0; i < grow; i++)
					bytes[*length + i] = (u_char)next();
				*length += grow;
			}
			break;
		case 5:
			if (*length >= 2)
				put16(bytes + (at & ~(size_t)1) % (*length - 1),
				    (size_t)(next() & 0xffff));
			break;
		default:
			if (*length > 1) {
				size_t n = (size_t)(next() % (*length - at));
				memmove(bytes + at, bytes + at + n,
				    *length - at - n);
			}
			break;
		}
	}
}

/* Counters copied under the lock. */
static struct packet_counters
counters(uint64_t *accounted, uint64_t *failed)
{
	struct packet_counters c;
	c = accounting.packet_counts;
	if (accounted != NULL)
		*accounted = accounting.packets_accounted;
	if (failed != NULL)
		*failed = accounting.packets_accounting_failed;
	return c;
}

static uint64_t
outcome_total(const struct packet_counters *c)
{
	return c->rejected + c->ignored + c->data + c->control +
	    c->private_msgs + c->invalid + c->truncated + c->capture_truncated;
}

static void
assert_reconciled(void)
{
	struct packet_counters c;
	int i;
	uint64_t gaps[8], extra[5], accounted, failed;
	accounting_discrepancies(&accounting, gaps);
	accounting_phase4_discrepancies(&accounting, extra);
	c = counters(&accounted, &failed);
	for (i = 0; i < 13; i++)
		if (i < 8 ? gaps[i] != 0 : extra[i - 8] != 0) {
			fprintf(stderr,
			    "reconciliation gap %s%d=%llu seen=%llu ntp=%llu "
			    "data=%llu accounted=%llu failed=%llu\n",
			    i < 8 ? "accounting" : "phase4", i < 8 ? i : i - 8,
			    (unsigned long long)(i < 8 ? gaps[i] :
							 extra[i - 8]),
			    (unsigned long long)c.seen,
			    (unsigned long long)c.recognized,
			    (unsigned long long)c.data,
			    (unsigned long long)accounted,
			    (unsigned long long)failed);
			abort();
		}
	assert(c.requests <= c.data && c.requests == c.modes[3]);
}

static void
fuzz_packets(unsigned long iterations)
{
	unsigned long i;
	static const int dlts[] = {DLT_PPP_ETHER, DLT_PPP, DLT_LOOP,
	    DLT_EN10MB};
	static u_char bytes[2048];
	for (i = 0; i < iterations; i++) {
		struct packet_counters before;
		int dlt = dlts[next() % 4],
		    family = next() % 2 ? AF_INET : AF_INET6;
		size_t length = seed_frame(dlt, family, bytes, sizeof(bytes));
		struct pcap_pkthdr h = {0};
		mutate(bytes, &length, sizeof(bytes));
		h.caplen = (bpf_u_int32)length;
		h.len =
		    (bpf_u_int32)(next() % 8 ? length : length + next() % 4096);
		if (next() % 16 == 0 && h.len > 0)
			h.len--; /* invalid declared wire length */
		h.ts.tv_sec = (bpf_u_int32)(1760000000 + i / 1000);
		h.ts.tv_usec = (bpf_u_int32)(i % 1000000);
		before = counters(NULL, NULL);
		struct packet_parse r;
		(void)packet_parse(dlt, bytes, h.caplen, h.len, &r);
		accounting_begin_packet(&accounting, h.caplen < h.len,
		    monotonic(NULL) / 1000000000ULL,
		    (double)h.ts.tv_sec + (double)h.ts.tv_usec / 1000000.0);
		accounting_finish_packet(&accounting,
		    accounting_apply(&accounting, &r));
		/*
		 * Every packet is counted once and receives exactly one
		 * outcome.
		 */
		struct packet_counters after = counters(NULL, NULL);
		assert(after.seen == before.seen + 1 &&
		    outcome_total(&after) == outcome_total(&before) + 1);
		if (i % 4096 == 0)
			assert_reconciled();
	}
	assert_reconciled();
}

static void
fuzz_source_limit(unsigned long iterations)
{
	unsigned long i;
	char text[64];
	for (i = 0; i < iterations; i++) {
		int rc;
		size_t c;
		size_t limit = 12345, n = (size_t)(next() % (sizeof(text) - 1));
		static const char alphabet[] = "0123456789 +-xX\t";
		for (c = 0; c < n; c++)
			text[c] = alphabet[next() % (sizeof(alphabet) - 1)];
		text[n] = '\0';
		rc = source_capacity_parse(text, &limit);
		assert(rc == 0 || rc == -1);
		if (rc == -1)
			assert(limit == 12345);
	}
}

int
main(int argc, char **argv)
{
	uint64_t seed;
	unsigned long iterations = argc > 1 ?
	    (unsigned long)strtonum(argv[1], 0, 10000000, NULL) :
	    200000;
	if (argc > 2)
		state = (uint64_t)strtonum(argv[2], 0, LLONG_MAX, NULL) | 1;
	seed = state;
	if (iterations == 0 || iterations > 100000000)
		return 2;
	accounting.mem_minute = (uint64_t)(time(NULL) / 60);
	fuzz_packets(iterations);
	fuzz_source_limit(iterations / 10 + 1);
	struct packet_counters c = counters(NULL, NULL);
	printf("parser fuzz passed: packets=%lu source_limits=%lu seen=%llu "
	       "data=%llu invalid=%llu truncated=%llu reject=%llu "
	       "seed=0x%llx\n",
	    iterations, iterations / 10 + 1, (unsigned long long)c.seen,
	    (unsigned long long)c.data, (unsigned long long)c.invalid,
	    (unsigned long long)c.truncated, (unsigned long long)c.rejected,
	    (unsigned long long)seed);
	return 0;
}
