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
#include <sys/types.h>

#include <net/bpf.h>
#include <arpa/inet.h>

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#include "../src/packet_counters.h"
#include "../src/packet_parse.h"

/*
 * Deterministic mutation fuzzing of the standalone packet parser. Links only
 * packet_parse.c; built with UBSan in trap mode and run with guard-page malloc.
 */
#ifdef NDEBUG
#error "fuzz_packet requires assertions"
#endif

static uint64_t state = UINT64_C(0x452821e638d01377);

static uint64_t
next(void)
{
	state ^= state << 13;
	state ^= state >> 7;
	state ^= state << 17;
	return state;
}

static void
put16(unsigned char *p, size_t value)
{
	p[0] = (unsigned char)(value >> 8);
	p[1] = (unsigned char)value;
}

/* A structurally valid NTP client request for one link type and family. */
static size_t
seed_frame(int dlt, int family, unsigned char *bytes, size_t capacity)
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
		put16(bytes + 12, family == AF_INET ? 0x0800 : 0x86dd);
	}
	if (family == AF_INET) {
		bytes[ip] = 0x45;
		put16(bytes + ip + 2, header + 8 + payload);
		bytes[ip + 9] = 17;
		bytes[ip + 12] = 192;
		bytes[ip + 15] = (unsigned char)next();
	} else {
		bytes[ip] = 0x60;
		put16(bytes + ip + 4, 8 + payload);
		bytes[ip + 6] = 17;
		bytes[ip + 8] = 0x20;
		bytes[ip + 9] = 0x01;
		bytes[ip + 23] = (unsigned char)next();
	}
	udp = ip + header;
	put16(bytes + udp, 49152);
	put16(bytes + udp + 2, 123);
	put16(bytes + udp + 4, 8 + payload);
	bytes[udp + 8] = (unsigned char)(0xc0 | (4 << 3) | 3);
	bytes[udp + 9] = 2;
	if (dlt == DLT_PPP_ETHER)
		put16(bytes + 4, header + 8 + payload + 2);
	return udp + 8 + payload;
}

static void
mutate(unsigned char *bytes, size_t *length, size_t capacity)
{
	unsigned int r;
	static const unsigned char interesting[] = {0x00, 0x01, 0x05, 0x06,
	    0x11, 0x2b, 0x2c, 0x33, 0x3c, 0x45, 0x46, 0x4f, 0x60, 0x7b, 0x7f,
	    0x80, 0x86, 0xdd, 0xfe, 0xff, 0x26, 0x27, 0xe6, 0xe7, 0x23, 0x24};
	unsigned int rounds = 1 + (unsigned int)(next() % 8);
	for (r = 0; r < rounds; r++) {
		size_t at = *length ? (size_t)(next() % *length) : 0;
		switch (next() % 7) {
		case 0:
			if (*length)
				bytes[at] ^=
				    (unsigned char)(1U << (next() % 8));
			break;
		case 1:
			if (*length)
				bytes[at] =
				    interesting[next() % sizeof(interesting)];
			break;
		case 2:
			if (*length)
				bytes[at] = (unsigned char)next();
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
					bytes[*length + i] =
					    (unsigned char)next();
				*length += grow;
			}
			break;
		case 5:
			if (*length >= 2)
				put16(bytes + at % (*length - 1),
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

static void
check(const struct packet_parse *r, enum packet_outcome outcome)
{
	assert(outcome == r->outcome);
	assert((int)outcome >= (int)PACKET_REJECT &&
	    (int)outcome <= (int)PACKET_CAPTURE_TRUNCATED);
	if (outcome == PACKET_REJECT || outcome == PACKET_INVALID)
		assert(r->reasons != 0);
	if (r->recognized)
		assert(r->source.sa.sa_family == AF_INET ||
		    r->source.sa.sa_family == AF_INET6);
	if (outcome == PACKET_DATA || outcome == PACKET_CONTROL ||
	    outcome == PACKET_PRIVATE) {
		assert(r->recognized && r->reasons == 0);
		assert(r->version >= 1 && r->version <= 4);
		if (outcome == PACKET_DATA)
			assert(
			    r->mode >= 1 && r->mode <= 5 && r->stratum <= 16);
		else
			assert(
			    r->mode == (outcome == PACKET_CONTROL ? 6U : 7U));
	}
	if (outcome == PACKET_INVALID || outcome == PACKET_TRUNCATED)
		assert(r->recognized);
}

int
main(int argc, char **argv)
{
	uint64_t seed;
	unsigned long i;
	int o;
	static const int dlts[] = {DLT_PPP_ETHER, DLT_PPP, DLT_LOOP, DLT_EN10MB,
	    9999};
	static unsigned char bytes[2048];
	unsigned long iterations = argc > 1 ?
	    (unsigned long)strtonum(argv[1], 0, 10000000, NULL) :
	    200000;
	unsigned long counts[8] = {0};
	struct packet_counters totals = {0};
	if (argc > 2)
		state = (uint64_t)strtonum(argv[2], 0, LLONG_MAX, NULL) | 1;
	seed = state;
	if (iterations == 0 || iterations > 100000000)
		return 2;
	for (i = 0; i < iterations; i++) {
		size_t wire;
		size_t b;
		int dlt = dlts[next() % 5],
		    family = next() % 2 ? AF_INET : AF_INET6;
		size_t length = seed_frame(dlt == 9999 ? DLT_EN10MB : dlt,
		    family, bytes, sizeof(bytes));
		struct packet_parse first, again;
		if (i % 8 != 0)
			/* keep some valid seeds */
			mutate(bytes, &length, sizeof(bytes));
		wire = next() % 8 ? length : length + (size_t)(next() % 4096);
		if (next() % 16 == 0 && wire > 0)
			wire--; /* declared shorter than captured */
		enum packet_outcome outcome =
		    packet_parse(dlt, bytes, length, wire, &first);
		check(&first, outcome);
		assert(
		    packet_parse(dlt, bytes, length, wire, &again) == outcome);
		assert(memcmp(&first, &again, sizeof(first)) ==
		    /* pure and deterministic */
		    0);
		counts[outcome + 1]++;
		packet_counters_begin(&totals, length < wire);
		packet_counters_parse(&totals, &first);
		packet_counters_outcome(&totals, outcome);
		/*
		 * Raw NTP header decoding over arbitrary capture and wire
		 * lengths.
		 */
		size_t cap = (size_t)(next() % 96),
		       wirelen = next() % 2 ? cap : (size_t)(next() % 1024);
		for (b = 0; b < cap; b++)
			bytes[b] = (unsigned char)next();
		memset(&first, 0, sizeof(first));
		outcome = packet_parse_ntp(bytes, cap, wirelen, &first);
		assert(outcome >= PACKET_DATA && outcome <= PACKET_TRUNCATED);
		if (outcome == PACKET_INVALID)
			assert(first.reasons != 0);
	}
	assert(packet_parse(DLT_EN10MB, NULL, 0, 0,
		   &(struct packet_parse){0}) == PACKET_REJECT);
	/*
	 * The counters agree with the fuzzer's own tally and every identity
	 * holds.
	 */
	assert(packet_counters_gap(&totals) == 0 && totals.seen == iterations);
	assert(totals.rejected == counts[0] && totals.ignored == counts[1] &&
	    totals.data == counts[2]);
	assert(totals.control == counts[3] &&
	    totals.private_msgs == counts[4] && totals.invalid == counts[5]);
	assert(totals.truncated == counts[6] &&
	    totals.capture_truncated == counts[7]);
	/*
	 * Every outcome class must be reached, or the fuzzer is not exercising
	 * the parser.
	 */
	for (o = 0; o < 8; o++)
		assert(counts[o] > 0);
	printf("packet fuzz passed: iterations=%lu reject=%lu ignored=%lu "
	       "data=%lu control=%lu private=%lu invalid=%lu truncated=%lu "
	       "capture-truncated=%lu seed=0x%llx\n",
	    iterations, counts[0], counts[1], counts[2], counts[3], counts[4],
	    counts[5], counts[6], counts[7], (unsigned long long)seed);
	return 0;
}
