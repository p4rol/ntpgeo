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
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/registry_table.h"

/*
 * Deterministic mutation fuzzing of the registration ranges parser: ranges
 * reversed, equal, touching and overlapping, families mixed on a line, bad
 * country codes and lengths. An accepted table must be sorted and disjoint
 * and answer every lookup as a linear scan would. Built with UBSan in trap
 * mode and run with guard-page malloc.
 */
#ifdef NDEBUG
#error "fuzz_registry_table requires assertions"
#endif

static uint64_t state = UINT64_C(0xd1b54a32d192ed03);

static uint64_t
next(void)
{
	state ^= state << 13;
	state ^= state >> 7;
	state ^= state << 17;
	return state;
}

static const char *
random_code(void)
{
	static const char *const codes[] = {"US", "NL", "DE", "EU", "AP", "ZZ",
	    "us", "USA", "U", "", "1A", "\xc3\xa9"};

	return next() % 6 ? codes[next() % 6] : codes[next() % 12];
}

static void
random_range(char *first, char *last, size_t size)
{
	unsigned int a, b;

	if (next() % 2) {
		a = (unsigned int)(next() % 4096);
		b = next() % 8 == 0 ? a - (unsigned int)(next() % 4) :
				      a + (unsigned int)(next() % 64);
		snprintf(first, size, "10.0.%u.%u", a / 256 % 256, a % 256);
		snprintf(last, size, "10.0.%u.%u", b / 256 % 256, b % 256);
	} else {
		a = (unsigned int)(next() % 4096);
		b = next() % 8 == 0 ? a - 1 : a + (unsigned int)(next() % 64);
		snprintf(first, size, "2001:db8::%x", a);
		snprintf(last, size, "2001:db8::%x", b);
	}
	if (next() % 16 == 0)
		strlcpy(last, next() % 2 ? "::1" : "not an address", size);
}

/* Order, codes and lookups of an accepted table. */
static void
check_table(const struct registry_table *t)
{
	struct sockaddr_in in4;
	struct sockaddr_in6 in6;
	size_t i, want;
	int q;

	assert(t->country_count > 0 &&
	    t->country_count <= REGISTRY_COUNTRIES_MAX);
	for (i = 0; i < t->country_count; i++)
		assert(strlen(t->countries[i]) == 2 &&
		    t->countries[i][0] >= 'A' && t->countries[i][0] <= 'Z' &&
		    t->countries[i][1] >= 'A' && t->countries[i][1] <= 'Z' &&
		    (i == 0 || strcmp(t->countries[i - 1], t->countries[i]) <
			    0));
	for (i = 0; i < t->v4_count; i++)
		assert(t->v4[i].first <= t->v4[i].last &&
		    t->v4[i].country < t->country_count &&
		    (i == 0 || t->v4[i - 1].last < t->v4[i].first));
	for (i = 0; i < t->v6_count; i++)
		assert(memcmp(t->v6[i].first, t->v6[i].last, 16) <= 0 &&
		    t->v6[i].country < t->country_count &&
		    (i == 0 ||
			memcmp(t->v6[i - 1].last, t->v6[i].first, 16) < 0));
	memset(&in4, 0, sizeof(in4));
	memset(&in6, 0, sizeof(in6));
	in4.sin_family = AF_INET;
	in6.sin6_family = AF_INET6;
	for (q = 0; q < 64; q++) {
		uint32_t a = (uint32_t)0x0a000000 | (uint32_t)(next() % 5000);

		in4.sin_addr.s_addr = htonl(a);
		for (want = 0, i = 0; i < t->v4_count; i++)
			if (t->v4[i].first <= a && a <= t->v4[i].last)
				want = (size_t)t->v4[i].country + 1;
		assert(registry_table_lookup(t, (struct sockaddr *)&in4) ==
		    want);
		assert(inet_pton(AF_INET6, "2001:db8::", &in6.sin6_addr) == 1);
		in6.sin6_addr.s6_addr[14] = (uint8_t)(next() % 20);
		in6.sin6_addr.s6_addr[15] = (uint8_t)next();
		for (want = 0, i = 0; i < t->v6_count; i++)
			if (memcmp(t->v6[i].first, in6.sin6_addr.s6_addr,
				16) <= 0 &&
			    memcmp(in6.sin6_addr.s6_addr, t->v6[i].last, 16) <=
				0)
				want = (size_t)t->v6[i].country + 1;
		assert(registry_table_lookup(t, (struct sockaddr *)&in6) ==
		    want);
	}
}

static void
write_file(FILE *f)
{
	char first[64], last[64];
	unsigned int lines = (unsigned int)(next() % 30), l, n;
	int broken = next() % 3 == 0;

	fputs(next() % 10 ? REGISTRY_HEADER "\n" : "# ntpgeo-registry 2\n", f);
	if (next() % 2)
		fputs("# fetched 2026-10-31T06:13:00Z ranges 1 registries 5\n",
		    f);
	for (l = 0; l < lines; l++) {
		random_range(first, last, sizeof(first));
		fprintf(f, "%s\t%s\t%s", first, last,
		    broken ? random_code() : "US");
		if (broken && next() % 8 == 0)
			fputs("\tmore", f);
		if (next() % 40 == 0)
			for (n = 0; n < 200; n++)
				fputc('9', f);
		if (!broken || next() % 16)
			fputc('\n', f);
	}
}

int
main(int argc, char **argv)
{
	struct registry_table t;
	unsigned long i, iterations = argc > 1 ?
	    (unsigned long)strtonum(argv[1], 0, 10000000, NULL) :
	    4000;
	unsigned long loaded = 0, rejected = 0;
	uint64_t seed;
	char error[256];
	FILE *f;

	if (argc > 2)
		state = (uint64_t)strtonum(argv[2], 0, LLONG_MAX, NULL) | 1;
	seed = state;
	if (iterations == 0)
		return 2;
	for (i = 0; i < iterations; i++) {
		assert((f = tmpfile()) != NULL);
		write_file(f);
		rewind(f);
		error[0] = '\0';
		if (registry_table_parse(&t, f, error, sizeof(error)) == -1) {
			assert(t.v4 == NULL && t.v6 == NULL &&
			    t.country_count == 0 && error[0] != '\0');
			rejected++;
		} else {
			check_table(&t);
			registry_table_clear(&t);
			loaded++;
		}
		fclose(f);
	}
	printf("registry parser fuzzing passed: %lu files (%lu loaded, %lu "
	       "rejected), seed %llu\n",
	    iterations, loaded, rejected, (unsigned long long)seed);
	return 0;
}
