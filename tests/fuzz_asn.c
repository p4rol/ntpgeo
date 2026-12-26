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
#include <netinet/in.h>
#include <arpa/inet.h>

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#include "../src/asn_table.h"

/*
 * Deterministic mutation fuzzing of the standalone ASN table parser: random
 * TSV files with boundary values, long rows and broken fields. Links only
 * asn_table.c; built with UBSan in trap mode and guard-page malloc.
 */
#ifdef NDEBUG
#error "fuzz_asn requires assertions"
#endif

static uint64_t state = UINT64_C(0x13198a2e03707344);

static uint64_t
next(void)
{
	state ^= state << 13;
	state ^= state >> 7;
	state ^= state << 17;
	return state;
}

/* What may reach the tables, whatever the file said. */
static void
check_text(const struct asn_range *range)
{
	const char *s;
	assert(strcmp(range->country, "??") == 0 ||
	    (range->country[0] >= 'A' && range->country[0] <= 'Z' &&
		range->country[1] >= 'A' && range->country[1] <= 'Z' &&
		range->country[2] == '\0'));
	for (s = range->org; *s != '\0'; s++)
		assert((unsigned char)*s >= 0x20 && *s != 0x7f);
}

static void
random_field(char *out, size_t size)
{
	unsigned int p;
	static const char *const pieces[] = {"1.2.3.4", "255.255.255.255",
	    "0.0.0.0", "::", "::1", "2001:db8::", "2001:db8::ffff",
	    "fe80::1%em0", "1.2.3", "64512", "0", "4294967295", "4294967296",
	    "-1", "US", "us", "None", "X", "Example Org", "", "\t", " ",
	    "\033[", "\177", "12", "\303\251"};
	size_t used = 0;
	unsigned int parts = 1 + (unsigned int)(next() % 3);
	out[0] = '\0';
	for (p = 0; p < parts && used < size - 1; p++) {
		if (next() % 6 == 0) {
			size_t i;
			size_t n =
			    1 + (size_t)(next() % (next() % 8 == 0 ? 300 : 12));
			for (i = 0; i < n && used < size - 1; i++)
				out[used++] = (char)(32 + next() % 95);
			out[used] = '\0';
		} else
			used = strlcat(out,
			    pieces[next() %
				(sizeof(pieces) / sizeof(pieces[0]))],
			    size);
		if (used >= size)
			used = size - 1;
	}
}

/*
 * A well-formed row, so loaded tables and lookups are exercised; or one
 * well formed but for hostile text, which must not load.
 */
static void
good_row(FILE *f)
{
	unsigned int a = (unsigned int)(next() % 256),
		     b = a + (unsigned int)(next() % (256 - a));
	int hostile = (int)(next() % 2);
	if (next() % 4 == 0)
		fprintf(f, "203.0.113.0\t203.0.113.255\t%u\t%s\t%s\n",
		    (unsigned int)(next() % 70000),
		    hostile ? "\033[" : "US",
		    hostile ? "Org" : next() % 2 ? "Org\033[2J" : "Org\177");
	else if (next() % 2)
		fprintf(f, "198.51.%u.0\t198.51.%u.255\t%u\t%s\tOrg %u\n", a, b,
		    (unsigned int)(next() % 70000),
		    next() % 4 ? "US" : "None", a);
	else
		fprintf(f,
		    "2001:db8:%x::\t2001:db8:%x::ffff\t%u\tGB\tOrg6\n", a, b,
		    (unsigned int)(1 + next() % 70000));
}

int
main(int argc, char **argv)
{
	uint64_t seed;
	unsigned long i;
	unsigned long iterations = argc > 1 ?
	    (unsigned long)strtonum(argv[1], 0, 10000000, NULL) :
	    4000;
	unsigned long loaded = 0, empty = 0;
	char field[512];
	struct asn_table table = {0};
	if (argc > 2)
		state = (uint64_t)strtonum(argv[2], 0, LLONG_MAX, NULL) | 1;
	seed = state;
	if (iterations == 0 || iterations > 10000000)
		return 2;
	for (i = 0; i < iterations; i++) {
		unsigned int lines;
		unsigned int l;
		size_t r;
		int q;
		FILE *f = tmpfile();
		assert(f != NULL);
		lines = (unsigned int)(next() % 24);
		for (l = 0; l < lines; l++) {
			unsigned int k;
			int n;
			unsigned int fields = 3 + (unsigned int)(next() % 5);
			if (next() % 3 == 0) {
				good_row(f);
				continue;
			}
			for (k = 0; k < fields; k++) {
				random_field(field, sizeof(field));
				fputs(field, f);
				if (k + 1 < fields)
					fputc(next() % 16 ? '\t' : ' ', f);
			}
			if (next() % 32 == 0)
				for (n = 0; n < 5000; n++)
					fputc('a', f); /* overlong row */
			if (next() % 16)
				fputc(next() % 8 ? '\n' : '\r', f);
			if (next() % 8 == 0)
				fputs("\n", f);
		}
		rewind(f);
		int rc = asn_table_parse(&table, f);
		fclose(f);
		assert(rc == ASN_TABLE_OK || rc == ASN_TABLE_EMPTY);
		if (rc == ASN_TABLE_EMPTY) {
			assert(table.count == 0 && table.ranges == NULL);
			empty++;
		} else
			loaded++;
		for (r = 0; r < table.count; r++) {
			const struct asn_range *range = &table.ranges[r];
			size_t width = range->family == AF_INET ? 4 : 16;
			assert(range->family == AF_INET ||
			    range->family == AF_INET6);
			assert(memcmp(range->start, range->end, width) <= 0);
			assert(memchr(range->org, '\0', sizeof(range->org)) !=
			    NULL);
			assert(memchr(range->country, '\0',
				   sizeof(range->country)) != NULL);
			check_text(range);
			if (r)
				assert(asn_range_cmp(&table.ranges[r - 1],
					   range) <= 0);
		}
		for (q = 0; q < 16; q++) {
			const struct asn_range *hit;
			struct sockaddr_storage ss;
			memset(&ss, 0, sizeof(ss));
			if (next() % 2) {
				struct sockaddr_in *in =
				    (struct sockaddr_in *)&ss;
				in->sin_family = AF_INET;
				in->sin_addr.s_addr = (in_addr_t)next();
			} else {
				int b;
				struct sockaddr_in6 *in6 =
				    (struct sockaddr_in6 *)&ss;
				in6->sin6_family = AF_INET6;
				for (b = 0; b < 16; b++)
					in6->sin6_addr.s6_addr[b] =
					    (uint8_t)next();
			}
			hit = asn_table_lookup(&table, (struct sockaddr *)&ss);
			assert(hit == NULL ||
			    (hit >= table.ranges &&
				hit < table.ranges + table.count));
		}
	}
	asn_table_clear(&table);
	assert(loaded > 0 && empty > 0); /* both outcomes must be exercised */
	printf("ASN table fuzz passed: files=%lu loaded=%lu empty=%lu "
	       "seed=0x%llx\n",
	    iterations, loaded, empty, (unsigned long long)seed);
	return 0;
}
