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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#include "../src/peeringdb.h"

/*
 * Deterministic mutation fuzzing of the PeeringDB names parser: random files
 * mixing valid rows with broken fields, bytes and lengths. Links only
 * peeringdb.c; built with UBSan in trap mode and guard-page malloc.
 */
#ifdef NDEBUG
#error "fuzz_peeringdb requires assertions"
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

static void
random_field(char *out, size_t size)
{
	unsigned int p;
	static const char *const pieces[] = {"1", "0", "64498", "4294967295",
	    "4294967296", "-1", "01", "Zeta EX", "NSP", "Cable/DSL/ISP",
	    "Middle East", "Global", "", " ", "\t", "\xc3\xa9", "\r", "#"};
	size_t used = 0;
	unsigned int parts = 1 + (unsigned int)(next() % 3);
	out[0] = '\0';
	for (p = 0; p < parts && used < size - 1; p++) {
		if (next() % 5 == 0) {
			size_t i;
			size_t n =
			    1 + (size_t)(next() % (next() % 8 == 0 ? 200 : 12));
			for (i = 0; i < n && used < size - 1; i++)
				out[used++] = (char)(1 + next() % 255);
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

int
main(int argc, char **argv)
{
	uint64_t seed;
	unsigned long i;
	unsigned long iterations = argc > 1 ?
	    (unsigned long)strtonum(argv[1], 0, 10000000, NULL) :
	    4000;
	unsigned long loaded = 0, rejected = 0;
	char field[512], error[256];
	struct peeringdb_table table;
	if (argc > 2)
		state = (uint64_t)strtonum(argv[2], 0, LLONG_MAX, NULL) | 1;
	seed = state;
	if (iterations == 0 || iterations > 10000000)
		return 2;
	for (i = 0; i < iterations; i++) {
		unsigned int l;
		size_t r;
		int q;
		FILE *f = tmpfile();
		assert(f != NULL);
		/* Version 1, version 2 (with organizations), or none. */
		int orgs = next() % 2 == 0;
		if (next() % 8)
			fputs(orgs ? PEERINGDB_HEADER_ORGS "\n" :
				     PEERINGDB_HEADER "\n",
			    f);
		unsigned int lines = (unsigned int)(next() % 20), asn = 0;
		int broken = next() % 3 == 0;
		for (l = 0; l < lines; l++) {
			unsigned int fields;
			unsigned int k;
			int n;
			if (!broken || next() % 4) {
				asn += 1 + (unsigned int)(next() % 1000);
				static const char *const org[] = {
				    "\t574\tGoogle", "\t\t", "\t7\t",
				    "\t0\tZero", "\t\tName", "\t9\t\x01",
				    "\t4294967296\tBig", ""};
				fprintf(f, "%u\tNetwork %u\t%s\t%s\t%s\t%u%s\n",
				    asn, asn, next() % 2 ? "" : "aka",
				    next() % 3 ? "NSP" : "New Type",
				    next() % 3 ? "Global" : "",
				    1 + (unsigned int)(next() % 99999),
				    !orgs	   ? "" :
				    next() % 4 ? org[next() % 3] :
						 org[next() % 8]);
				continue;
			}
			fields = 1 + (unsigned int)(next() % 8);
			for (k = 0; k < fields; k++) {
				random_field(field, sizeof(field));
				fputs(field, f);
				if (k + 1 < fields)
					fputc('\t', f);
			}
			if (next() % 32 == 0)
				for (n = 0; n < 2000; n++)
					fputc('a', f);
			if (next() % 16)
				fputc('\n', f);
		}
		rewind(f);
		int rc = peeringdb_parse(&table, f, error, sizeof(error));
		fclose(f);
		if (rc == -1) {
			assert(table.count == 0 && table.entries == NULL &&
			    table.pool == NULL && error[0] != '\0');
			rejected++;
			continue;
		}
		loaded++;
		assert(table.count > 0);
		for (r = 0; r < table.count; r++) {
			const struct peeringdb_entry *e = &table.entries[r];
			if (r)
				assert(table.entries[r - 1].asn < e->asn);
			assert(e->asn != 0 && e->id != 0 &&
			    e->type < PEERINGDB_TYPES &&
			    e->scope < PEERINGDB_SCOPES);
			assert(e->name < table.pool_used &&
			    e->aka < table.pool_used &&
			    e->org_name < table.pool_used);
			assert(strlen(peeringdb_org_name(&table, e)) <=
			    PEERINGDB_TEXT_MAX);
			assert(table.columns == 6 || table.columns == 8);
			assert(table.columns == 8 || e->org == 0);
			assert(strlen(peeringdb_name(&table, e)) <=
			    PEERINGDB_TEXT_MAX);
			assert(strlen(peeringdb_aka(&table, e)) <=
			    PEERINGDB_TEXT_MAX);
			assert(peeringdb_find(&table, e->asn) == e);
		}
		for (q = 0; q < 16; q++) {
			const struct peeringdb_entry *hit =
			    peeringdb_find(&table, (uint32_t)next());
			assert(hit == NULL ||
			    (hit >= table.entries &&
				hit < table.entries + table.count));
		}
		peeringdb_clear(&table);
	}
	/* both outcomes must be exercised */
	assert(loaded > 0 && rejected > 0);
	printf("PeeringDB names fuzz passed: files=%lu loaded=%lu rejected=%lu "
	       "seed=0x%llx\n",
	    iterations, loaded, rejected, (unsigned long long)seed);
	return 0;
}
