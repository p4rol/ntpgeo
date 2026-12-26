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
 * The registration ranges: both families, the edges of a range, countries
 * numbered in order, and each error with its line, leaving the table empty.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../src/registry_table.h"

static int
parse(const char *text, struct registry_table *t, char *error, size_t size)
{
	FILE *f = tmpfile();
	int rc;

	assert(f != NULL);
	fputs(text, f);
	rewind(f);
	rc = registry_table_parse(t, f, error, size);
	fclose(f);
	return rc;
}

static const char *
find(const struct registry_table *t, const char *text)
{
	struct sockaddr_in in4;
	struct sockaddr_in6 in6;

	memset(&in4, 0, sizeof(in4));
	memset(&in6, 0, sizeof(in6));
	if (inet_pton(AF_INET, text, &in4.sin_addr) == 1) {
		in4.sin_family = AF_INET;
		return registry_table_country(t,
		    registry_table_lookup(t, (struct sockaddr *)&in4));
	}
	assert(inet_pton(AF_INET6, text, &in6.sin6_addr) == 1);
	in6.sin6_family = AF_INET6;
	return registry_table_country(t,
	    registry_table_lookup(t, (struct sockaddr *)&in6));
}

static void
fails(const char *text, const char *message)
{
	struct registry_table t;
	char error[256];

	assert(parse(text, &t, error, sizeof(error)) == -1);
	if (strstr(error, message) == NULL) {
		fprintf(stderr, "expected \"%s\", got \"%s\"\n", message,
		    error);
		assert(0);
	}
	assert(t.v4 == NULL && t.v6 == NULL && t.country_count == 0);
}

int
main(int argc, char *argv[])
{
	struct registry_table t;
	char error[256];

	/* With a file: load it, as ntpgeo would. */
	if (argc == 2) {
		if (registry_table_load(&t, argv[1], error, sizeof(error)) ==
		    -1) {
			fprintf(stderr, "%s\n", error);
			return 1;
		}
		printf("%zu ranges, %zu countries\n", t.v4_count + t.v6_count,
		    t.country_count);
		registry_table_clear(&t);
		return 0;
	}
	/* Out of order; a count that is not a power of two. */
	assert(parse(REGISTRY_HEADER "\n"
				     "# fetched 2026-10-30T06:13:00Z ranges 5 "
				     "changed 2.5%\n"
				     "5.0.0.0\t5.0.2.255\tNL\n"
				     "1.0.0.0\t1.0.0.255\tAU\n"
				     "2001:db8::\t2001:db8:ffff:ffff:ffff:ffff:"
				     "ffff:ffff\tDE\n"
				     "255.255.255.0\t255.255.255.255\tUS\n"
				     "2a00::\t2a00::ff\tNL\n",
		   &t, error, sizeof(error)) == 0);
	assert(t.v4_count == 3 && t.v6_count == 2 && t.country_count == 4 &&
	    strcmp(t.fetched, "2026-10-30") == 0 &&
	    strcmp(t.changed, "2.5%") == 0);
	/* Countries A to Z: AU, DE, NL, US. */
	assert(strcmp(registry_table_country(&t, 1), "AU") == 0 &&
	    strcmp(registry_table_country(&t, 4), "US") == 0 &&
	    strcmp(registry_table_country(&t, 0), "") == 0 &&
	    strcmp(registry_table_country(&t, 5), "") == 0);
	assert(strcmp(find(&t, "5.0.0.0"), "NL") == 0 &&
	    strcmp(find(&t, "5.0.2.255"), "NL") == 0 &&
	    strcmp(find(&t, "5.0.3.0"), "") == 0 &&
	    strcmp(find(&t, "4.255.255.255"), "") == 0);
	assert(strcmp(find(&t, "1.0.0.7"), "AU") == 0 &&
	    strcmp(find(&t, "0.0.0.1"), "") == 0 &&
	    strcmp(find(&t, "255.255.255.255"), "US") == 0);
	assert(strcmp(find(&t, "2001:db8:1::5"), "DE") == 0 &&
	    strcmp(find(&t, "2a00::ff"), "NL") == 0 &&
	    strcmp(find(&t, "2a00::100"), "") == 0 &&
	    strcmp(find(&t, "::1"), "") == 0);
	registry_table_clear(&t);
	assert(registry_table_lookup(NULL, NULL) == 0);

	fails("", "empty file");
	fails("# something else\n", "line 1: not an ntpgeo-registry 1 file");
	fails(REGISTRY_HEADER "\n", "no ranges");
	fails(REGISTRY_HEADER "\n1.0.0.0\t1.0.0.255\n", "line 2: expected 3");
	fails(REGISTRY_HEADER "\n1.0.0.0\t1.0.0.255\tau\n", "bad country");
	fails(REGISTRY_HEADER "\n1.0.0.0\t1.0.0.255\tAUS\n", "bad country");
	fails(REGISTRY_HEADER "\n1.0.0.9\t1.0.0.1\tAU\n", "line 2: bad range");
	fails(REGISTRY_HEADER "\n1.0.0.0\t::1\tAU\n", "bad range");
	fails(REGISTRY_HEADER "\n1.0.0.0\t1.0.0.255\tAU\n"
			      "1.0.0.128\t1.0.1.0\tNZ\n",
	    "overlap");
	fails(REGISTRY_HEADER "\n2a00::\t2a00::ff\tNL\n"
			      "2a00::ff\t2a00::1ff\tDE\n",
	    "overlap");
	fails(REGISTRY_HEADER "\n1.0.0.0\t1.0.0.255\tAU", "no final newline");
	printf("registry table tests passed: both families, range edges, "
	       "country order, errors\n");
	return 0;
}
