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

#include "../src/peeringdb.h"

/*
 * The PeeringDB names file: strict parsing, every rejection, lookups, and an
 * empty table after any error.
 */

static int
parse(const char *text, struct peeringdb_table *t, char *error, size_t size)
{
	FILE *f = tmpfile();
	assert(f != NULL);
	fputs(text, f);
	rewind(f);
	int rc = peeringdb_parse(t, f, error, size);
	fclose(f);
	return rc;
}

static void
rejects(const char *text, const char *message)
{
	struct peeringdb_table t;
	char error[256] = "";
	assert(parse(text, &t, error, sizeof(error)) == -1);
	assert(t.count == 0 && t.entries == NULL && t.pool == NULL);
	if (strstr(error, message) == NULL) {
		fprintf(stderr, "expected \"%s\" in \"%s\"\n", message, error);
		abort();
	}
}

#define HEADER "# ntpgeo-peeringdb 1\n"

static void
test_valid(void)
{
	const struct peeringdb_entry *e;
	unsigned int asn;
	struct peeringdb_table t;
	char error[256] = "";
	const char *text =
	    HEADER "# fetched 2026-10-27T04:17:00Z networks 4 source "
		   "https://www.peeringdb.com/api/net\n"
		   "64496\tBluenet Communications Co (B.Simple "
		   "EX)\t\tCable/DSL/ISP\tGlobal\t11\n"
		   "64497\tSigma Fibre Link\tQuantumnet\t\tNot Disclosed\t12\n"
		   "64498\tZeta EX\t\tCable/DSL/ISP\tMiddle East\t2001\n"
		   "4294967295\t\tLast\tSomething New\tSomewhere\t4294967295\n";
	assert(parse(text, &t, error, sizeof(error)) == 0);
	assert(t.count == 4 && strcmp(t.fetched, "2026-10-27") == 0);
	e = peeringdb_find(&t, 64498);
	assert(e != NULL && e->id == 2001 &&
	    strcmp(peeringdb_name(&t, e), "Zeta EX") == 0);
	assert(strcmp(peeringdb_type_name(e->type), "Cable/DSL/ISP") == 0);
	assert(strcmp(peeringdb_scope_name(e->scope), "Middle East") == 0);
	e = peeringdb_find(&t, 64497);
	assert(e != NULL && strcmp(peeringdb_aka(&t, e), "Quantumnet") == 0 &&
	    e->type == PEERINGDB_TYPE_NONE);
	e = peeringdb_find(&t, 64496);
	assert(e != NULL && e == &t.entries[0]);
	e = peeringdb_find(&t, 4294967295U);
	assert(e != NULL && e->type == PEERINGDB_TYPE_OTHER &&
	    e->scope == PEERINGDB_SCOPE_OTHER);
	assert(strcmp(peeringdb_name(&t, e), "") == 0 &&
	    strcmp(peeringdb_type_name(e->type), "other") == 0);
	assert(peeringdb_find(&t, 1) == NULL &&
	    peeringdb_find(&t, 42960) == NULL &&
	    peeringdb_find(&t, 42962) == NULL);
	assert(peeringdb_find(NULL, 64498) == NULL);
	assert(strcmp(peeringdb_name(NULL, NULL), "") == 0);
	peeringdb_clear(&t);
	assert(t.count == 0 && t.entries == NULL);
	/* A long valid file grows the arrays and the text pool. */
	FILE *f = tmpfile();
	assert(f != NULL);
	fputs(HEADER, f);
	for (asn = 1; asn <= 40000; asn++)
		fprintf(f,
		    "%u\tNetwork number %u with a longer name\taka "
		    "%u\tNSP\tRegional\t%u\n",
		    asn, asn, asn, asn + 7);
	rewind(f);
	assert(peeringdb_parse(&t, f, error, sizeof(error)) == 0 &&
	    t.count == 40000 && t.fetched[0] == '\0');
	fclose(f);
	e = peeringdb_find(&t, 39999);
	assert(e != NULL &&
	    strcmp(peeringdb_name(&t, e),
		"Network number 39999 with a longer name") == 0 &&
	    e->id == 40006);
	peeringdb_clear(&t);
}

/* Version 2: each network with its organization, or none. */
static void
test_organizations(void)
{
	const struct peeringdb_entry *e;
	struct peeringdb_table t;
	char error[256] = "";

	static const char text[] = PEERINGDB_HEADER_ORGS "\n"
	    "15169\tGoogle LLC\t\tContent\tGlobal\t433\t574\tGoogle LLC\n"
	    "36040\tYouTube\t\tContent\tGlobal\t900\t574\tGoogle LLC\n"
	    "64500\tAlone\t\tNSP\tGlobal\t901\t\t\n";

	assert(parse(text, &t, error, sizeof(error)) == 0);
	assert(t.count == 3 && t.columns == 8);
	e = peeringdb_find(&t, 36040);
	assert(e != NULL && e->org == 574 &&
	    strcmp(peeringdb_org_name(&t, e), "Google LLC") == 0 &&
	    strcmp(peeringdb_name(&t, e), "YouTube") == 0);
	e = peeringdb_find(&t, 64500);
	assert(e != NULL && e->org == 0 &&
	    strcmp(peeringdb_org_name(&t, e), "") == 0);
	peeringdb_clear(&t);
	/* Version 1 has no organizations. */
	assert(parse(HEADER "1\tA\t\tNSP\tGlobal\t1\n", &t, error,
		   sizeof(error)) == 0);
	assert(t.columns == 6 && t.entries[0].org == 0 &&
	    strcmp(peeringdb_org_name(&t, &t.entries[0]), "") == 0);
	peeringdb_clear(&t);
}

static void
test_rejections(void)
{
	rejects("", "empty file");
	rejects("# ntpgeo-peeringdb 3\n1\tA\t\tNSP\tGlobal\t1\n", "line 1");
	rejects(PEERINGDB_HEADER_ORGS "\n1\tA\t\tNSP\tGlobal\t1\n",
	    "8 tab-separated fields");
	rejects(PEERINGDB_HEADER_ORGS "\n1\tA\t\tNSP\tGlobal\t1\t0\tOrg\n",
	    "bad organisation");
	rejects(PEERINGDB_HEADER_ORGS "\n1\tA\t\tNSP\tGlobal\t1\t\tOrg\n",
	    "bad organisation");
	rejects(PEERINGDB_HEADER_ORGS "\n1\tA\t\tNSP\tGlobal\t1\t5\tO\x01\n",
	    "bad organisation");
	rejects("1\tA\t\tNSP\tGlobal\t1\n", "line 1");
	rejects(HEADER, "no networks");
	rejects(HEADER "# only comments\n", "no networks");
	rejects(HEADER "1\tA\t\tNSP\tGlobal\n", "6 tab-separated fields");
	rejects(HEADER "1\tA\t\tNSP\tGlobal\t1\textra\n",
	    "6 tab-separated fields");
	rejects(HEADER "0\tA\t\tNSP\tGlobal\t1\n", "bad ASN");
	rejects(HEADER "01\tA\t\tNSP\tGlobal\t1\n", "bad ASN");
	rejects(HEADER "4294967296\tA\t\tNSP\tGlobal\t1\n", "bad ASN");
	rejects(HEADER "-1\tA\t\tNSP\tGlobal\t1\n", "bad ASN");
	rejects(HEADER " 1\tA\t\tNSP\tGlobal\t1\n", "bad ASN");
	rejects(HEADER "2\tA\t\tNSP\tGlobal\t1\n1\tB\t\tNSP\tGlobal\t2\n",
	    "line 3: ASN 1 out of order");
	rejects(HEADER "2\tA\t\tNSP\tGlobal\t1\n2\tB\t\tNSP\tGlobal\t2\n",
	    "repeated");
	rejects(HEADER "1\tCaf\xc3\xa9\t\tNSP\tGlobal\t1\n",
	    "not printable ASCII");
	rejects(HEADER "1\tA\tB\x01\tNSP\tGlobal\t1\n", "not printable ASCII");
	rejects(HEADER "1\tA\t\tNSP\tGlobal\t1\r\n", "bad PeeringDB id");
	rejects(HEADER "1\tA\t\tNSP\tGlobal\t0\n", "bad PeeringDB id");
	rejects(HEADER "1\tA\t\tN\x7fSP\tGlobal\t1\n", "bad type or scope");
	rejects(HEADER "1\tA\t\tNSP\tGlobal\t1", "no final newline");
	char line[700];
	memset(line, 'x', sizeof(line));
	memcpy(line, "1\t", 2);
	line[sizeof(line) - 2] = '\n';
	line[sizeof(line) - 1] = '\0';
	char text[800];
	snprintf(text, sizeof(text), HEADER "%s", line);
	rejects(text, "too long");
	char name[160];
	memset(name, 'n', 101);
	name[101] = '\0';
	snprintf(text, sizeof(text), HEADER "1\t%s\t\tNSP\tGlobal\t1\n", name);
	rejects(text, "too long or not printable");
	name[100] = '\0';
	snprintf(text, sizeof(text), HEADER "1\t%s\t\tNSP\tGlobal\t1\n", name);
	struct peeringdb_table t;
	char error[256];
	assert(parse(text, &t, error, sizeof(error)) == 0 &&
	    strlen(peeringdb_name(&t, &t.entries[0])) == 100);
	peeringdb_clear(&t);
	/* load reports the path. */
	assert(peeringdb_load(&t, "/nonexistent/ntpgeo-peeringdb.tsv", error,
		   sizeof(error)) == -1);
	assert(strstr(error, "/nonexistent/ntpgeo-peeringdb.tsv") != NULL &&
	    t.count == 0);
}

int
main(int argc, char **argv)
{
	/*
	 * With a file: parse it, as the helper test does with the helper's
	 * output.
	 */
	if (argc > 1) {
		struct peeringdb_table t;
		char error[256];
		if (peeringdb_load(&t, argv[1], error, sizeof(error)) == -1) {
			fprintf(stderr, "%s\n", error);
			return 1;
		}
		printf("%zu networks\n", t.count);
		peeringdb_clear(&t);
		return 0;
	}
	test_valid();
	test_rejections();
	test_organizations();
	puts("PeeringDB names tests passed: parsing, lookups, categories, "
	     "every rejection, empty table after errors");
	return 0;
}
