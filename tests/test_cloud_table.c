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
 * The cloud ranges table on its own: a file with nested prefixes in both
 * families, the longest match, regions and counts, and each error with its
 * line number.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/cloud_table.h"

static int
parse(const char *text, struct cloud_table *t, char *error, size_t size)
{
	/* fmemopen(3) takes no empty buffer. */
	FILE *f = text[0] == '\0' ? fopen("/dev/null", "r") :
				    fmemopen((void *)(uintptr_t)text,
					strlen(text), "r");
	int rc;

	assert(f != NULL);
	rc = cloud_table_parse(t, f, error, size);
	fclose(f);
	return rc;
}

static const struct cloud_entry *
find(const struct cloud_table *t, const char *text)
{
	struct sockaddr_in in4;
	struct sockaddr_in6 in6;

	memset(&in4, 0, sizeof(in4));
	memset(&in6, 0, sizeof(in6));
	if (inet_pton(AF_INET, text, &in4.sin_addr) == 1) {
		in4.sin_family = AF_INET;
		return cloud_table_lookup(t, (struct sockaddr *)&in4);
	}
	assert(inet_pton(AF_INET6, text, &in6.sin6_addr) == 1);
	in6.sin6_family = AF_INET6;
	return cloud_table_lookup(t, (struct sockaddr *)&in6);
}

/* Zero the bits past length. */
static void
mask(uint8_t *address, size_t length)
{
	size_t j, bits;

	for (j = 0; j < 16; j++) {
		bits = length > j * 8 ? length - j * 8 : 0;
		if (bits < 8)
			address[j] &= (uint8_t)~(0xffU >> bits);
	}
}

/* An address with few distinct high bits, so random prefixes meet. */
static void
random_address(uint8_t *address)
{
	size_t j;

	address[0] = (uint8_t)arc4random_uniform(2);
	address[1] = (uint8_t)arc4random_uniform(4);
	address[2] = (uint8_t)arc4random_uniform(4);
	for (j = 3; j < 16; j++)
		address[j] = arc4random_uniform(3) == 0 ? 0xff :
							 (uint8_t)arc4random();
}

/* The longest prefix holding the address, prefix by prefix. */
static const struct cloud_entry *
longest(const struct cloud_table *t, int family, const uint8_t *address)
{
	const struct cloud_entry *want = NULL;
	uint8_t masked[16];
	size_t i;

	for (i = 0; i < t->count; i++) {
		const struct cloud_entry *c = &t->entries[i];

		memcpy(masked, address, sizeof(masked));
		mask(masked, c->length);
		if (c->family == family &&
		    memcmp(masked, c->address, family == AF_INET ? 4 : 16) ==
			0 &&
		    (want == NULL || c->length > want->length))
			want = c;
	}
	return want;
}

/* Up to 40 random prefixes, each once, as a kinds file. */
static void
random_table(char *text, size_t size)
{
	uint8_t address[16];
	char line[128], key[80], printed[INET6_ADDRSTRLEN];
	size_t i, used, length;
	int family;

	used = (size_t)snprintf(text, size, "%s\n", CLOUD_HEADER);
	for (i = 0; i < 40; i++) {
		family = arc4random_uniform(2) ? AF_INET6 : AF_INET;
		random_address(address);
		length = arc4random_uniform(family == AF_INET ? 33 : 129);
		if (arc4random_uniform(8) == 0)
			length = family == AF_INET ? 32 : 128;
		mask(address, length);
		inet_ntop(family, address, printed, sizeof(printed));
		snprintf(key, sizeof(key), "\n%s/%zu\t", printed, length);
		if (strstr(text, key) != NULL)
			continue;
		snprintf(line, sizeof(line), "%s/%zu\taws\tr%zu\n", printed,
		    length, i);
		used += strlcpy(text + used, line, size - used);
	}
}

/*
 * Random nested and neighbouring prefixes in both families, each address
 * looked up against every prefix: the flattened table must find the
 * longest.
 */
static void
random_prefixes(void)
{
	static char text[64 * 1024];
	struct cloud_table t;
	struct sockaddr_in in4;
	struct sockaddr_in6 in6;
	uint8_t address[16];
	char error[256];
	int round, k;

	memset(&in4, 0, sizeof(in4));
	memset(&in6, 0, sizeof(in6));
	in4.sin_family = AF_INET;
	in6.sin6_family = AF_INET6;
	for (round = 0; round < 200; round++) {
		random_table(text, sizeof(text));
		assert(parse(text, &t, error, sizeof(error)) == 0);
		for (k = 0; k < 2000; k++) {
			random_address(address);
			memcpy(&in4.sin_addr, address, 4);
			memcpy(&in6.sin6_addr, address, 16);
			assert(cloud_table_lookup(&t,
				   (struct sockaddr *)&in4) ==
			    longest(&t, AF_INET, address));
			assert(cloud_table_lookup(&t,
				   (struct sockaddr *)&in6) ==
			    longest(&t, AF_INET6, address));
		}
		cloud_table_clear(&t);
	}
}

static void
fails(const char *text, const char *message)
{
	struct cloud_table t;
	char error[256];

	assert(parse(text, &t, error, sizeof(error)) == -1);
	if (strstr(error, message) == NULL) {
		fprintf(stderr, "expected \"%s\", got \"%s\"\n", message,
		    error);
		assert(0);
	}
	assert(t.count == 0 && t.entries == NULL);
}

/* A version 1 file: the 23 kinds built in, in their numbering. */
static void
builtin_names(const struct cloud_table *t)
{
	assert(t->kind_count == CLOUD_BUILTIN_KINDS - 1 &&
	    cloud_kind_slots(t) == CLOUD_BUILTIN_KINDS);
	assert(strcmp(cloud_kind_category(t, CLOUD_AWS), "cloud") == 0 &&
	    strcmp(cloud_kind_category(t, CLOUD_CLOUDFLARE), "cdn") == 0 &&
	    strcmp(cloud_kind_category(t, CLOUD_FASTLY), "cdn") == 0 &&
	    strcmp(cloud_kind_category(t, CLOUD_STARLINK), "satellite") == 0 &&
	    strcmp(cloud_kind_category(t, CLOUD_GPTBOT), "crawler") == 0 &&
	    strcmp(cloud_kind_category(t, CLOUD_TOR), "tor") == 0 &&
	    strcmp(cloud_kind_category(t, CLOUD_HUAWEI), "hosting") == 0 &&
	    strcmp(cloud_kind_category(t, CLOUD_NONE), "") == 0);
	assert(strcmp(cloud_kind_key(t, CLOUD_GOOGLEBOT), "googlebot") == 0 &&
	    strcmp(cloud_kind_name(t, CLOUD_BINGBOT), "Bingbot") == 0 &&
	    strcmp(cloud_kind_name(t, CLOUD_AZURE), "Azure") == 0 &&
	    cloud_kind_name(t, CLOUD_NONE)[0] == '\0' &&
	    cloud_kind_name(t, CLOUD_BUILTIN_KINDS)[0] == '\0');
	assert(cloud_table_find_kind(t, "drop") == CLOUD_DROP &&
	    cloud_table_find_kind(t, "ibm") == CLOUD_NONE &&
	    cloud_kind_credit(t, CLOUD_DROP)[0] == '\0' &&
	    cloud_kind_credit(t, CLOUD_AWS)[0] == '\0');
}

/* "# kind" lines: a file of n kinds k0 ... k(n-1), one prefix of the last. */
static char *
many_kinds(size_t n)
{
	size_t size = n * 40 + 64, used, i;
	char *text = malloc(size);

	assert(text != NULL);
	used = (size_t)snprintf(text, size, "%s\n", CLOUD_HEADER_V2);
	for (i = 0; i < n; i++)
		used += (size_t)snprintf(text + used, size - used,
		    "# kind k%zu\tKind %zu\thosting\n", i, i);
	snprintf(text + used, size - used, "9.0.0.0/8\tk%zu\t-\n", n - 1);
	return text;
}

/* Each declaration a version 2 file may not have. */
static void
declaration_errors(void)
{
	fails(CLOUD_HEADER_V2 "\n9.0.0.0/8\taws\t-\n", "no kinds declared");
	fails(CLOUD_HEADER_V2 "\n# kind aws\tAWS\tcloud\n9.0.0.0/8\taws\t-\n"
			      "# kind ovh\tOVH\thosting\n",
	    "kind declared after prefixes");
	fails(CLOUD_HEADER_V2 "\n# kind aws\tAWS\tcloud\n# kind aws\tB\tcloud\n"
			      "9.0.0.0/8\taws\t-\n",
	    "a kind declared twice");
	fails(CLOUD_HEADER_V2 "\n# kind AWS\tAWS\tcloud\n9.0.0.0/8\tAWS\t-\n",
	    "invalid kind declaration");
	fails(CLOUD_HEADER_V2 "\n# kind aws\tAWS\tCloud\n9.0.0.0/8\taws\t-\n",
	    "invalid kind declaration");
	fails(CLOUD_HEADER_V2 "\n# kind aws\tAWS\n9.0.0.0/8\taws\t-\n",
	    "invalid kind declaration");
	fails(CLOUD_HEADER_V2 "\n# kind aws\t\tcloud\n9.0.0.0/8\taws\t-\n",
	    "invalid kind declaration");
	fails(CLOUD_HEADER_V2 "\n# kind aws\tAWS\tcloud\tc\textra\n"
			      "9.0.0.0/8\taws\t-\n",
	    "invalid kind declaration");
	/* 33 characters of name, 13 of category: one over each. */
	fails(CLOUD_HEADER_V2 "\n# kind aws\t012345678901234567890123456789012"
			      "\tcloud\n9.0.0.0/8\taws\t-\n",
	    "invalid kind declaration");
	fails(CLOUD_HEADER_V2 "\n# kind aws\tAWS\tabcdefghijklm\n"
			      "9.0.0.0/8\taws\t-\n",
	    "invalid kind declaration");
	fails(CLOUD_HEADER_V2 "\n# kind aws\tAWS\tcloud\n9.0.0.0/8\tovh\t-\n",
	    "line 3: undeclared kind");
}

/* Version 2: kinds declared by the file, checked line by line. */
static void
declared_kinds(void)
{
	struct cloud_table t;
	const struct cloud_entry *e;
	char error[256], *text;

	static const char declared[] = CLOUD_HEADER_V2 "\n"
	    "# fetched 2026-11-02T05:41:00Z providers 3\n"
	    "# kind ripe-atlas\tRIPE Atlas\tmeasurement\n"
	    "# kind drop\tSpamhaus DROP\tabuse\tDROP (c) Spamhaus\n"
	    "# kind tor-relay\tTor relays\ttor\n"
	    "1.10.16.0/20\tdrop\tSBL1\n"
	    "193.0.0.0/24\tripe-atlas\tNL\n";

	assert(parse(declared, &t, error, sizeof(error)) == 0);
	assert(t.kind_count == 3 && cloud_kind_slots(&t) == 4);
	assert(cloud_table_find_kind(&t, "ripe-atlas") == 1 &&
	    cloud_table_find_kind(&t, "drop") == 2 &&
	    cloud_table_find_kind(&t, "tor-relay") == 3 &&
	    cloud_table_find_kind(&t, "aws") == CLOUD_NONE);
	assert(strcmp(cloud_kind_name(&t, 1), "RIPE Atlas") == 0 &&
	    strcmp(cloud_kind_category(&t, 1), "measurement") == 0 &&
	    strcmp(cloud_kind_credit(&t, 2), "DROP (c) Spamhaus") == 0 &&
	    cloud_kind_credit(&t, 3)[0] == '\0');
	assert(t.providers[1] == 1 && t.providers[2] == 1 &&
	    t.providers[3] == 0);
	e = find(&t, "1.10.20.1");
	assert(e != NULL && e->provider == 2);
	cloud_table_clear(&t);
	/* A names-only table, as ntpgeoctl live builds from a view. */
	memset(&t, 0, sizeof(t));
	assert(cloud_table_declare(&t, "aws", "AWS", "cloud", "", 12) == 0 &&
	    cloud_table_declare(&t, "drop", "Spamhaus DROP", "abuse", "c", 3) ==
		0 &&
	    cloud_table_declare(&t, "aws", "Again", "cloud", "", 1) == -1);
	cloud_table_clear(&t);
	memset(&t, 0, sizeof(t));
	assert(cloud_table_declare(&t, "AWS", "AWS", "cloud", "", 1) == -1 &&
	    t.kind_count == 0);
	/* The most kinds there may be, and one more. */
	text = many_kinds(CLOUD_KINDS_MAX - 1);
	assert(parse(text, &t, error, sizeof(error)) == 0 &&
	    t.kind_count == CLOUD_KINDS_MAX - 1 &&
	    t.providers[CLOUD_KINDS_MAX - 1] == 1);
	cloud_table_clear(&t);
	free(text);
	text = many_kinds(CLOUD_KINDS_MAX);
	fails(text, "more than 255 kinds");
	free(text);

	declaration_errors();
	/* In a version 1 file a "# kind" line is only a comment. */
	assert(parse(CLOUD_HEADER "\n# kind x\tX\tcloud\n9.0.0.0/8\taws\t-\n",
		   &t, error, sizeof(error)) == 0 &&
	    t.kind_count == CLOUD_BUILTIN_KINDS - 1);
	cloud_table_clear(&t);
}

int
main(void)
{
	struct cloud_table t;
	const struct cloud_entry *e;
	char error[256];

	assert(parse(CLOUD_HEADER "\n"
				  "# fetched 2026-10-30T05:41:00Z providers 7\n"
				  "3.0.0.0/8\taws\tGLOBAL\n"
				  "3.5.140.0/22\taws\tap-northeast-2\n"
				  "3.5.140.128/25\toracle\tsomewhere\n"
				  "104.16.0.0/13\tcloudflare\t-\n"
				  "2600:1f00::/24\taws\tus-east-1\n"
				  "2600:1f18:4000::/36\tgoogle\tus-east4\n"
				  "0.0.0.0/0\tlinode\tAmsterdam, NL\n",
		   &t, error, sizeof(error)) == 0);
	assert(t.count == 7 && strcmp(t.fetched, "2026-10-30") == 0);
	assert(t.providers[CLOUD_AWS] == 3 && t.providers[CLOUD_GOOGLE] == 1);

	/* The longest prefix wins, in either family. */
	e = find(&t, "3.5.141.1");
	assert(e != NULL && e->provider == CLOUD_AWS && e->length == 22 &&
	    strcmp(cloud_table_region(&t, e), "ap-northeast-2") == 0);
	e = find(&t, "3.5.140.200");
	assert(e != NULL && e->provider == CLOUD_ORACLE);
	e = find(&t, "3.9.9.9");
	assert(e != NULL && strcmp(cloud_table_region(&t, e), "GLOBAL") == 0);
	e = find(&t, "104.20.1.1");
	assert(e != NULL && e->provider == CLOUD_CLOUDFLARE &&
	    strcmp(cloud_table_region(&t, e), "") == 0);
	e = find(&t, "2600:1f18:4abc::1");
	assert(e != NULL && e->provider == CLOUD_GOOGLE);
	e = find(&t, "2600:1f20::1");
	assert(e != NULL && e->provider == CLOUD_AWS && e->length == 24);
	assert(find(&t, "2001:db8::1") == NULL);
	/* A /0 holds everything else in its family. */
	e = find(&t, "198.51.100.1");
	assert(e != NULL && e->provider == CLOUD_LINODE &&
	    strcmp(cloud_table_region(&t, e), "Amsterdam, NL") == 0);
	builtin_names(&t);
	cloud_table_clear(&t);
	assert(cloud_kind_slots(&t) == 0 && cloud_kind_slots(NULL) == 0);
	assert(cloud_table_lookup(&t, NULL) == NULL);
	random_prefixes();
	declared_kinds();

	fails("", "empty file");
	fails("# something else\n", "line 1: not an ntpgeo-kinds file");
	fails(CLOUD_HEADER "\n", "no prefixes");
	fails(CLOUD_HEADER "\n3.0.0.0/8\taws\n", "line 2: expected 3");
	fails(CLOUD_HEADER "\n3.0.0.1/8\taws\tx\n", "line 2: invalid prefix");
	fails(CLOUD_HEADER "\n3.0.0.0/33\taws\tx\n", "invalid prefix");
	fails(CLOUD_HEADER "\nnot/8\taws\tx\n", "invalid prefix");
	fails(CLOUD_HEADER "\n3.0.0.0/8\tibm\tx\n", "undeclared kind");
	fails(CLOUD_HEADER "\n3.0.0.0/8\taws\t\n", "invalid region");
	/* 49 characters: one over. */
	fails(CLOUD_HEADER "\n3.0.0.0/8\taws\t"
			   "0123456789012345678901234567890123456789"
			   "012345678\n",
	    "invalid region");
	fails(CLOUD_HEADER "\n3.0.0.0/8\taws\tx\n3.0.0.0/8\tgoogle\ty\n",
	    "listed twice");
	fails(CLOUD_HEADER "\n3.0.0.0/8\taws\tx", "no final newline");
	printf("cloud table tests passed: longest match in both families, "
	       "random nested prefixes, regions, counts, errors, declared "
	       "kinds\n");
	return 0;
}
