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

#include "../src/cloud_table.h"

/*
 * Deterministic mutation fuzzing of the address kinds parser: files mixing
 * good lines with broken prefixes, providers, regions, bytes and lengths.
 * An accepted table must answer every lookup as a brute-force longest
 * match would, and keep its flattened and region structures consistent.
 * Built with UBSan in trap mode and run with guard-page malloc.
 */
#ifdef NDEBUG
#error "fuzz_cloud_table requires assertions"
#endif

static uint64_t state = UINT64_C(0x9e3779b97f4a7c15);

static uint64_t
next(void)
{
	state ^= state << 13;
	state ^= state >> 7;
	state ^= state << 17;
	return state;
}

static const char *
pick(const char *const *list, size_t count)
{
	return list[next() % count];
}

/* A prefix, usually valid and near others so that some nest. */
static void
random_prefix(char *out, size_t size, int broken)
{
	static const char *const odd[] = {"0.0.0.0/0", "::/0",
	    "255.255.255.255/32", "1.2.3.4/33", "1.2.3.4/24",
	    "::ffff:1.2.3.4/128", "2001:db8::/129", "not/8", "/8",
	    "1.2.3.0/", "1.2.3.0/-1", "1.2.3.0/08", "fe80::%lo0/64", "1.2.3",
	    ""};
	uint8_t a[16];
	char text[INET6_ADDRSTRLEN];
	size_t j, bits;
	unsigned int length;
	int family;

	if (broken && next() % 5 == 0) {
		strlcpy(out, pick(odd, sizeof(odd) / sizeof(odd[0])), size);
		return;
	}
	/* Few distinct high bits, so prefixes nest and touch. */
	for (j = 0; j < 16; j++)
		a[j] = (uint8_t)next();
	family = next() % 2 ? AF_INET : AF_INET6;
	if (family == AF_INET) {
		a[0] = 10;
		a[1] = (uint8_t)(next() % 4);
		length = (unsigned int)(8 + next() % 25);
	} else {
		memcpy(a, "\x20\x01\x0d\xb8", 4);
		a[4] = (uint8_t)(next() % 4);
		length = (unsigned int)(32 + next() % 97);
	}
	for (j = 0; j < 16; j++) {
		bits = length > j * 8 ? length - j * 8 : 0;
		if (bits < 8)
			a[j] &= (uint8_t)~(0xffU >> bits);
	}
	inet_ntop(family, a, text, sizeof(text));
	snprintf(out, size, "%s/%u", text, length);
}

static void
random_region(char *out, size_t size)
{
	static const char *const regions[] = {"-", "us-east-1", "Amsterdam, NL",
	    "", "a\tb", "caf\xc3\xa9", "\x1b[31m", " ",
	    "012345678901234567890123456789012345678901234567",
	    "0123456789012345678901234567890123456789012345678"};
	size_t i, n;

	if (next() % 8 == 0) {
		n = (size_t)(next() % 60);
		for (i = 0; i < n && i + 1 < size; i++)
			out[i] = (char)(1 + next() % 255);
		out[i] = '\0';
		return;
	}
	strlcpy(out, pick(regions, sizeof(regions) / sizeof(regions[0])), size);
}

static int
holds(const struct cloud_entry *e, int family, const uint8_t *address)
{
	size_t j, bits;

	if (e->family != family)
		return 0;
	for (j = 0; j < (family == AF_INET ? 4U : 16U); j++) {
		bits = e->length > j * 8 ? e->length - j * 8 : 0;
		if (bits >= 8 && e->address[j] != address[j])
			return 0;
		if (bits > 0 && bits < 8 &&
		    e->address[j] != (address[j] & (uint8_t)~(0xffU >> bits)))
			return 0;
	}
	return 1;
}

/* Lookups, regions and the flattened boundaries of an accepted table. */
static void
check_table(const struct cloud_table *t)
{
	struct sockaddr_in in4;
	struct sockaddr_in6 in6;
	const struct cloud_entry *want, *got;
	uint8_t address[16];
	size_t i, f, k;
	int q, family;

	for (f = 0; f < 2; f++)
		assert(t->bound_count[f] <= 2 * t->count + 1);
	for (i = 0; i < t->count; i++) {
		assert(t->entries[i].region_id < t->region_count);
		assert(t->entries[i].provider > CLOUD_NONE &&
		    t->entries[i].provider <= t->kind_count);
		assert(strlen(cloud_table_region(t, &t->entries[i])) <=
		    CLOUD_REGION_MAX);
	}
	assert(t->kind_count > 0 && t->kind_count < CLOUD_KINDS_MAX);
	for (k = 0; k <= t->kind_count; k++)
		assert(t->region_first[k] <= t->region_first[k + 1]);
	/* Every declared kind is findable by its key, and named. */
	for (k = 1; k <= t->kind_count; k++)
		assert(cloud_table_find_kind(t, cloud_kind_key(t, (int)k)) ==
			(int)k &&
		    cloud_kind_name(t, (int)k)[0] != '\0' &&
		    strlen(cloud_kind_credit(t, (int)k)) <= CLOUD_CREDIT_MAX);
	memset(&in4, 0, sizeof(in4));
	memset(&in6, 0, sizeof(in6));
	in4.sin_family = AF_INET;
	in6.sin6_family = AF_INET6;
	for (q = 0; q < 64; q++) {
		family = next() % 2 ? AF_INET : AF_INET6;
		for (k = 0; k < 16; k++)
			address[k] = (uint8_t)next();
		if (family == AF_INET) {
			address[0] = 10;
			address[1] = (uint8_t)(next() % 4);
		} else {
			address[0] = 0x20;
			address[1] = 0x01;
			address[2] = 0x0d;
			address[3] = 0xb8;
		}
		want = NULL;
		for (i = 0; i < t->count; i++)
			if (holds(&t->entries[i], family, address) &&
			    (want == NULL ||
				t->entries[i].length > want->length))
				want = &t->entries[i];
		memcpy(&in4.sin_addr, address, 4);
		memcpy(&in6.sin6_addr, address, 16);
		got = cloud_table_lookup(t, family == AF_INET ?
			(struct sockaddr *)&in4 :
			(struct sockaddr *)&in6);
		assert(got == want);
	}
}

static void
write_file(FILE *f)
{
	static const char *const providers[] = {"aws", "google", "azure",
	    "oracle", "cloudflare", "digitalocean", "linode", "relay", "tor",
	    "vultr", "fastly", "starlink", "googlebot", "bingbot", "gptbot",
	    "drop", "censys", "hetzner", "ovh", "contabo", "alibaba", "tencent",
	    "huawei-cloud", "ibm", "", "AWS"};
	char prefix[96], region[96], seen[40][96];
	unsigned int lines = (unsigned int)(next() % 40), l, n, k;
	int broken = next() % 3 == 0;

	int version = next() % 3 ? 1 : 2;

	if (next() % 10 == 0)
		fputs("# ntpgeo-kinds 3\n", f);
	else if (version == 2)
		fputs(CLOUD_HEADER_V2 "\n", f);
	else
		fputs(next() % 4 ? CLOUD_HEADER "\n" : CLOUD_HEADER_OLD "\n",
		    f);
	/* Version 2: the kinds declared, now and then a bad declaration. */
	for (k = 0; version == 2 && k < 23; k++)
		fprintf(f, "# kind %s\tKind %u\t%s%s\n", providers[k], k,
		    k % 2 ? "cloud" : "hosting",
		    k == 15 ? "\tDROP list (c) Spamhaus" : "");
	if (version == 2 && broken && next() % 4 == 0)
		fputs(next() % 2 ?
			"# kind BAD\tBad\tcloud\n" :
			"# kind long\t0123456789012345678901234567890123456789"
			"\tcloud\n",
		    f);
	if (next() % 2)
		fputs("# fetched 2026-10-31T05:41:00Z providers 15\n", f);
	for (l = 0; l < lines; l++) {
		random_prefix(prefix, sizeof(prefix), broken);
		random_region(region, sizeof(region));
		if (!broken) {
			/* A good file: no prefix twice, mostly good regions. */
			for (k = 0; k < l && strcmp(seen[k], prefix) != 0; k++)
				;
			if (k < l)
				snprintf(prefix, sizeof(prefix), "10.3.%u.0/24",
				    l);
			strlcpy(seen[l], prefix, sizeof(seen[l]));
			strlcpy(region, next() % 2 ? "us-east-1" : "-",
			    sizeof(region));
		}
		fprintf(f, "%s\t%s\t%s", prefix,
		    pick(providers, broken ? 26 : 23), region);
		if (broken && next() % 8 == 0)
			fputs("\textra", f);
		if (next() % 32 == 0)
			for (n = 0; n < 300; n++)
				fputc('a', f);
		if (!broken || next() % 16)
			fputc('\n', f);
	}
	/* A declaration after the prefixes is refused. */
	if (version == 2 && broken && lines != 0 && next() % 8 == 0)
		fputs("# kind late\tLate\tcloud\n", f);
}

int
main(int argc, char **argv)
{
	struct cloud_table t;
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
		if (cloud_table_parse(&t, f, error, sizeof(error)) == -1) {
			assert(t.count == 0 && t.entries == NULL &&
			    t.bounds[0] == NULL && t.bounds[1] == NULL &&
			    error[0] != '\0');
			rejected++;
		} else {
			assert(t.count > 0);
			check_table(&t);
			cloud_table_clear(&t);
			loaded++;
		}
		fclose(f);
	}
	/* One large file: 100,000 nested and neighbouring prefixes. */
	assert((f = tmpfile()) != NULL);
	fputs(CLOUD_HEADER "\n", f);
	for (i = 0; i < 100000; i++)
		if (i < 65536)
			fprintf(f, "10.%lu.%lu.0/24\taws\tr%lu\n", i / 256,
			    i % 256, i % 97);
		else
			fprintf(f, "2001:db8:%lx:%lx::/64\tazure\tr%lu\n",
			    i >> 16, i & 0xffff, i % 97);
	for (i = 0; i < 256; i++)
		fprintf(f, "10.%lu.0.0/16\tgoogle\tg\n", i);
	rewind(f);
	assert(cloud_table_parse(&t, f, error, sizeof(error)) == 0 &&
	    t.count == 100256);
	check_table(&t);
	cloud_table_clear(&t);
	fclose(f);
	printf("kinds parser fuzzing passed: %lu files (%lu loaded, %lu "
	       "rejected), seed %llu\n",
	    iterations, loaded, rejected, (unsigned long long)seed);
	return 0;
}
