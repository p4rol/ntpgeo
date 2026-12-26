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

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "fetched.h"
#include "registry_table.h"
#include "filecheck.h"

enum {
	LINE_MAX_BYTES = 128,
	RANGES_MAX = 2000000
};

void
registry_table_clear(struct registry_table *t)
{
	free(t->v4);
	free(t->v6);
	memset(t, 0, sizeof(*t));
}

/* AA is 0, ZZ is 675; -1 when not two capital letters. */
static int
code_number(const char *code)
{
	if (code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' ||
	    code[2] != '\0')
		return -1;
	return (code[0] - 'A') * 26 + (code[1] - 'A');
}

static int
grow(void **array, size_t *capacity, size_t count, size_t size)
{
	void *grown;
	size_t want;

	if (count < *capacity)
		return 0;
	want = *capacity ? *capacity * 2 : 4096;
	if ((grown = reallocarray(*array, want, size)) == NULL)
		return -1;
	*array = grown;
	*capacity = want;
	return 0;
}

/*
 * One "first<TAB>last<TAB>CC" line; the country is kept as its number
 * until every line is read.
 */
static int
add_range(struct registry_table *t, char *line, char *error, size_t size,
    size_t lineno)
{
	char *last, *code;
	struct registry_v6 r6;
	struct in_addr a, b;
	int number;

	last = strchr(line, '\t');
	code = last != NULL ? strchr(last + 1, '\t') : NULL;
	if (code == NULL || strchr(code + 1, '\t') != NULL) {
		snprintf(error, size,
		    "line %zu: expected 3 tab-separated fields", lineno);
		return -1;
	}
	*last++ = '\0';
	*code++ = '\0';
	if ((number = code_number(code)) == -1) {
		snprintf(error, size, "line %zu: bad country", lineno);
		return -1;
	}
	if (t->v4_count + t->v6_count == RANGES_MAX) {
		snprintf(error, size, "line %zu: too many ranges", lineno);
		return -1;
	}
	if (inet_pton(AF_INET, line, &a) == 1 &&
	    inet_pton(AF_INET, last, &b) == 1 &&
	    ntohl(a.s_addr) <= ntohl(b.s_addr)) {
		if (grow((void **)&t->v4, &t->v4_capacity, t->v4_count,
			sizeof(*t->v4)) == -1)
			goto memory;
		t->v4[t->v4_count++] = (struct registry_v4){ntohl(a.s_addr),
		    ntohl(b.s_addr), (uint16_t)number};
		return 0;
	}
	if (inet_pton(AF_INET6, line, r6.first) == 1 &&
	    inet_pton(AF_INET6, last, r6.last) == 1 &&
	    memcmp(r6.first, r6.last, 16) <= 0) {
		if (grow((void **)&t->v6, &t->v6_capacity, t->v6_count,
			sizeof(*t->v6)) == -1)
			goto memory;
		r6.country = (uint16_t)number;
		t->v6[t->v6_count++] = r6;
		return 0;
	}
	snprintf(error, size, "line %zu: bad range", lineno);
	return -1;
memory:
	snprintf(error, size, "out of memory");
	return -1;
}

static int
v4_order(const void *a, const void *b)
{
	const struct registry_v4 *x = a, *y = b;

	return x->first < y->first ? -1 : x->first > y->first;
}

static int
v6_order(const void *a, const void *b)
{
	return memcmp(((const struct registry_v6 *)a)->first,
	    ((const struct registry_v6 *)b)->first, 16);
}

/*
 * Sorted, no two ranges sharing an address, and each country number
 * replaced by its index among the countries present.
 */
static int
finish(struct registry_table *t, char *error, size_t size)
{
	uint16_t index[REGISTRY_COUNTRIES_MAX];
	unsigned char present[REGISTRY_COUNTRIES_MAX] = {0};
	size_t i;
	int n;

	/* A family with no ranges has no array: qsort needs one even for 0. */
	if (t->v4_count > 1)
		qsort(t->v4, t->v4_count, sizeof(*t->v4), v4_order);
	if (t->v6_count > 1)
		qsort(t->v6, t->v6_count, sizeof(*t->v6), v6_order);
	for (i = 1; i < t->v4_count; i++)
		if (t->v4[i].first <= t->v4[i - 1].last)
			goto overlap;
	for (i = 1; i < t->v6_count; i++)
		if (memcmp(t->v6[i].first, t->v6[i - 1].last, 16) <= 0)
			goto overlap;
	for (i = 0; i < t->v4_count; i++)
		present[t->v4[i].country] = 1;
	for (i = 0; i < t->v6_count; i++)
		present[t->v6[i].country] = 1;
	for (n = 0; n < REGISTRY_COUNTRIES_MAX; n++) {
		if (!present[n])
			continue;
		index[n] = (uint16_t)t->country_count;
		t->countries[t->country_count][0] = (char)('A' + n / 26);
		t->countries[t->country_count][1] = (char)('A' + n % 26);
		t->countries[t->country_count++][2] = '\0';
	}
	for (i = 0; i < t->v4_count; i++)
		t->v4[i].country = index[t->v4[i].country];
	for (i = 0; i < t->v6_count; i++)
		t->v6[i].country = index[t->v6[i].country];
	return 0;
overlap:
	snprintf(error, size, "two ranges overlap");
	return -1;
}

static void
fetched_date(struct registry_table *t, const char *line)
{
	static const char prefix[] = "# fetched ";

	if (strncmp(line, prefix, sizeof(prefix) - 1) == 0 &&
	    strlen(line) >= sizeof(prefix) - 1 + 10) {
		strlcpy(t->fetched, line + sizeof(prefix) - 1,
		    sizeof(t->fetched));
		fetched_changed(line, t->changed, sizeof(t->changed));
	}
}

int
registry_table_parse(struct registry_table *t, FILE *f, char *error,
    size_t size)
{
	char line[LINE_MAX_BYTES + 2];
	size_t lines = 0, length;

	memset(t, 0, sizeof(*t));
	while (fgets(line, sizeof(line), f) != NULL) {
		length = strlen(line);
		lines++;
		if (length == 0 || line[length - 1] != '\n') {
			snprintf(error, size,
			    "line %zu: too long or no final newline", lines);
			goto fail;
		}
		line[--length] = '\0';
		if (lines == 1 && strcmp(line, REGISTRY_HEADER) != 0) {
			snprintf(error, size,
			    "line 1: not an ntpgeo-registry 1 file");
			goto fail;
		}
		if (line[0] == '#') {
			fetched_date(t, line);
			continue;
		}
		if (add_range(t, line, error, size, lines) == -1)
			goto fail;
	}
	if (ferror(f)) {
		snprintf(error, size, "read error: %s", strerror(errno));
		goto fail;
	}
	if (t->v4_count + t->v6_count == 0) {
		snprintf(error, size, lines == 0 ? "empty file" : "no ranges");
		goto fail;
	}
	if (finish(t, error, size) == -1)
		goto fail;
	return 0;
fail:
	registry_table_clear(t);
	return -1;
}

int
registry_table_load(struct registry_table *t, const char *path,
    char *error, size_t size)
{
	FILE *f;
	int fd, rc;

	memset(t, 0, sizeof(*t));
	if ((fd = filecheck_open(path, FILECHECK_DATA, error, size)) == -1)
		return -1;
	if ((f = fdopen(fd, "r")) == NULL) {
		snprintf(error, size, "%s: %s", path, strerror(errno));
		close(fd);
		return -1;
	}
	rc = registry_table_parse(t, f, error, size);
	fclose(f);
	return rc;
}

size_t
registry_table_lookup(const struct registry_table *t,
    const struct sockaddr *sa)
{
	size_t low = 0, high, middle;

	if (t == NULL)
		return 0;
	if (sa->sa_family == AF_INET) {
		uint32_t address = ntohl(
		    ((const struct sockaddr_in *)sa)->sin_addr.s_addr);

		/* The last range starting at or before the address. */
		high = t->v4_count;
		while (low < high) {
			middle = low + (high - low) / 2;
			if (t->v4[middle].first <= address)
				low = middle + 1;
			else
				high = middle;
		}
		return low > 0 && address <= t->v4[low - 1].last ?
		    (size_t)t->v4[low - 1].country + 1 :
		    0;
	}
	if (sa->sa_family == AF_INET6) {
		const uint8_t *address =
		    ((const struct sockaddr_in6 *)sa)->sin6_addr.s6_addr;

		high = t->v6_count;
		while (low < high) {
			middle = low + (high - low) / 2;
			if (memcmp(t->v6[middle].first, address, 16) <= 0)
				low = middle + 1;
			else
				high = middle;
		}
		if (low == 0 || memcmp(address, t->v6[low - 1].last, 16) > 0)
			return 0;
		return (size_t)t->v6[low - 1].country + 1;
	}
	return 0;
}

const char *
registry_table_country(const struct registry_table *t, size_t country)
{
	return t != NULL && country > 0 && country <= t->country_count ?
	    t->countries[country - 1] :
	    "";
}
