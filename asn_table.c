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

#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "country_code.h"
#include "fetched.h"
#include "asn_table.h"

#define ASN_TABLE_INITIAL_CAPACITY 4096

int
asn_range_cmp(const void *a, const void *b)
{
	const struct asn_range *ra = a, *rb = b;
	if (ra->family != rb->family)
		return ra->family < rb->family ? -1 : 1;
	return memcmp(ra->start, rb->start, sizeof(ra->start));
}

void
asn_table_clear(struct asn_table *t)
{
	free(t->ranges);
	t->ranges = NULL;
	t->count = t->capacity = 0;
}

static int
append(struct asn_table *t, const struct asn_range *r)
{
	if (t->count == t->capacity) {
		size_t capacity;
		struct asn_range *v;
		if (t->capacity == 0)
			capacity = ASN_TABLE_INITIAL_CAPACITY;
		else if (t->capacity > SIZE_MAX / 2)
			return -1;
		else
			capacity = t->capacity * 2;
		v = reallocarray(t->ranges, capacity, sizeof(*t->ranges));
		if (v == NULL)
			return -1;
		t->ranges = v;
		t->capacity = capacity;
	}
	t->ranges[t->count++] = *r;
	return 0;
}

/* ntpgeo-networks strips these, but the file may not have come through it. */
static int
has_control_byte(const char *s)
{
	for (; *s != '\0'; s++)
		if ((unsigned char)*s < 0x20 || *s == 0x7f)
			return 1;
	return 0;
}

/* ntpgeo-networks' header: the date and the change, not a row. */
static void
header_line(struct asn_table *t, char *line)
{
	if (strncmp(line, "# fetched ", 10) != 0 || strlen(line) < 20)
		return;
	memcpy(t->fetched, line + 10, 10);
	t->fetched[10] = '\0';
	line[strcspn(line, "\r\n")] = '\0';
	fetched_changed(line, t->changed, sizeof(t->changed));
}

int
asn_table_parse(struct asn_table *t, FILE *f)
{
	char line[4096];
	asn_table_clear(t);
	t->malformed = t->unrouted = 0;
	t->fetched[0] = t->changed[0] = '\0';
	while (fgets(line, sizeof(line), f) != NULL) {
		char *a, *n, *cc, *org;
		char *fields[6];
		int nf = 0, family;
		unsigned char start[16], end[16];
		unsigned long number;
		const char *errstr;
		struct asn_range r;
		if (strchr(line, '\n') == NULL && !feof(f)) {
			/* Overlong row: count it once and skip to its end. */
			t->malformed++;
			while (fgets(line, sizeof(line), f) != NULL &&
			    strchr(line, '\n') == NULL)
				;
			continue;
		}
		if (line[0] == '#') {
			header_line(t, line);
			continue;
		}
		a = line;
		while (nf < 6 && (fields[nf] = strsep(&a, "\t\n\r")) != NULL)
			nf++;
		if (nf != 5 && nf != 6) {
			t->malformed++;
			continue;
		}
		n = fields[2];
		cc = fields[3];
		org = fields[4];
		family = strchr(fields[0], ':') != NULL ? AF_INET6 : AF_INET;
		if (inet_pton(family, fields[0], start) != 1 ||
		    inet_pton(family, fields[1], end) != 1 ||
		    memcmp(start, end, family == AF_INET ? 4 : 16) > 0) {
			t->malformed++;
			continue;
		}
		number = (unsigned long)strtonum(n, 0, UINT32_MAX, &errstr);
		if (errstr != NULL || strlen(org) >= ASN_ORG_LEN ||
		    has_control_byte(org) ||
		    !(country_code_valid(cc, strlen(cc)) ||
			(number == 0 && strcmp(cc, "None") == 0))) {
			t->malformed++;
			continue;
		}
		if (number == 0)
			t->unrouted++;
		memset(&r, 0, sizeof(r));
		r.family = family;
		memcpy(r.start, start, family == AF_INET ? 4 : 16);
		memcpy(r.end, end, family == AF_INET ? 4 : 16);
		r.asn = (uint32_t)number;
		if (number == 0 && strcmp(cc, "None") == 0)
			strlcpy(r.country, "??", sizeof(r.country));
		else {
			r.country[0] = (char)toupper((unsigned char)cc[0]);
			r.country[1] = (char)toupper((unsigned char)cc[1]);
		}
		strlcpy(r.org, org, sizeof(r.org));
		if (append(t, &r) == -1) {
			asn_table_clear(t);
			return ASN_TABLE_NO_MEMORY;
		}
	}
	if (t->count == 0) {
		asn_table_clear(t);
		return ASN_TABLE_EMPTY;
	}
	qsort(t->ranges, t->count, sizeof(*t->ranges), asn_range_cmp);
	return ASN_TABLE_OK;
}

const struct asn_range *
asn_table_lookup(const struct asn_table *t, const struct sockaddr *sa)
{
	unsigned char address[16] = {0};
	int family = sa->sa_family, width = family == AF_INET ? 4 : 16;
	ssize_t lo = 0, hi = (ssize_t)t->count - 1, best = -1;
	if (family == AF_INET)
		memcpy(address, &((const struct sockaddr_in *)sa)->sin_addr, 4);
	else if (family == AF_INET6)
		memcpy(address, &((const struct sockaddr_in6 *)sa)->sin6_addr,
		    16);
	else
		return NULL;
	while (lo <= hi) {
		ssize_t mid = lo + (hi - lo) / 2;
		const struct asn_range *r = &t->ranges[mid];
		if (r->family < family) {
			lo = mid + 1;
			continue;
		}
		if (r->family > family) {
			hi = mid - 1;
			continue;
		}
		if (memcmp(r->start, address, (size_t)width) <= 0) {
			best = mid;
			lo = mid + 1;
		} else
			hi = mid - 1;
	}
	if (best >= 0 &&
	    memcmp(address, t->ranges[best].end, (size_t)width) <= 0)
		return &t->ranges[best];
	return NULL;
}
