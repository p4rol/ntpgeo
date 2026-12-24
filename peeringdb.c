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
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "fetched.h"
#include "filecheck.h"
#include "peeringdb.h"

/* PeeringDB's info_type and info_scope values; anything else is "other". */
static const char *const type_names[PEERINGDB_TYPES] = {"", "NSP", "Content",
    "Cable/DSL/ISP", "Enterprise", "Educational/Research", "Non-Profit",
    "Route Server", "Network Services", "Route Collector", "Government",
    "other"};
static const char *const scope_names[PEERINGDB_SCOPES] = {"", "Not Disclosed",
    "Regional", "North America", "Asia Pacific", "Europe", "South America",
    "Africa", "Australia", "Middle East", "Global", "other"};

enum {
	LINE_MAX_BYTES = 512,
	CATEGORY_MAX = 40
};

const char *
peeringdb_type_name(int type)
{
	return type >= 0 && type < PEERINGDB_TYPES ? type_names[type] : "";
}

int
peeringdb_type_of(const struct peeringdb_table *t, uint32_t asn)
{
	const struct peeringdb_entry *e = peeringdb_find(t, asn);

	return e != NULL ? e->type : PEERINGDB_TYPE_UNLISTED;
}

const char *
peeringdb_type_label(int type)
{
	if (type == PEERINGDB_TYPE_NONE)
		return "not given";
	if (type == PEERINGDB_TYPE_UNLISTED)
		return "not in PeeringDB";
	return peeringdb_type_name(type);
}

const char *
peeringdb_scope_name(int scope)
{
	return scope >= 0 && scope < PEERINGDB_SCOPES ? scope_names[scope] : "";
}

void
peeringdb_clear(struct peeringdb_table *t)
{
	free(t->entries);
	free(t->pool);
	memset(t, 0, sizeof(*t));
}

/* Printable ASCII only: no tabs, control characters or other encodings. */
static int
printable(const char *s, size_t max)
{
	size_t n = 0;
	for (; s[n] != '\0'; n++)
		if ((unsigned char)s[n] < 0x20 || (unsigned char)s[n] > 0x7e)
			return 0;
	return n <= max;
}

/* A decimal number from 1 to UINT32_MAX, no sign, spaces or leading zeros. */
static int
number(const char *s, uint32_t *value)
{
	const char *p;
	uint64_t v = 0;
	if (s[0] < '1' || s[0] > '9')
		return -1;
	for (p = s; *p != '\0'; p++) {
		if (*p < '0' || *p > '9')
			return -1;
		v = v * 10 + (uint64_t)(*p - '0');
		if (v > UINT32_MAX)
			return -1;
	}
	*value = (uint32_t)v;
	return 0;
}

static int
category(const char *s, const char *const names[], int count)
{
	int i;
	if (!printable(s, CATEGORY_MAX))
		return -1;
	for (i = 0; i < count - 1; i++)
		if (strcmp(s, names[i]) == 0)
			return i;
	return count - 1;
}

static int
pool_add(struct peeringdb_table *t, const char *s, uint32_t *offset)
{
	size_t length = strlen(s) + 1;
	if (t->pool_used + length > UINT32_MAX)
		return -1;
	if (t->pool_used + length > t->pool_capacity) {
		char *pool;
		size_t capacity =
		    t->pool_capacity ? t->pool_capacity * 2 : 65536;
		while (capacity < t->pool_used + length)
			capacity *= 2;
		pool = realloc(t->pool, capacity);
		if (pool == NULL)
			return -1;
		t->pool = pool;
		t->pool_capacity = capacity;
	}
	memcpy(t->pool + t->pool_used, s, length);
	*offset = (uint32_t)t->pool_used;
	t->pool_used += length;
	return 0;
}

/* "# fetched YYYY-MM-DDT..." keeps the date for Health. */
static void
fetched_date(struct peeringdb_table *t, const char *line)
{
	int i;
	const char *date = line + strlen("# fetched ");
	if (strncmp(line, "# fetched ", 10) != 0 || strlen(date) < 10)
		return;
	for (i = 0; i < 10; i++) {
		int dash = i == 4 || i == 7;
		if (dash ? date[i] != '-' : (date[i] < '0' || date[i] > '9'))
			return;
	}
	memcpy(t->fetched, date, 10);
	t->fetched[10] = '\0';
	fetched_changed(line, t->changed, sizeof(t->changed));
}

/* An organization id and name, or both empty. */
static int
organization(char *const fields[2], uint32_t *org)
{
	if (fields[0][0] == '\0') {
		*org = 0;
		return fields[1][0] == '\0' ? 0 : -1;
	}
	return number(fields[0], org) == -1 ||
		!printable(fields[1], PEERINGDB_TEXT_MAX) ?
	    -1 :
	    0;
}

static int
add_entry(struct peeringdb_table *t, char *line, char *error, size_t size,
    size_t number_of_line)
{
	char *p;
	char *fields[9];
	int n = 0;
	struct peeringdb_entry e = {0};
	for (p = line; n < 9; n++) {
		fields[n] = p;
		p = strchr(p, '\t');
		if (p == NULL) {
			n++;
			break;
		}
		*p++ = '\0';
	}
	if (n != t->columns) {
		snprintf(error, size,
		    "line %zu: expected %d tab-separated fields",
		    number_of_line, t->columns);
		return -1;
	}
	if (number(fields[0], &e.asn) == -1) {
		snprintf(error, size, "line %zu: bad ASN", number_of_line);
		return -1;
	}
	if (t->count != 0 && e.asn <= t->entries[t->count - 1].asn) {
		snprintf(error, size,
		    "line %zu: ASN %u out of order or repeated", number_of_line,
		    (unsigned int)e.asn);
		return -1;
	}
	if (!printable(fields[1], PEERINGDB_TEXT_MAX) ||
	    !printable(fields[2], PEERINGDB_TEXT_MAX)) {
		snprintf(error, size,
		    "line %zu: name or aka too long or not printable ASCII",
		    number_of_line);
		return -1;
	}
	int type = category(fields[3], type_names, PEERINGDB_TYPES),
	    scope = category(fields[4], scope_names, PEERINGDB_SCOPES);
	if (type < 0 || scope < 0) {
		snprintf(error, size, "line %zu: bad type or scope",
		    number_of_line);
		return -1;
	}
	if (number(fields[5], &e.id) == -1) {
		snprintf(error, size, "line %zu: bad PeeringDB id",
		    number_of_line);
		return -1;
	}
	e.type = (uint8_t)type;
	e.scope = (uint8_t)scope;
	if (t->columns == 8 && organization(fields + 6, &e.org) == -1) {
		snprintf(error, size, "line %zu: bad organisation",
		    number_of_line);
		return -1;
	}
	if (pool_add(t, fields[1], &e.name) == -1 ||
	    pool_add(t, fields[2], &e.aka) == -1 ||
	    pool_add(t, t->columns == 8 ? fields[7] : "", &e.org_name) == -1) {
		snprintf(error, size, "out of memory");
		return -1;
	}
	if (t->count == t->capacity) {
		size_t capacity = t->capacity ? t->capacity * 2 : 4096;
		struct peeringdb_entry *entries =
		    reallocarray(t->entries, capacity, sizeof(*entries));
		if (entries == NULL) {
			snprintf(error, size, "out of memory");
			return -1;
		}
		t->entries = entries;
		t->capacity = capacity;
	}
	t->entries[t->count++] = e;
	return 0;
}

int
peeringdb_parse(struct peeringdb_table *t, FILE *f, char *error, size_t size)
{
	char line[LINE_MAX_BYTES + 2];
	size_t lines = 0;
	memset(t, 0, sizeof(*t));
	while (fgets(line, sizeof(line), f) != NULL) {
		size_t length = strlen(line);
		lines++;
		if (length == 0 || line[length - 1] != '\n') {
			snprintf(error, size,
			    "line %zu: too long or no final newline", lines);
			goto fail;
		}
		line[--length] = '\0';
		if (lines == 1) {
			if (strcmp(line, PEERINGDB_HEADER) == 0)
				t->columns = 6;
			else if (strcmp(line, PEERINGDB_HEADER_ORGS) == 0)
				t->columns = 8;
			else {
				snprintf(error, size,
				    "line 1: not an ntpgeo-peeringdb 1 or 2 "
				    "file");
				goto fail;
			}
			continue;
		}
		if (line[0] == '#') {
			fetched_date(t, line);
			continue;
		}
		if (add_entry(t, line, error, size, lines) == -1)
			goto fail;
	}
	if (ferror(f)) {
		snprintf(error, size, "read error: %s", strerror(errno));
		goto fail;
	}
	if (lines == 0) {
		snprintf(error, size, "empty file");
		goto fail;
	}
	if (t->count == 0) {
		snprintf(error, size, "no networks");
		goto fail;
	}
	return 0;
fail:
	peeringdb_clear(t);
	return -1;
}

int
peeringdb_load(struct peeringdb_table *t, const char *path, char *error,
    size_t size)
{
	FILE *f;
	int fd;

	memset(t, 0, sizeof(*t));
	if ((fd = filecheck_open(path, FILECHECK_DATA, error, size)) == -1)
		return -1;
	if ((f = fdopen(fd, "r")) == NULL) {
		snprintf(error, size, "%s: %s", path, strerror(errno));
		close(fd);
		return -1;
	}
	int rc = peeringdb_parse(t, f, error, size);
	fclose(f);
	return rc;
}

const struct peeringdb_entry *
peeringdb_find(const struct peeringdb_table *t, uint32_t asn)
{
	size_t low = 0, high = t != NULL ? t->count : 0;
	while (low < high) {
		size_t middle = low + (high - low) / 2;
		if (t->entries[middle].asn == asn)
			return &t->entries[middle];
		if (t->entries[middle].asn < asn)
			low = middle + 1;
		else
			high = middle;
	}
	return NULL;
}

const char *
peeringdb_name(const struct peeringdb_table *t, const struct peeringdb_entry *e)
{
	return t != NULL && e != NULL ? t->pool + e->name : "";
}

const char *
peeringdb_aka(const struct peeringdb_table *t, const struct peeringdb_entry *e)
{
	return t != NULL && e != NULL ? t->pool + e->aka : "";
}

const char *
peeringdb_org_name(const struct peeringdb_table *t,
    const struct peeringdb_entry *e)
{
	return t != NULL && e != NULL ? t->pool + e->org_name : "";
}
