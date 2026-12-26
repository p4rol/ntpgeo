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
#ifndef NTPGEO_REGISTRY_TABLE_H
#define NTPGEO_REGISTRY_TABLE_H

#include <sys/types.h>
#include <sys/socket.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/*
 * Where each address block is registered, from the five regional
 * registries' delegation files merged by the ntpgeo-registry helper: one
 * line per range, "first<TAB>last<TAB>CC". Loaded once at startup, before
 * the sandbox, and never changed afterwards.
 * Parsing is strict: any bad line rejects the file.
 */

#define REGISTRY_HEADER "# ntpgeo-registry 1"
#define REGISTRY_COUNTRIES_MAX 676 /* AA to ZZ */

struct registry_v4 {
	uint32_t first, last;
	uint16_t country; /* index into the table's countries */
};

struct registry_v6 {
	uint8_t first[16], last[16];
	uint16_t country;
};

struct registry_table {
	struct registry_v4 *v4; /* by first address, none overlapping */
	struct registry_v6 *v6;
	size_t v4_count, v6_count, v4_capacity, v6_capacity;
	/* The countries present, A to Z; a range holds an index. */
	char countries[REGISTRY_COUNTRIES_MAX][3];
	size_t country_count;
	char fetched[11]; /* YYYY-MM-DD from the file, or "" */
	char changed[16]; /* "2.1%" since the helper's previous file, or "" */
};

/* 0, or -1 with a message naming the line; the table is empty then. */
int registry_table_parse(struct registry_table *, FILE *, char *error,
    size_t size);
int registry_table_load(struct registry_table *, const char *path,
    char *error, size_t size);
void registry_table_clear(struct registry_table *);
/* The registered country's index plus one, or 0 when not listed. */
size_t registry_table_lookup(const struct registry_table *,
    const struct sockaddr *);
/* The code of a country index plus one, "" for 0. */
const char *registry_table_country(const struct registry_table *, size_t);

#endif
