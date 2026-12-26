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
#ifndef NTPGEO_UI_SORT_H
#define NTPGEO_UI_SORT_H

#include <stddef.h>
#include <stdint.h>

/* The ranked tables, each with its own sort column and direction. */
enum ui_table {
	UI_TABLE_COUNTRY,
	UI_TABLE_COUNTRY_VERSIONS,
	UI_TABLE_COUNTRY_VALIDATION,
	UI_TABLE_NETWORKS,
	UI_TABLE_NETWORK_VERSIONS,
	UI_TABLE_NETWORK_VALIDATION,
	UI_TABLE_SOURCES,
	UI_TABLE_KINDS,
	UI_TABLES
};

/* How a column orders in its natural direction. */
enum ui_sort_kind {
	UI_SORT_RANKING, /* no column: the packet ranking */
	UI_SORT_COUNT, /* integers, largest first */
	UI_SORT_RATIO, /* count / denominator, exact, largest first */
	UI_SORT_TEXT, /* names and codes, A to Z, case ignored */
	UI_SORT_BYTES /* addresses: family, then bytes, ascending */
};

/*
 * One row's key. Rows are ordered by group (never reversed), then by the
 * key (reversed on request), then by packets largest first and id smallest
 * first (never reversed, so equal rows keep their order), then by index.
 * The id is the row's position in the ranking, or a network's ASN.
 */
struct ui_sort_entry {
	uint64_t count, denominator, packets, id;
	const char *text;
	unsigned char bytes[17];
	unsigned char kind, reverse, group;
	size_t index;
};

void ui_sort_entries(struct ui_sort_entry *, size_t);
int ui_sort_compare(const struct ui_sort_entry *, const struct ui_sort_entry *);

struct version_stats;
struct validation_stats;
/*
 * Keys of the NTP version columns: 0-3 addresses using NTPv1-4, 4 Old ver%,
 * 5-8 packets per address for NTPv1-4, from DAY (the last 24 hours'
 * packets by version, day_ring.h) over the 24-hour addresses.
 */
void ui_sort_version_key(struct ui_sort_entry *, const struct version_stats *,
    const uint64_t *day, uint64_t packets, int column);
/*
 * Keys of the validation columns: 0 UDP 123, 1-5 Data, Control, Private,
 * Invalid, Truncated, 6 Invalid%, 7 Valid%. Invalid% ranks rows with at
 * least UI_SORT_PERCENT_FLOOR packets first; the rest follow by count.
 */
enum {
	UI_VALIDATION_KEYS = 8,
	UI_SORT_PERCENT_FLOOR = 100
};
void ui_sort_validation_key(struct ui_sort_entry *,
    const struct validation_stats *, int column);
/* Identifiers sort in numeric order through their big-endian bytes. */
void ui_sort_number_bytes(struct ui_sort_entry *, uint64_t);
/* A ratio key; a zero denominator orders as zero. */
void ui_sort_ratio(struct ui_sort_entry *, uint64_t numerator,
    uint64_t denominator);

#endif
