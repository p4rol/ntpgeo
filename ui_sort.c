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
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "analysis_types.h"
#include "ui_sort.h"

static int
text_compare(const char *a, const char *b)
{
	return strcasecmp(a != NULL ? a : "", b != NULL ? b : "");
}

static int
entry_compare(const void *left, const void *right)
{
	const struct ui_sort_entry *a = left, *b = right;
	int order = 0;
	if (a->group != b->group)
		return a->group < b->group ? -1 : 1;
	switch (a->kind) {
	case UI_SORT_RANKING:
		/*
		 * Packets, as the tie-break below, but here so that r reverses
		 * it (until 3.93.0 a reversed ranking kept its order).
		 */
		if (a->packets != b->packets)
			order = a->packets > b->packets ? -1 : 1;
		break;
	case UI_SORT_COUNT:
		if (a->count != b->count)
			order = a->count > b->count ? -1 : 1;
		break;
	case UI_SORT_RATIO: {
		/*
		 * Cross-multiplied in 128 bits: exact for every 64-bit count.
		 */
		__uint128_t lhs = (__uint128_t)a->count * b->denominator,
			    rhs = (__uint128_t)b->count * a->denominator;
		if (lhs != rhs)
			order = lhs > rhs ? -1 : 1;
		break;
	}
	case UI_SORT_TEXT:
		order = text_compare(a->text, b->text);
		break;
	case UI_SORT_BYTES:
		order = memcmp(a->bytes, b->bytes, sizeof(a->bytes));
		break;
	default:
		break;
	}
	if (order != 0)
		return a->reverse ? -order : order;
	if (a->packets != b->packets)
		return a->packets > b->packets ? -1 : 1;
	if (a->id != b->id)
		return a->id < b->id ? -1 : 1;
	return a->index < b->index ? -1 : a->index > b->index ? 1 : 0;
}

void
ui_sort_entries(struct ui_sort_entry *entries, size_t count)
{
	if (count > 1)
		qsort(entries, count, sizeof(*entries), entry_compare);
}

int
ui_sort_compare(const struct ui_sort_entry *a, const struct ui_sort_entry *b)
{
	return entry_compare(a, b);
}

void
ui_sort_number_bytes(struct ui_sort_entry *entry, uint64_t value)
{
	int i;
	entry->kind = UI_SORT_BYTES;
	memset(entry->bytes, 0, sizeof(entry->bytes));
	for (i = 0; i < 8; i++)
		entry->bytes[7 - i] = (unsigned char)(value >> (8 * i));
}

void
ui_sort_ratio(struct ui_sort_entry *entry, uint64_t numerator,
    uint64_t denominator)
{
	entry->kind = UI_SORT_RATIO;
	entry->count = denominator != 0 ? numerator : 0;
	entry->denominator = denominator != 0 ? denominator : 1;
}

void
ui_sort_version_key(struct ui_sort_entry *entry,
    const struct version_stats *stats, const uint64_t *day, uint64_t packets,
    int column)
{
	if (column < 4) {
		entry->kind = UI_SORT_COUNT;
		entry->count = stats->sources[column + 1];
	} else if (column == 4) {
		int v;
		uint64_t old = 0;
		for (v = 1; v < NTP_VERSION_MAX - 1; v++)
			old += stats->packets[v];
		ui_sort_ratio(entry, old, packets);
	} else {
		int v = column - 4;
		ui_sort_ratio(entry, day[v], stats->sources[v]);
	}
}

void
ui_sort_validation_key(struct ui_sort_entry *entry,
    const struct validation_stats *stats, int column)
{
	int i;
	uint64_t total = 0;
	for (i = 0; i < VALIDATION_OUTCOMES; i++)
		total += stats->outcomes[i];
	if (column == 0) {
		entry->kind = UI_SORT_COUNT;
		entry->count = total;
	} else if (column <= VALIDATION_OUTCOMES) {
		entry->kind = UI_SORT_COUNT;
		entry->count = stats->outcomes[column - 1];
	} else if (column == 6) {
		/* A packet or two from a tiny sender must not top the list. */
		entry->group = total < UI_SORT_PERCENT_FLOOR;
		if (entry->group) {
			entry->kind = UI_SORT_COUNT;
			entry->count = stats->outcomes[3];
		} else
			ui_sort_ratio(entry, stats->outcomes[3], total);
	} else
		ui_sort_ratio(entry,
		    stats->outcomes[0] + stats->outcomes[1] +
			stats->outcomes[2],
		    total);
}
