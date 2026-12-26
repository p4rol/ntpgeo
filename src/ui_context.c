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
#include <sys/socket.h>

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "analysis_snapshot.h"
#include "peeringdb.h"
#include "ui_catalog.h"
#include "ui_context.h"
#include "ui_help.h"
#include "ui_row.h"

/*
 * Headers per ranked table, Rank included, and each table's default sort:
 * Packets where it is a column, the packet ranking (-1) in the version
 * tables, Invalid in the validation tables.
 */
/* A Networks row before the search, and its rank then. */
struct ui_rank_key {
	uint64_t key;
	size_t rank;
};

static const int table_columns[UI_TABLES] = {11, 12, 11, 14, 14, 13, 10, 8};
static const int table_default[UI_TABLES] = {3, -1, 7, 7, -1, 9, 6, 3};

int
ui_table_columns(int table)
{
	return table >= 0 && table < UI_TABLES ? table_columns[table] : 0;
}

void
ui_context_init(struct ui_context *c)
{
	int t;
	memset(c, 0, sizeof(*c));
	c->page = UI_PAGE_COUNTRY;
	c->aliases_enabled = 1;
	c->health_view_auto = 1;
	for (t = 0; t < UI_TABLES; t++) {
		c->sort_column[t] = table_default[t];
		/*
		 * Every column after Rank until a frame says which are shown.
		 */
		c->sort_shown[t] = ((1U << table_columns[t]) - 1) & ~1U;
	}
}

const char *
ui_context_network_name(const struct ui_context *c, uint32_t asn,
    const char *original)
{
	const struct peeringdb_entry *entry =
	    c->aliases_enabled ? peeringdb_find(c->peeringdb, asn) : NULL;
	return ui_asn_display_name(asn, original,
	    entry != NULL ? peeringdb_name(c->peeringdb, entry) : NULL,
	    c->aliases_enabled);
}

int
ui_context_view_table(const struct ui_context *c)
{
	if (c->page == UI_PAGE_COUNTRY)
		return c->country_view == 1 ? UI_TABLE_COUNTRY_VERSIONS :
		    c->country_view == 2    ? UI_TABLE_COUNTRY_VALIDATION :
					      UI_TABLE_COUNTRY;
	if (c->page == UI_PAGE_NETWORKS)
		return c->asn_view == 1 ? UI_TABLE_NETWORK_VERSIONS :
		    c->asn_view == 2    ? UI_TABLE_NETWORK_VALIDATION :
					  UI_TABLE_NETWORKS;
	if (c->page == UI_PAGE_SOURCES)
		return UI_TABLE_SOURCES;
	if (c->page == UI_PAGE_KINDS)
		return UI_TABLE_KINDS;
	return -1;
}

int
ui_context_table(const struct ui_context *c)
{
	if ((c->page == UI_PAGE_COUNTRY && c->traffic_detail_view) ||
	    (c->page == UI_PAGE_NETWORKS && c->asn_detail_visible) ||
	    (c->page == UI_PAGE_SOURCES && c->source_detail_visible) ||
	    (c->page == UI_PAGE_KINDS && c->kinds_detail_visible) ||
	    c->help_visible)
		return -1;
	return ui_context_view_table(c);
}

/*
 * Network columns: 1 CC, 2 Country, 3 ASN, 4 Network, then per table: main
 * 5 Addresses, 6 Active 5m, 7 Packets, 8-11 NTPv1-4 packets, 12 Pkts/addr,
 * 13 Share; versions 5-13 the version keys; validation 5-12 its keys.
 */
static void
network_key(const struct ui_context *c, int table, const struct live_asn *a,
    size_t index, struct ui_sort_entry *e)
{
	int column = c->sort_column[table];
	memset(e, 0, sizeof(*e));
	e->packets = a->packets;
	e->id = a->asn;
	e->index = index;
	e->reverse = c->sort_reverse[table];
	if (column < 1) {
		e->kind = UI_SORT_RANKING;
		return;
	}
	if (column == 1 || column == 2) {
		e->kind = UI_SORT_TEXT;
		e->text = a->multi_country ? "MIXED" :
		    a->country[0]          ? a->country :
					     "??";
		if (column == 2)
			e->text = ui_country_name(e->text);
		return;
	}
	if (column == 3) {
		ui_sort_number_bytes(e, a->asn);
		return;
	}
	if (column == 4) {
		e->kind = UI_SORT_TEXT;
		e->text = ui_context_row_name(c, a);
		return;
	}
	if (table == UI_TABLE_NETWORK_VERSIONS) {
		ui_sort_version_key(e, &a->versions, a->day, a->packets,
		    column - 5);
		return;
	}
	if (table == UI_TABLE_NETWORK_VALIDATION) {
		ui_sort_validation_key(e, &a->validation, column - 5);
		return;
	}
	e->kind = UI_SORT_COUNT;
	if (column == 5)
		e->count = a->sources;
	else if (column == 6)
		e->count = a->active5;
	else if (column >= 8 && column <= 11)
		e->count = a->versions.packets[column - 7];
	else if (column == 12)
		ui_sort_ratio(e, day_ring_packets(a->day), a->sources);
	else
		e->count = a->packets;
}

int
ui_context_network_order(const struct ui_context *c, const struct live_asn *a,
    const struct live_asn *b)
{
	struct ui_sort_entry ea, eb;
	int table = ui_context_view_table(c);
	if (table < UI_TABLE_NETWORKS || table > UI_TABLE_NETWORK_VALIDATION)
		table = UI_TABLE_NETWORKS;
	network_key(c, table, a, 0, &ea);
	network_key(c, table, b, 0, &eb);
	return ui_sort_compare(&ea, &eb);
}

static int
reserve_entries(struct ui_context *c, size_t count)
{
	struct ui_sort_entry *entries;
	if (count <= c->sort_entries_capacity)
		return 0;
	entries = reallocarray(c->sort_entries, count, sizeof(*entries));
	if (entries == NULL)
		return -1;
	c->sort_entries = entries;
	c->sort_entries_capacity = count;
	return 0;
}

static int asn_match(const struct ui_context *, const char *,
    const struct live_asn *);

/* The row offset a page's search and scrolling move. */
static size_t *
search_offset(struct ui_context *c, int page)
{
	return page == UI_PAGE_NETWORKS ? &c->asn_row_offset :
	    page == UI_PAGE_SOURCES     ? &c->source_row_offset :
					  &c->traffic_row_offset;
}

int
ui_context_network_shown(const struct ui_context *c, const struct live_asn *a)
{
	const char *needle = ui_context_search(c, UI_PAGE_NETWORKS);

	return needle == NULL || asn_match(c, needle, a);
}

uint32_t
ui_context_network_org(const struct ui_context *c, uint32_t asn)
{
	const struct peeringdb_entry *e =
	    c->peeringdb != NULL ? peeringdb_find(c->peeringdb, asn) : NULL;

	return e != NULL ? e->org : 0;
}

const char *
ui_context_row_name(const struct ui_context *c, const struct live_asn *a)
{
	const struct peeringdb_entry *e;

	if (c->asn_groups_shown &&
	    (e = peeringdb_find(c->peeringdb, a->asn)) != NULL &&
	    e->org != 0 && peeringdb_org_name(c->peeringdb, e)[0] != '\0')
		return peeringdb_org_name(c->peeringdb, e);
	return ui_context_network_name(c, a->asn, a->org);
}

size_t
ui_context_network_rank(const struct ui_context *c, size_t row)
{
	return c->network_ranks != NULL && row < c->sort_cache_count ?
	    c->network_ranks[row] :
	    row + 1;
}

size_t
ui_context_source_rank(const struct ui_context *c, size_t row)
{
	return c->source_order_valid && c->source_ranks != NULL &&
		row < c->source_order_count ?
	    c->source_ranks[row] :
	    row + 1;
}

uint32_t
ui_context_group_size(const struct ui_context *c, size_t row)
{
	return c->asn_groups_shown && row < c->sort_cache_count ?
	    c->group_sizes[row] :
	    1;
}

/* An organization's networks together, its busiest first. */
static int
group_order(const void *a, const void *b)
{
	const struct ui_sort_entry *x = a, *y = b;

	if (x->id != y->id)
		return x->id < y->id ? -1 : 1;
	if (x->count != y->count)
		return x->count > y->count ? -1 : 1;
	return x->index < y->index ? -1 : x->index > y->index;
}

/* One network's figures added to its organization's row. */
static void
group_add(struct live_asn *to, const struct live_asn *from)
{
	size_t i;

	if (strcmp(to->country, from->country) != 0 || from->multi_country)
		to->multi_country = 1;
	to->sources += from->sources;
	to->packets += from->packets;
	to->active5 += from->active5;
	to->cloud_packets += from->cloud_packets;
	to->registry_known += from->registry_known;
	to->registry_elsewhere += from->registry_elsewhere;
	for (i = 0; i < NTP_VERSION_MAX; i++) {
		to->versions.packets[i] += from->versions.packets[i];
		to->versions.sources[i] += from->versions.sources[i];
	}
	for (i = 0; i < VALIDATION_OUTCOMES; i++)
		to->validation.outcomes[i] += from->validation.outcomes[i];
	for (i = 0; i < DAY_RING_LANES; i++)
		to->day[i] += from->day[i];
	to->activity = NULL;
	to->ring = NULL;
}

/*
 * One row per organization, summed over its networks (an address is in one
 * network, so the sums are exact) and keeping its busiest network's ASN;
 * a network without one stays alone. The number of rows.
 */
static size_t
group_networks(struct ui_context *c, size_t count)
{
	struct ui_sort_entry *e = c->sort_entries;
	size_t i, n = 0;

	for (i = 0; i < count; i++) {
		e[i].id = ui_context_network_org(c, c->sort_cache[i].asn);
		e[i].count = c->sort_cache[i].packets;
		e[i].index = i;
	}
	qsort(e, count, sizeof(*e), group_order);
	for (i = 0; i < count; i++) {
		const struct live_asn *a = &c->sort_cache[e[i].index];

		if (n > 0 && e[i].id != 0 && e[i].id == e[i - 1].id) {
			group_add(&c->sort_scratch[n - 1], a);
			c->group_sizes[n - 1]++;
			continue;
		}
		c->sort_scratch[n] = *a;
		c->group_sizes[n++] = 1;
	}
	memcpy(c->sort_cache, c->sort_scratch, n * sizeof(*c->sort_cache));
	return n;
}

/* Room for count rows in the sort cache, its scratch and group sizes. */
static int
grow_cache(struct ui_context *c, size_t count)
{
	struct live_asn *rows;
	struct ui_rank_key *keys;
	uint32_t *sizes;
	size_t *ranks;
	size_t capacity =
	    c->sort_cache_capacity == 0 ? 64 : c->sort_cache_capacity;

	if (count <= c->sort_cache_capacity)
		return 0;
	while (capacity < count) {
		if (capacity > SIZE_MAX / 2) {
			capacity = count;
			break;
		}
		capacity *= 2;
	}
	if ((rows = reallocarray(c->sort_cache, capacity, sizeof(*rows))) ==
	    NULL)
		return -1;
	c->sort_cache = rows;
	if ((rows = reallocarray(c->sort_scratch, capacity, sizeof(*rows))) ==
	    NULL)
		return -1;
	c->sort_scratch = rows;
	if ((sizes = reallocarray(c->group_sizes, capacity,
		 2 * sizeof(*sizes))) == NULL)
		return -1;
	c->group_sizes = sizes;
	if ((ranks = reallocarray(c->network_ranks, capacity,
		 sizeof(*ranks))) == NULL)
		return -1;
	c->network_ranks = ranks;
	if ((keys = reallocarray(c->rank_keys, capacity, sizeof(*keys))) ==
	    NULL)
		return -1;
	c->rank_keys = keys;
	c->sort_cache_capacity = capacity;
	return 0;
}

/* A Networks row's identity across a search: its organization or ASN. */
static uint64_t
network_rank_key(const struct ui_context *c, const struct live_asn *a)
{
	uint32_t org =
	    c->asn_groups_shown ? ui_context_network_org(c, a->asn) : 0;

	return org != 0 ? (UINT64_C(1) << 32) | org : a->asn;
}

static int
rank_key_order(const void *a, const void *b)
{
	const struct ui_rank_key *x = a, *y = b;

	return x->key < y->key ? -1 : x->key > y->key;
}

static size_t networks_build(struct ui_context *,
    const struct analysis_result *, int);

/*
 * The shown rows' ranks: their places in the table built without the
 * search, looked up by network or organization.
 */
static void
network_ranks(struct ui_context *c, const struct analysis_result *snapshot)
{
	struct ui_rank_key want, *found;
	size_t i, all;

	if (ui_context_search(c, UI_PAGE_NETWORKS) == NULL) {
		for (i = 0; i < c->sort_cache_count; i++)
			c->network_ranks[i] = i + 1;
		return;
	}
	all = networks_build(c, snapshot, 0);
	for (i = 0; i < all; i++) {
		c->rank_keys[i].key = network_rank_key(c, &c->sort_cache[i]);
		c->rank_keys[i].rank = i + 1;
	}
	qsort(c->rank_keys, all, sizeof(*c->rank_keys), rank_key_order);
	c->sort_cache_count = networks_build(c, snapshot, 1);
	for (i = 0; i < c->sort_cache_count; i++) {
		want.key = network_rank_key(c, &c->sort_cache[i]);
		found = bsearch(&want, c->rank_keys, all, sizeof(want),
		    rank_key_order);
		c->network_ranks[i] = found != NULL ? found->rank : i + 1;
	}
}

void
ui_context_prepare_networks(struct ui_context *c,
    const struct analysis_result *snapshot, uint64_t *total)
{
	c->asn_groups_shown = 0;
	if (snapshot == NULL) {
		*total = 0;
		c->sort_cache_count = 0;
		return;
	}
	*total = snapshot->requests;
	if (grow_cache(c, snapshot->asn_count) == -1) {
		c->sort_cache_count = 0;
		return;
	}
	c->sort_cache_count = networks_build(c, snapshot, 1);
	network_ranks(c, snapshot);
	c->cache_generation++;
}

/*
 * The snapshot's networks into sort_cache, through the search when
 * SEARCHED, grouped by organization when asked, and in the shown table's
 * order: the number of rows.
 */
static size_t
networks_build(struct ui_context *c, const struct analysis_result *snapshot,
    int searched)
{
	int table;
	size_t count = snapshot->asn_count;

	c->asn_groups_shown = 0;
	if (count != 0)
		memcpy(c->sort_cache, snapshot->asns,
		    count * sizeof(*c->sort_cache));
	if (searched && ui_context_search(c, UI_PAGE_NETWORKS) != NULL) {
		size_t i;
		size_t kept = 0;
		for (i = 0; i < count; i++)
			if (asn_match(c, c->search[UI_PAGE_NETWORKS],
				&c->sort_cache[i]))
				c->sort_cache[kept++] = c->sort_cache[i];
		count = kept;
	}
	if (c->asn_grouped && c->peeringdb != NULL && count != 0 &&
	    reserve_entries(c, count) == 0) {
		count = group_networks(c, count);
		c->asn_groups_shown = 1;
	}
	c->sort_cache_count = count;
	/* Order by the shown table's sort; keys first, then one permutation. */
	table = ui_context_view_table(c);
	if (table < UI_TABLE_NETWORKS || table > UI_TABLE_NETWORK_VALIDATION)
		table = UI_TABLE_NETWORKS;
	if (count > 1 && reserve_entries(c, count) == 0) {
		size_t i;
		for (i = 0; i < count; i++)
			network_key(c, table, &c->sort_cache[i], i,
			    &c->sort_entries[i]);
		ui_sort_entries(c->sort_entries, count);
		uint32_t *sizes = c->group_sizes + c->sort_cache_capacity;
		for (i = 0; i < count; i++)
			c->sort_scratch[i] =
			    c->sort_cache[c->sort_entries[i].index];
		memcpy(c->sort_cache, c->sort_scratch,
		    count * sizeof(*c->sort_cache));
		if (c->asn_groups_shown) {
			for (i = 0; i < count; i++)
				sizes[i] =
				    c->group_sizes[c->sort_entries[i].index];
			memcpy(c->group_sizes, sizes, count * sizeof(*sizes));
		}
	}
	return count;
}

/* Case-insensitive substring match; an empty needle matches everything. */
int
ui_search_match(const char *needle, const char *text)
{
	const char *start;
	size_t n;
	if (needle == NULL || needle[0] == '\0')
		return 1;
	if (text == NULL)
		return 0;
	n = strlen(needle);
	for (start = text; *start != '\0'; start++) {
		size_t i = 0;
		while (i < n && start[i] != '\0' &&
		    tolower((unsigned char)start[i]) ==
			tolower((unsigned char)needle[i]))
			i++;
		if (i == n)
			return 1;
	}
	return 0;
}

const char *
ui_context_search(const struct ui_context *c, int page)
{
	if (c == NULL || !ui_page_searchable(page) ||
	    c->search[page][0] == '\0')
		return NULL;
	return c->search[page];
}

/* A country matches on its code or its full name ("cn" or "china"). */
static int
country_match(const char *needle, const char *code)
{
	return ui_search_match(needle, code) ||
	    ui_search_match(needle, ui_country_name(code));
}

/* The PeeringDB name and aka of asn match too. */
static int
peeringdb_match(const struct ui_context *c, const char *needle, uint32_t asn)
{
	const struct peeringdb_entry *entry =
	    asn != 0 ? peeringdb_find(c->peeringdb, asn) : NULL;
	return entry != NULL &&
	    (ui_search_match(needle, peeringdb_name(c->peeringdb, entry)) ||
		ui_search_match(needle, peeringdb_aka(c->peeringdb, entry)) ||
		(entry->org != 0 &&
		    ui_search_match(needle,
			peeringdb_org_name(c->peeringdb, entry))));
}

static int
source_match(const struct ui_context *c, const char *needle,
    const struct live_source *s)
{
	char asn[16], address[INET6_ADDRSTRLEN];
	(void)snprintf(asn, sizeof(asn), "%u", (unsigned int)s->asn);
	return ui_search_match(needle,
		   live_source_text(s, address, sizeof(address))) ||
	    ui_search_match(needle, s->asn_org) ||
	    peeringdb_match(c, needle, s->asn) ||
	    (s->asn != 0 && ui_search_match(needle, asn)) ||
	    country_match(needle, s->country[0] ? s->country : "??");
}

static int
asn_match(const struct ui_context *c, const char *needle,
    const struct live_asn *a)
{
	char asn[16];
	(void)snprintf(asn, sizeof(asn), "%u", (unsigned int)a->asn);
	return ui_search_match(needle, asn) ||
	    ui_search_match(needle, a->org) ||
	    ui_search_match(needle,
		ui_context_network_name(c, a->asn, a->org)) ||
	    peeringdb_match(c, needle, a->asn) ||
	    country_match(needle, a->country);
}

int
ui_context_filter_rows(const struct ui_context *c, const struct row *rows,
    int count, struct row *out)
{
	int i;
	const char *needle = ui_context_search(c, UI_PAGE_COUNTRY);
	int kept = 0;
	for (i = 0; i < count; i++)
		if (needle == NULL || country_match(needle, rows[i].country))
			out[kept++] = rows[i];
	return kept;
}

/*
 * Source columns, starting as the Networks columns do: 1 CC, 2 Country,
 * 3 ASN, 4 Network, 5 Address, 6 Packets, 7 Share, 8 Requests, 9 Last seen
 * (most recent first).
 */
static void
source_key(const struct ui_context *c, const struct live_source *s,
    size_t index, struct ui_sort_entry *e)
{
	int column = c->sort_column[UI_TABLE_SOURCES];
	memset(e, 0, sizeof(*e));
	e->packets = s->packets;
	e->id = index;
	e->index = index;
	e->reverse = c->sort_reverse[UI_TABLE_SOURCES];
	e->kind = UI_SORT_COUNT;
	if (column == 1 || column == 2) {
		e->kind = UI_SORT_TEXT;
		e->text = s->country[0] ? s->country : "??";
		if (column == 2)
			e->text = ui_country_name(e->text);
	} else if (column == 3)
		ui_sort_number_bytes(e, s->asn);
	else if (column == 4) {
		e->kind = UI_SORT_TEXT;
		e->text = s->asn != 0 ?
		    ui_context_network_name(c, s->asn,
			s->asn_org != NULL ? s->asn_org : "") :
		    s->asn_org != NULL && s->asn_org[0] ? s->asn_org :
							  "unknown";
	} else if (column == 5) {
		e->kind = UI_SORT_BYTES;
		e->bytes[0] = s->family == AF_INET ? 4 : 6;
		if (s->family == AF_INET)
			memcpy(e->bytes + 1, &s->addr4, sizeof(s->addr4));
		else
			memcpy(e->bytes + 1, &s->addr6, sizeof(s->addr6));
	} else if (column == 8)
		e->count = s->requests_mode3;
	else if (column == 9)
		e->count = s->last_seen > 0 ? (uint64_t)s->last_seen : 0;
	else
		e->count = s->packets;
}

/*
 * The snapshot is never modified: the order is a list of pointers into it,
 * rebuilt only when the snapshot, the search or the sort changes. The
 * snapshot arrives in packet order, so that order needs no sort.
 */
int
ui_context_order_sources(struct ui_context *c, uint64_t stamp,
    const struct live_source *sources, int count,
    const struct live_source *const **out)
{
	size_t i;
	int column;
	const char *needle = ui_context_search(c, UI_PAGE_SOURCES);
	size_t kept = 0, n = count > 0 && sources != NULL ? (size_t)count : 0;
	if (c->source_order_valid && c->source_order_stamp == stamp &&
	    c->source_order_base == sources && c->source_order_input == n &&
	    c->source_order_generation == c->cache_generation) {
		*out = c->source_order;
		return (int)c->source_order_count;
	}
	c->source_order_valid = 0;
	if (n > c->source_order_capacity) {
		const struct live_source **order =
		    reallocarray(c->source_order, n, sizeof(*order));
		size_t *ranks;
		if (order == NULL)
			return -1;
		c->source_order = order;
		if ((ranks = reallocarray(c->source_ranks, n,
			 sizeof(*ranks))) == NULL)
			return -1;
		c->source_ranks = ranks;
		c->source_order_capacity = n;
	}
	/* Every address in the table's order, then the search's. */
	for (i = 0; i < n; i++)
		c->source_order[i] = &sources[i];
	column = c->sort_column[UI_TABLE_SOURCES];
	if (n > 1 &&
	    ((column != 6 && column != 7) ||
		c->sort_reverse[UI_TABLE_SOURCES])) {
		const struct live_source **scratch;
		if (reserve_entries(c, n) == -1)
			return -1;
		for (i = 0; i < n; i++)
			source_key(c, c->source_order[i], i,
			    &c->sort_entries[i]);
		ui_sort_entries(c->sort_entries, n);
		scratch = malloc(n * sizeof(*scratch));
		if (scratch == NULL)
			return -1;
		for (i = 0; i < n; i++)
			scratch[i] = c->source_order[c->sort_entries[i].index];
		memcpy(c->source_order, scratch, n * sizeof(*scratch));
		free(scratch);
	}
	for (i = 0; i < n; i++)
		if (needle == NULL ||
		    source_match(c, needle, c->source_order[i])) {
			c->source_order[kept] = c->source_order[i];
			c->source_ranks[kept++] = i + 1;
		}
	c->source_order_count = kept;
	c->source_order_stamp = stamp;
	c->source_order_base = sources;
	c->source_order_input = n;
	c->source_order_generation = c->cache_generation;
	c->source_order_valid = 1;
	*out = c->source_order;
	return (int)kept;
}

/*
 * Esc starts both a cancel and every arrow-key sequence. Remember the search
 * (typed or applied) and its scroll position so an arrow sequence restores it.
 */
void
ui_context_escape_begin(struct ui_context *c)
{
	int page = c->search_editing;
	if (page == 0 && !c->help_visible &&
	    ui_context_search(c, c->page) != NULL)
		page = c->page;
	c->escape_search = page;
	c->escape_was_editing = c->search_editing != 0;
	memcpy(c->escape_help_text, c->help_word,
	    sizeof(c->escape_help_text));
	c->escape_help_editing = c->help_search_editing;
	if (page == 0)
		return;
	memcpy(c->escape_text, c->search[page], sizeof(c->escape_text));
	c->escape_offset = *search_offset(c, page);
}

/*
 * Returns 1 when the restored search was being typed: the arrow is then
 * ignored.
 */
int
ui_context_escape_sequence(struct ui_context *c)
{
	int page = c->escape_search;
	c->escape_search = 0;
	memcpy(c->help_word, c->escape_help_text, sizeof(c->help_word));
	c->help_search_editing = c->escape_help_editing;
	if (page == 0)
		return c->escape_help_editing;
	memcpy(c->search[page], c->escape_text, sizeof(c->search[page]));
	*search_offset(c, page) = c->escape_offset;
	c->search_editing = c->escape_was_editing ? page : 0;
	return c->escape_was_editing;
}

void
ui_context_scroll_help(struct ui_context *c, int direction, size_t page_rows)
{
	size_t step = direction == 2 || direction == -2 ?
	    (page_rows > 1 ? page_rows - 1 : 1) :
	    1;
	if (direction < 0)
		c->help_scroll =
		    c->help_scroll > step ? c->help_scroll - step : 0;
	else if (c->help_scroll <= SIZE_MAX - step)
		c->help_scroll += step; /* clamped when drawn */
}

/*
 * Tables move their first row and clamp to their row count here; text views
 * move their first line and clamp when drawn, where the length is known.
 */
int
ui_context_scroll(struct ui_context *c, int direction, size_t page_rows)
{
	size_t *offset, count = 0, before;
	size_t step = direction == 2 || direction == -2 ?
	    (page_rows > 1 ? page_rows : 1) :
	    1;
	int table = 0;
	if (c->page == UI_PAGE_COUNTRY) {
		if (c->traffic_detail_view)
			offset = &c->traffic_detail_scroll;
		else {
			offset = &c->traffic_row_offset;
			count = c->traffic_row_count;
			table = 1;
		}
	} else if (c->page == UI_PAGE_NETWORKS) {
		if (c->asn_detail_visible)
			offset = &c->asn_detail_scroll;
		else {
			offset = &c->asn_row_offset;
			count = c->sort_cache_count;
			table = 1;
		}
	} else if (c->page == UI_PAGE_SOURCES) {
		if (c->source_detail_visible)
			offset = &c->source_detail_scroll;
		else {
			offset = &c->source_row_offset;
			count = c->source_row_count;
			table = 1;
		}
	} else if (c->page == UI_PAGE_KINDS) {
		if (c->kinds_detail_visible)
			offset = &c->kinds_detail_scroll;
		else {
			offset = &c->kinds_row_offset;
			count = c->kinds_row_count;
			table = 1;
		}
	} else if (c->page == UI_PAGE_PROTOCOL)
		offset = &c->ntp_row_offset;
	else if (c->page == UI_PAGE_HEALTH)
		offset =
		    c->rates_view ? &c->rates_offset : &c->health_row_offset;
	else
		return 0;
	if (table && count == 0)
		return 0;
	before = *offset;
	if (direction < 0)
		*offset = *offset > step ? *offset - step : 0;
	else if (table)
		*offset =
		    *offset + step < count - 1 && *offset + step > *offset ?
		    *offset + step :
		    count - 1;
	else
		*offset =
		    *offset <= SIZE_MAX - step ? *offset + step : SIZE_MAX;
	return *offset != before ? UI_ACTION_REDRAW : 0;
}

/* A key typed in a search box; 0 when it did not change the word. */
static int
search_edit(char *text, unsigned char ch)
{
	size_t length = strlen(text);

	if (ch == 0x7f || ch == 0x08) {
		if (length)
			text[length - 1] = '\0';
	} else if (ch == 0x15)
		text[0] = '\0'; /* Ctrl-U clears the line */
	else if (ch >= 0x20 && ch <= 0x7e && length + 1 < UI_SEARCH_MAX) {
		text[length] = (char)ch;
		text[length + 1] = '\0';
	} else
		return 0;
	return 1;
}

static int
search_key(struct ui_context *c, unsigned char ch)
{
	char *text = c->search[c->search_editing];
	if (ch == '\r' || ch == '\n')
		c->search_editing = 0;
	else if (ch == 0x1b) {
		text[0] = '\0';
		c->search_editing = 0;
	} else if (!search_edit(text, ch))
		return UI_ACTION_REDRAW;
	if (c->search_editing == UI_PAGE_NETWORKS)
		c->asn_row_offset = c->asn_detail_scroll = 0;
	else if (c->search_editing == UI_PAGE_SOURCES)
		c->source_row_offset = c->source_detail_offset =
		    c->source_detail_scroll = 0;
	else
		c->traffic_row_offset = c->traffic_detail_offset =
		    c->traffic_detail_scroll = 0;
	c->cache_generation++;
	return UI_ACTION_REDRAW | UI_ACTION_INVALIDATE;
}
/* Each page's matches in own, and the total with the shared sections. */
static size_t
help_search_counts(const char *word, size_t *own)
{
	size_t total;
	int page;

	own[0] = ui_help_matches(0, word);
	total = own[0];
	for (page = 1; page <= UI_PAGE_COUNT; page++) {
		own[page] = ui_help_matches(page, word);
		total += own[page];
	}
	return total;
}

/* The page help_match is on: a shared section's stays on the page shown. */
static void
help_search_show(struct ui_context *c, const size_t *own)
{
	size_t match = c->help_match;
	int page;

	for (page = 1; page <= UI_PAGE_COUNT; page++) {
		if (match < own[page]) {
			c->page = page;
			break;
		}
		match -= own[page];
	}
	c->help_page = c->page;
	c->help_jump = 1;
	c->help_scroll = 0;
}

/* The first match on or after PAGE, round to the first of all. */
static void
help_search_place(struct ui_context *c, int page)
{
	size_t own[UI_PAGE_COUNT + 1], total, before = 0;
	int p;

	total = help_search_counts(c->help_word, own);
	c->help_page = c->page;
	if (total == 0)
		return;
	for (p = 1; p < page; p++)
		before += own[p];
	c->help_match = before < total ? before : 0;
	help_search_show(c, own);
}

static void
help_search_step(struct ui_context *c, int step)
{
	size_t own[UI_PAGE_COUNT + 1];
	size_t total = help_search_counts(c->help_word, own);

	if (total == 0)
		return;
	c->help_match = (c->help_match + (step > 0 ? 1 : total - 1)) % total;
	help_search_show(c, own);
}

static void
help_search_clear(struct ui_context *c)
{
	c->help_word[0] = '\0';
	c->help_search_editing = 0;
	c->help_match = 0;
}

void
ui_context_help_search(struct ui_context *c, struct ui_help_search *search)
{
	size_t own[UI_PAGE_COUNT + 1], before = 0, shared_before = 0;
	int page;

	search->word = c->help_word;
	search->editing = c->help_search_editing;
	search->current = HELP_NO_MATCH;
	search->total = search->number = 0;
	search->jump = 0;
	if (c->help_word[0] == '\0')
		return;
	/* The page was changed by hand: the search carries on from there. */
	if (c->help_page != c->page && !c->help_search_editing) {
		c->help_origin = c->page;
		help_search_place(c, c->page);
	}
	search->total = help_search_counts(c->help_word, own);
	search->number = search->total ? c->help_match + 1 : 0;
	search->jump = c->help_jump;
	c->help_jump = 0;
	for (page = 1; page <= UI_PAGE_COUNT; page++) {
		if (page < c->page)
			before += own[page];
		shared_before += own[page];
	}
	if (c->help_match >= shared_before)
		search->current = own[c->page] + c->help_match - shared_before;
	else if (c->help_match >= before &&
	    c->help_match < before + own[c->page])
		search->current = c->help_match - before;
}

/* A key typed in help's search box. */
static int
help_search_key(struct ui_context *c, unsigned char ch)
{
	if (ch == '\r' || ch == '\n')
		c->help_search_editing = 0;
	else if (ch == 0x1b)
		help_search_clear(c);
	else if (search_edit(c->help_word, ch))
		help_search_place(c, c->help_origin);
	return UI_ACTION_REDRAW;
}

void
ui_context_destroy(struct ui_context *c)
{
	free(c->sort_cache);
	free(c->sort_scratch);
	free(c->group_sizes);
	free(c->sort_entries);
	free(c->source_order);
	free(c->source_ranks);
	free(c->network_ranks);
	free(c->rank_keys);
	ui_context_init(c);
}

/*
 * s and S move the sort one shown column right or left, wrapping; a
 * version table also stops at its packet ranking (-1). r reverses the
 * current column; a new column starts in its natural direction.
 */
static int
sort_key(struct ui_context *c, int table, unsigned char key)
{
	int positions[33], count = 0, current = 0;
	if (key == 'r')
		c->sort_reverse[table] = !c->sort_reverse[table];
	else {
		int column;
		int i;
		if (table == UI_TABLE_COUNTRY_VERSIONS ||
		    table == UI_TABLE_NETWORK_VERSIONS)
			positions[count++] = -1;
		for (column = 1; column < table_columns[table]; column++)
			if (c->sort_shown[table] & (1U << column))
				positions[count++] = column;
		if (count == 0)
			return 0;
		for (i = 0; i < count; i++)
			if (positions[i] == c->sort_column[table])
				current = i;
		current = key == 's' ? (current + 1) % count :
				       (current + count - 1) % count;
		c->sort_column[table] = positions[current];
		c->sort_reverse[table] = 0;
	}
	if (c->page == UI_PAGE_COUNTRY)
		c->traffic_row_offset = 0;
	else if (c->page == UI_PAGE_NETWORKS)
		c->asn_row_offset = c->asn_detail_scroll = 0;
	else if (c->page == UI_PAGE_KINDS)
		c->kinds_row_offset = 0;
	else
		c->source_row_offset = 0;
	c->cache_generation++;
	return UI_ACTION_REDRAW | UI_ACTION_INVALIDATE;
}

/* Keys of the Country page. */
static int
country_key(struct ui_context *cxt, unsigned char c)
{
	int result = 0;

	if (c == 'd') {
		/*
		 * Detail follows the order of the table it opens from, and d
		 * returns to it.
		 */
		cxt->traffic_detail_view = !cxt->traffic_detail_view;
		/* Detail opens on the focused (top) row of the table. */
		cxt->traffic_detail_offset = cxt->traffic_row_offset;
		cxt->traffic_detail_scroll = 0;
		result |= UI_ACTION_REDRAW;
	} else if ((c == '[' || c == ']') && cxt->traffic_detail_view == 0 &&
	    cxt->country_view != 0) {
		/* The version and validation tables move one row at a time. */
		if (c == ']' &&
		    cxt->traffic_row_offset + 1 < cxt->traffic_row_count)
			cxt->traffic_row_offset++;
		else if (c == '[' && cxt->traffic_row_offset != 0)
			cxt->traffic_row_offset--;
		result |= UI_ACTION_REDRAW;
	} else if ((c == '[' || c == ']') && cxt->traffic_detail_view != 0) {
		if (c == ']' && cxt->traffic_detail_offset < SIZE_MAX)
			cxt->traffic_detail_offset++;
		else if (c == '[' && cxt->traffic_detail_offset != 0)
			cxt->traffic_detail_offset--;
		cxt->traffic_detail_scroll = 0;
		result |= UI_ACTION_REDRAW;
	} else if (cxt->traffic_detail_view != 0 && (c == '{' || c == '}')) {
		if (c == '}' && cxt->traffic_detail_scroll < SIZE_MAX)
			cxt->traffic_detail_scroll++;
		else if (c == '{' && cxt->traffic_detail_scroll != 0)
			cxt->traffic_detail_scroll--;
		result |= UI_ACTION_REDRAW;
	}
	return result;
}

/* Keys of the Networks page. */
static int
names_key(struct ui_context *cxt)
{
	cxt->aliases_enabled = !cxt->aliases_enabled;
	/* A table sorted or searched by name has a new order. */
	cxt->cache_generation++;
	return UI_ACTION_REDRAW | UI_ACTION_INVALIDATE;
}

static int
networks_key(struct ui_context *cxt, unsigned char c)
{
	int result = 0;

	if (c == 'n')
		result |= names_key(cxt);
	else if (c == 'g') {
		cxt->asn_grouped = !cxt->asn_grouped;
		cxt->asn_row_offset = cxt->asn_detail_scroll = 0;
		cxt->cache_generation++;
		result |= UI_ACTION_REDRAW | UI_ACTION_INVALIDATE;
	} else if (c == 'd') {
		cxt->asn_detail_visible = !cxt->asn_detail_visible;
		cxt->asn_detail_scroll = 0;
		result |= UI_ACTION_REDRAW;
	} else if ((c == '[' || c == ']')) {
		if (c == ']' && cxt->asn_row_offset < SIZE_MAX)
			cxt->asn_row_offset++;
		else if (c == '[' && cxt->asn_row_offset != 0)
			cxt->asn_row_offset--;
		cxt->asn_detail_scroll = 0;
		result |= UI_ACTION_REDRAW;
	} else if ((cxt->asn_detail_visible || cxt->asn_view != 0) &&
	    (c == '{' || c == '}')) {
		if (c == '}' && cxt->asn_detail_scroll < SIZE_MAX)
			cxt->asn_detail_scroll++;
		else if (c == '{' && cxt->asn_detail_scroll != 0)
			cxt->asn_detail_scroll--;
		result |= UI_ACTION_REDRAW;
	}
	return result;
}

/* Keys of the Protocol page. */
static int
protocol_key(struct ui_context *cxt, unsigned char c)
{
	int result = 0;

	if (c == 'd') {
		cxt->ntp_detail_visible = !cxt->ntp_detail_visible;
		cxt->ntp_row_offset = 0;
		result |= UI_ACTION_REDRAW;
	} else if ((c == '[' || c == ']')) {
		size_t *offset =
		    cxt->ntp_view != 0 && !cxt->ntp_detail_visible ?
		    &cxt->ntp_col_offset :
		    &cxt->ntp_row_offset;
		if (c == ']' && *offset < SIZE_MAX)
			(*offset)++;
		else if (c == '[' && *offset != 0)
			(*offset)--;
		result |= UI_ACTION_REDRAW;
	} else if (cxt->ntp_view != 0 && !cxt->ntp_detail_visible &&
	    (c == '{' || c == '}')) {
		if (c == '}' && cxt->ntp_row_offset < SIZE_MAX)
			cxt->ntp_row_offset++;
		else if (c == '{' && cxt->ntp_row_offset != 0)
			cxt->ntp_row_offset--;
		result |= UI_ACTION_REDRAW;
	}
	return result;
}

/* Keys of the Sources page. */
static int
sources_key(struct ui_context *cxt, unsigned char c)
{
	int result = 0;

	if (c == 'n' && !cxt->source_detail_visible)
		result |= names_key(cxt);
	else if (c == 'd') {
		cxt->source_detail_visible = !cxt->source_detail_visible;
		cxt->source_detail_offset = cxt->source_row_offset;
		cxt->source_detail_scroll = 0;
		result |= UI_ACTION_REDRAW;
	} else if (cxt->source_detail_visible && (c == '[' || c == ']')) {
		if (c == ']' && cxt->source_detail_offset < SIZE_MAX)
			cxt->source_detail_offset++;
		else if (c == '[' && cxt->source_detail_offset != 0)
			cxt->source_detail_offset--;
		cxt->source_detail_scroll = 0;
		result |= UI_ACTION_REDRAW;
	} else if (cxt->source_detail_visible && (c == '{' || c == '}')) {
		if (c == '}' && cxt->source_detail_scroll < SIZE_MAX)
			cxt->source_detail_scroll++;
		else if (c == '{' && cxt->source_detail_scroll != 0)
			cxt->source_detail_scroll--;
		result |= UI_ACTION_REDRAW;
	}
	return result;
}

/* Keys of the Kinds page: d detail, [ ] the provider, { } scroll. */
static int
kinds_key(struct ui_context *cxt, unsigned char c)
{
	int result = 0;

	if (c == 'd') {
		cxt->kinds_detail_visible = !cxt->kinds_detail_visible;
		cxt->kinds_detail_offset = cxt->kinds_row_offset;
		cxt->kinds_detail_scroll = 0;
		result |= UI_ACTION_REDRAW;
	} else if (cxt->kinds_detail_visible && (c == '[' || c == ']')) {
		if (c == ']' && cxt->kinds_detail_offset < SIZE_MAX)
			cxt->kinds_detail_offset++;
		else if (c == '[' && cxt->kinds_detail_offset != 0)
			cxt->kinds_detail_offset--;
		cxt->kinds_detail_scroll = 0;
		result |= UI_ACTION_REDRAW;
	} else if (cxt->kinds_detail_visible && (c == '{' || c == '}')) {
		if (c == '}' && cxt->kinds_detail_scroll < SIZE_MAX)
			cxt->kinds_detail_scroll++;
		else if (c == '{' && cxt->kinds_detail_scroll != 0)
			cxt->kinds_detail_scroll--;
		result |= UI_ACTION_REDRAW;
	}
	return result;
}

/* Keys of the Health page. */
static int
health_key(struct ui_context *cxt, unsigned char c)
{
	int result = 0;

	if (c == 'r') {
		cxt->rates_view = !cxt->rates_view;
		cxt->rates_offset = 0;
		cxt->health_detail_visible = 0;
		cxt->health_row_offset = 0;
		result |= UI_ACTION_REDRAW;
	} else if (cxt->rates_view && (c == '[' || c == ']')) {
		if (c == ']' && cxt->rates_offset < SIZE_MAX)
			cxt->rates_offset++;
		else if (c == '[' && cxt->rates_offset != 0)
			cxt->rates_offset--;
		result |= UI_ACTION_REDRAW;
	} else if (c == 'd') {
		cxt->rates_view = 0;
		cxt->health_detail_visible = !cxt->health_detail_visible;
		cxt->health_view_auto = 0;
		cxt->health_row_offset = 0;
		result |= UI_ACTION_REDRAW;
	} else if (cxt->health_detail_visible && (c == '[' || c == ']')) {
		int i;
		/*
		 * Jump to the previous or next section heading the last frame
		 * drew.
		 */
		size_t target = cxt->health_row_offset;
		for (i = 0; i < UI_HEALTH_SECTIONS; i++) {
			size_t line = cxt->health_sections[i];
			if (c == ']' && line > cxt->health_row_offset) {
				target = line;
				break;
			}
			if (c == '[' && line < cxt->health_row_offset)
				target = line;
		}
		if (c == '[' && target == cxt->health_row_offset)
			target = 0;
		cxt->health_row_offset = target;
		result |= UI_ACTION_REDRAW;
	} else if ((c == '[' || c == ']')) {
		if (c == ']' && cxt->health_row_offset < SIZE_MAX)
			cxt->health_row_offset++;
		else if (c == '[' && cxt->health_row_offset != 0)
			cxt->health_row_offset--;
		result |= UI_ACTION_REDRAW;
	}
	return result;
}

/* Page keys, checked after the keys every page shares. */
static int (*const page_keys[UI_PAGE_COUNT + 1])(struct ui_context *,
    unsigned char) = {
    [UI_PAGE_COUNTRY] = country_key,
    [UI_PAGE_NETWORKS] = networks_key,
    [UI_PAGE_PROTOCOL] = protocol_key,
    [UI_PAGE_SOURCES] = sources_key,
    [UI_PAGE_HEALTH] = health_key,
    [UI_PAGE_KINDS] = kinds_key,
};

/* Bytes from "8G", "512M", "65536K" or plain bytes; 0 if malformed. */
static uint64_t
budget_parse(const char *text)
{
	uint64_t value = 0, multiplier = 1;
	const char *p;

	for (p = text; *p >= '0' && *p <= '9'; p++) {
		if (value > (UINT64_MAX - 9) / 10)
			return 0;
		value = value * 10 + (uint64_t)(*p - '0');
	}
	if (p == text)
		return 0;
	if (*p == 'K' || *p == 'k')
		multiplier = 1ULL << 10;
	else if (*p == 'M' || *p == 'm')
		multiplier = 1ULL << 20;
	else if (*p == 'G' || *p == 'g')
		multiplier = 1ULL << 30;
	else if (*p != '\0')
		return 0;
	if (multiplier != 1 && p[1] != '\0')
		return 0;
	if (value > UINT64_MAX / multiplier)
		return 0;
	return value * multiplier;
}

/*
 * The budget prompt: digits and one K/M/G suffix, Backspace, Enter to apply
 * (lowering asks first), Esc to cancel. From 16M up to budget_max.
 */
static int
budget_key(struct ui_context *cxt, unsigned char c)
{
	size_t length = strlen(cxt->budget_text);
	uint64_t value;

	if (c == 0x1b) {
		cxt->budget_editing = 0;
		return UI_ACTION_REDRAW;
	}
	if (c == '\r' || c == '\n') {
		value = budget_parse(cxt->budget_text);
		if (value < (16ULL << 20) || value > cxt->budget_max) {
			cxt->budget_invalid = 1;
			return UI_ACTION_REDRAW;
		}
		cxt->budget_editing = 0;
		if (value < cxt->budget_now) {
			cxt->budget_pending = value;
			cxt->budget_confirm = 1;
		} else
			cxt->request_budget = value;
		return UI_ACTION_REDRAW;
	}
	if ((c == 0x7f || c == 0x08) && length > 0)
		cxt->budget_text[length - 1] = '\0';
	else if (((c >= '0' && c <= '9') || strchr("KkMmGg", c) != NULL) &&
	    c != '\0' && length + 1 < sizeof(cxt->budget_text)) {
		cxt->budget_text[length] = (char)c;
		cxt->budget_text[length + 1] = '\0';
	}
	cxt->budget_invalid = 0;
	return UI_ACTION_REDRAW;
}

/* A question or the budget prompt takes the key: 1, with its action. */
static int
prompt_key(struct ui_context *cxt, unsigned char c, int *action)
{
	if (cxt->quit_confirm) {
		cxt->quit_confirm = 0;
		*action = c == 'y' || c == 'Y' ? UI_ACTION_STOP :
						 UI_ACTION_REDRAW;
		return 1;
	}
	if (cxt->tracking_confirm) {
		cxt->tracking_confirm = 0;
		if (c == 'y' || c == 'Y')
			cxt->request_tracking = 1;
		*action = UI_ACTION_REDRAW;
		return 1;
	}
	if (cxt->budget_confirm) {
		cxt->budget_confirm = 0;
		if (c == 'y' || c == 'Y')
			cxt->request_budget = cxt->budget_pending;
		*action = UI_ACTION_REDRAW;
		return 1;
	}
	if (cxt->budget_editing) {
		*action = budget_key(cxt, c);
		return 1;
	}
	return 0;
}

/* The keys that open a question or quit: 1, with their action. */
static int
command_key(struct ui_context *cxt, unsigned char c, int *action)
{
	if (c == 'i') {
		/* Off discards data, so it asks; on does not. */
		if (!cxt->tracking_off)
			cxt->tracking_confirm = 1;
		else
			cxt->request_tracking = 2;
		*action = UI_ACTION_REDRAW;
		return 1;
	}
	if (c == 'M') {
		cxt->budget_editing = 1;
		cxt->budget_invalid = 0;
		cxt->budget_text[0] = '\0';
		*action = UI_ACTION_REDRAW;
		return 1;
	}
	if (c == 'q') {
		*action = UI_ACTION_REDRAW;
		/* On the help page q closes help, like Esc. */
		if (cxt->help_visible) {
			cxt->help_visible = 0;
			help_search_clear(cxt);
		} else if (cxt->attached)
			*action = UI_ACTION_STOP;
		else
			cxt->quit_confirm = 1;
		return 1;
	}
	return 0;
}

/* Esc clears help's search, closes help, or clears the page's search. */
static int
escape_key(struct ui_context *cxt)
{
	if (cxt->help_visible && cxt->help_word[0] != '\0') {
		help_search_clear(cxt);
		return UI_ACTION_REDRAW;
	}
	if (cxt->help_visible) {
		cxt->help_visible = 0;
		return UI_ACTION_REDRAW;
	}
	if (ui_context_search(cxt, cxt->page) != NULL) {
		cxt->search[cxt->page][0] = '\0';
		*search_offset(cxt, cxt->page) = 0;
		cxt->cache_generation++;
		return UI_ACTION_REDRAW | UI_ACTION_INVALIDATE;
	}
	return 0;
}

/*
 * Search filters the table the view shows, so the view stays; only a
 * detail view, which shows one item, goes back to its table.
 */
static void
search_open(struct ui_context *cxt)
{
	if (cxt->page == UI_PAGE_COUNTRY)
		cxt->traffic_detail_view = 0;
	else if (cxt->page == UI_PAGE_SOURCES)
		cxt->source_detail_visible = 0;
	else
		cxt->asn_detail_visible = 0;
	cxt->search_editing = cxt->page;
}

/* v: the next view of the page. */
static int
view_key(struct ui_context *cxt)
{
	int result = UI_ACTION_REDRAW;

	if (cxt->page == UI_PAGE_COUNTRY) {
		cxt->traffic_detail_view = 0;
		cxt->traffic_detail_offset = 0;
		cxt->traffic_detail_scroll = 0;
		cxt->country_view = (cxt->country_view + 1) % 3;
		cxt->traffic_row_offset = 0;
	} else if (cxt->page == UI_PAGE_NETWORKS) {
		cxt->asn_view = (cxt->asn_view + 1) % 3;
		cxt->asn_detail_visible = 0;
		cxt->asn_row_offset = cxt->asn_detail_scroll = 0;
		/* each table keeps its own order */
		cxt->cache_generation++;
		result |= UI_ACTION_INVALIDATE;
	} else {
		cxt->ntp_view = (cxt->ntp_view + 1) % 4;
		cxt->ntp_detail_visible = 0;
		cxt->ntp_row_offset = cxt->ntp_col_offset = 0;
	}
	return result;
}

int
ui_context_key(struct ui_context *cxt, unsigned char c)
{
	int result = 0;
	/*
	 * While typing a search every printable key, including q and digits, is
	 * text.
	 */
	if (cxt->search_editing && cxt->search_editing != cxt->page)
		cxt->search_editing = 0;
	if (cxt->search_editing && c != 3)
		return search_key(cxt, c);
	if (cxt->help_search_editing && !cxt->help_visible)
		cxt->help_search_editing = 0;
	if (cxt->help_search_editing && c != 3)
		return help_search_key(cxt, c);
	/* ^C quits at once, even while a question is asked. */
	if (c == 3)
		return UI_ACTION_STOP;
	if (prompt_key(cxt, c, &result) || command_key(cxt, c, &result))
		return result;
	if (c == '?') {
		cxt->help_visible = !cxt->help_visible;
		cxt->help_scroll = 0;
		help_search_clear(cxt);
		result |= UI_ACTION_REDRAW;
	} else if (c == 0x1b)
		result |= escape_key(cxt);
	else if (c == '/' && cxt->help_visible) {
		cxt->help_search_editing = 1;
		cxt->help_origin = cxt->help_page = cxt->page;
		result |= UI_ACTION_REDRAW;
	} else if (c == '/' && !cxt->help_visible &&
	    ui_page_searchable(cxt->page)) {
		search_open(cxt);
		result |= UI_ACTION_REDRAW;
	} else if (c == 'C') {
		cxt->monochrome = !cxt->monochrome;
		result |= UI_ACTION_REDRAW;
	} else if (c == '\t') {
		cxt->page = ui_page_next(cxt->page);
		cxt->help_scroll = 0;
		result |= UI_ACTION_REDRAW;
	} else if (c >= '1' && c < '1' + UI_PAGE_COUNT) {
		cxt->page = c - '0';
		cxt->help_scroll = 0;
		result |= UI_ACTION_REDRAW;
	} else if (cxt->help_visible) {
		/* Nothing else reaches the page behind help. */
		if ((c == 'n' || c == 'N') && cxt->help_word[0] != '\0') {
			help_search_step(cxt, c == 'n' ? 1 : -1);
			result |= UI_ACTION_REDRAW;
		}
	} else if (c == 'v' &&
	    (cxt->page == UI_PAGE_COUNTRY || cxt->page == UI_PAGE_NETWORKS ||
		cxt->page == UI_PAGE_PROTOCOL))
		result |= view_key(cxt);
	else if ((c == 's' || c == 'S' || c == 'r') &&
	    ui_context_table(cxt) >= 0)
		result |= sort_key(cxt, ui_context_table(cxt), c);
	else if (cxt->page >= 1 && cxt->page <= UI_PAGE_COUNT &&
	    page_keys[cxt->page] != NULL)
		result |= page_keys[cxt->page](cxt, c);
	return result;
}
