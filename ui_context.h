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
#ifndef NTPGEO_UI_CONTEXT_H
#define NTPGEO_UI_CONTEXT_H

#include <stddef.h>
#include <stdint.h>

#include "ui_sort.h"

struct live_asn;
struct live_source;
struct peeringdb_table;
struct analysis_result;
struct row;

/*
 * The live display's pages, in key and tab order. Code names pages, never
 * numbers, so reordering them is a change here only.
 */
enum ui_page {
	UI_PAGE_COUNTRY = 1,
	UI_PAGE_NETWORKS,
	UI_PAGE_SOURCES,
	UI_PAGE_KINDS,
	UI_PAGE_PROTOCOL,
	UI_PAGE_HEALTH,
	UI_PAGE_COUNT = UI_PAGE_HEALTH
};

static inline int
ui_page_next(int page)
{
	return page % UI_PAGE_COUNT + 1;
}
static inline int
ui_page_previous(int page)
{
	return page > 1 ? page - 1 : UI_PAGE_COUNT;
}
/* Pages with a / search over their main table. */
static inline int
ui_page_searchable(int page)
{
	return page == UI_PAGE_COUNTRY || page == UI_PAGE_NETWORKS ||
	    page == UI_PAGE_SOURCES;
}

enum {
	UI_SEARCH_MAX = 48,
	UI_HEALTH_SECTIONS = 9
};

struct ui_context {
	int page, help_visible, monochrome, escape_help;
	/* q asked "Quit ntpgeo and stop capture? y/n"; the next key answers. */
	int quit_confirm;
	/* ntpgeoctl live: q detaches at once; the capture runs on. */
	int attached;
	/* Cloud providers' ranges, for addresses on screen; NULL off. */
	const struct cloud_table *clouds;
	/*
	 * Address tracking (i) and the memory budget (M). The coordinator sets
	 * tracking_off, budget_now and budget_max every pass and applies a
	 * request: request_tracking 1 off, 2 on; request_budget in bytes.
	 */
	int tracking_off, tracking_confirm;
	int budget_editing, budget_confirm, budget_invalid;
	char budget_text[16];
	uint64_t budget_now, budget_max, budget_pending;
	int request_tracking;
	uint64_t request_budget;
	/*
	 * Per ranked table: the sorted column (an index into its headers; -1 is
	 * the packet ranking of a table with no Packets column), whether it is
	 * reversed, and the columns the last frame showed, which s and S visit.
	 */
	int sort_column[UI_TABLES];
	unsigned char sort_reverse[UI_TABLES];
	uint32_t sort_shown[UI_TABLES];
	int aliases_enabled;
	/*
	 * PeeringDB names, loaded before the UI starts and never changed; NULL
	 * when off or not loaded.
	 */
	const struct peeringdb_table *peeringdb;
	int ntp_view, asn_view, country_view;
	/*
	 * Networks page: g groups the networks by PeeringDB organization;
	 * asn_groups_shown when the rows are groups, group_sizes the networks
	 * in each row (its second half is scratch for sorting).
	 */
	int asn_grouped, asn_groups_shown;
	uint32_t *group_sizes;
	/*
	 * Country page: traffic_* scroll the ranking; traffic_detail_view shows
	 * one country.
	 */
	int traffic_detail_view;
	/* Kinds page: the table's scroll, one provider in detail. */
	int kinds_detail_visible;
	size_t kinds_row_offset, kinds_row_count, kinds_detail_offset,
	    kinds_detail_scroll;
	/* Sources page */
	int source_detail_visible;
	size_t source_row_offset, source_row_count, source_detail_offset,
	    source_detail_scroll;
	/* Health page: traffic rates and source activity */
	int rates_view;
	size_t rates_offset;
	int asn_detail_visible, ntp_detail_visible, health_detail_visible;
	/*
	 * Health follows the terminal width (technical view when wide) until
	 * d makes a choice, which then holds for the session.
	 */
	int health_view_auto;
	size_t selected_row, scroll_row, selected_column, detail_scroll;
	size_t traffic_detail_offset, traffic_detail_scroll, traffic_row_offset,
	    traffic_row_count;
	size_t asn_row_offset, asn_detail_scroll;
	size_t ntp_row_offset, ntp_col_offset;
	size_t health_row_offset;
	/*
	 * First body line of each Health technical section, from the last
	 * frame.
	 */
	size_t health_sections[UI_HEALTH_SECTIONS];
	struct live_asn *sort_cache, *sort_scratch;
	size_t sort_cache_count, sort_cache_capacity;
	struct ui_sort_entry *sort_entries;
	size_t sort_entries_capacity;
	/*
	 * Sources in the order shown: filtered, then sorted. Rebuilt when the
	 * snapshot (its time, rows and count) or cache_generation changes.
	 */
	const struct live_source **source_order;
	/*
	 * Each shown row's rank in its table before the search: a search hides
	 * rows without renumbering the rest. Parallel to source_order and
	 * sort_cache; rank_keys is the Networks lookup they are made from.
	 */
	size_t *source_ranks, *network_ranks;
	struct ui_rank_key *rank_keys;
	size_t source_order_count, source_order_capacity, source_order_input;
	const struct live_source *source_order_base;
	uint64_t source_order_stamp, source_order_generation;
	int source_order_valid;
	/* Bumped by anything that changes a table's rows or order. */
	uint64_t cache_generation;
	/* / search, indexed by page; editing names the page being typed. */
	char search[UI_PAGE_COUNT + 1][UI_SEARCH_MAX];
	int search_editing, escape_search, escape_was_editing;
	char escape_text[UI_SEARCH_MAX];
	size_t escape_offset;
	size_t help_scroll;
	/*
	 * / in help: its own word, so that it never filters a table. MATCH
	 * counts through every page's help, then the shared sections; ORIGIN
	 * is the page a search starts from, and JUMP scrolls to the match.
	 */
	char help_word[UI_SEARCH_MAX], escape_help_text[UI_SEARCH_MAX];
	int help_search_editing, escape_help_editing, help_page, help_origin;
	int help_jump;
	size_t help_match;
};

void ui_context_init(struct ui_context *);
/*
 * The network name to show for asn (ui_asn_display_name with this context's
 * tidy setting and PeeringDB table).
 */
const char *ui_context_network_name(const struct ui_context *, uint32_t asn,
    const char *original);
/*
 * The ranked table the page shows (a detail view follows the table it was
 * opened from), or -1 when the page has none.
 */
int ui_context_view_table(const struct ui_context *);
/* The ranked table on screen, or -1 in detail views and other pages. */
int ui_context_table(const struct ui_context *);
int ui_table_columns(int table);
/* Order two networks as the current Networks table does (<0: a first). */
int ui_context_network_order(const struct ui_context *, const struct live_asn *,
    const struct live_asn *);
void ui_context_destroy(struct ui_context *);
/* A Networks row's name: its organization's when grouped. */
const char *ui_context_row_name(const struct ui_context *,
    const struct live_asn *);
/* How many networks the Networks row holds: 1 unless grouped. */
uint32_t ui_context_group_size(const struct ui_context *, size_t row);
/*
 * The rank of a shown Networks or Sources row (from 1): its place in the
 * table without the search.
 */
size_t ui_context_network_rank(const struct ui_context *, size_t row);
size_t ui_context_source_rank(const struct ui_context *, size_t row);
/* Whether the Networks search (if any) keeps the network. */
int ui_context_network_shown(const struct ui_context *,
    const struct live_asn *);
/* The PeeringDB organization of a network, or 0. */
uint32_t ui_context_network_org(const struct ui_context *, uint32_t asn);
void ui_context_prepare_networks(struct ui_context *,
    const struct analysis_result *, uint64_t *);

int ui_search_match(const char *needle, const char *text);
const char *ui_context_search(const struct ui_context *, int page);
int ui_context_filter_rows(const struct ui_context *, const struct row *, int,
    struct row *);
/*
 * The sources to show, filtered and in the Sources table's order; the
 * pointers stay valid until the next call. Returns -1 on allocation failure.
 */
int ui_context_order_sources(struct ui_context *, uint64_t stamp,
    const struct live_source *, int, const struct live_source *const **);
void ui_context_escape_begin(struct ui_context *);
int ui_context_escape_sequence(struct ui_context *);
struct ui_help_search;
/* Fills in the search for the page shown; PLACE stays the caller's. */
void ui_context_help_search(struct ui_context *, struct ui_help_search *);
void ui_context_scroll_help(struct ui_context *, int direction,
    size_t page_rows);
/*
 * Up/Down (direction -1/1) and Page Up/Down (-2/2) in whatever view is
 * shown: returns UI_ACTION_REDRAW when the view moved.
 */
int ui_context_scroll(struct ui_context *, int direction, size_t page_rows);

enum ui_action {
	UI_ACTION_REDRAW = 1,
	UI_ACTION_STOP = 2,
	UI_ACTION_INVALIDATE = 4
};
int ui_context_key(struct ui_context *, unsigned char);

#endif
