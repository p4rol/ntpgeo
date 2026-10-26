#include "ui_context.h"
#include "analysis_snapshot.h"
#include "ui_catalog.h"
#include "ui_row.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void
ui_context_init(struct ui_context *c)
{
	memset(c, 0, sizeof(*c));
	c->page = UI_PAGE_COUNTRY;
	c->aliases_enabled = 1;
	c->sort_mode = ASN_SORT_SHARE;
}

int ui_context_next_page(struct ui_context *c) { return c->page = ui_page_next(c->page); }
int ui_context_previous_page(struct ui_context *c) { return c->page = ui_page_previous(c->page); }

int
ui_asn_compare(enum asn_sort_mode mode, const struct live_asn *aa, const struct live_asn *bb)
{
	uint64_t av, bv;
	if (mode == ASN_SORT_PACKET_SOURCE) {
		__uint128_t left = (__uint128_t)aa->packets * (bb->sources ? bb->sources : 1);
		__uint128_t right = (__uint128_t)bb->packets * (aa->sources ? aa->sources : 1);
		if (left != right) return left > right ? -1 : 1;
		return aa->asn > bb->asn ? 1 : aa->asn < bb->asn ? -1 : 0;
	}
	if (mode == ASN_SORT_ACTIVE5) { av = aa->active5; bv = bb->active5; }
	else if (mode == ASN_SORT_SOURCES) { av = aa->sources; bv = bb->sources; }
	else { av = aa->packets; bv = bb->packets; }
	if (av != bv) return av < bv ? 1 : -1;
	if (mode == ASN_SORT_SOURCES || mode == ASN_SORT_ACTIVE5) {
		if (aa->packets != bb->packets) return aa->packets < bb->packets ? 1 : -1;
	}
	return aa->asn > bb->asn ? 1 : aa->asn < bb->asn ? -1 : 0;
}

static int packets(const void *a, const void *b) { return ui_asn_compare(ASN_SORT_PACKETS, a, b); }
static int sources(const void *a, const void *b) { return ui_asn_compare(ASN_SORT_SOURCES, a, b); }
static int active(const void *a, const void *b) { return ui_asn_compare(ASN_SORT_ACTIVE5, a, b); }
static int ratio(const void *a, const void *b) { return ui_asn_compare(ASN_SORT_PACKET_SOURCE, a, b); }

void
ui_asn_sort(struct ui_context *c, struct live_asn *rows, size_t count)
{
	int (*compare)(const void *, const void *) = c->sort_mode == ASN_SORT_SOURCES ? sources :
	    c->sort_mode == ASN_SORT_ACTIVE5 ? active : c->sort_mode == ASN_SORT_PACKET_SOURCE ? ratio : packets;
	if (count > 1) qsort(rows, count, sizeof(*rows), compare);
}

static int asn_match(const char *, const struct live_asn *);

/* The row offset a page's search and scrolling move. */
static size_t *
search_offset(struct ui_context *c, int page)
{
	return page == UI_PAGE_NETWORKS ? &c->asn_row_offset :
	    page == UI_PAGE_SOURCES ? &c->source_row_offset : &c->traffic_row_offset;
}

void
ui_context_prepare_networks(struct ui_context *c, const struct analysis_result *snapshot, uint64_t *total)
{
	size_t count;
	if (snapshot == NULL) { *total = 0; c->sort_cache_count = 0; return; }
	count = snapshot->asn_count;
	*total = snapshot->requests;
	if (count > c->sort_cache_capacity) {
		size_t capacity = c->sort_cache_capacity == 0 ? 64 : c->sort_cache_capacity;
		while (capacity < count) {
			if (capacity > SIZE_MAX / 2) { capacity = count; break; }
			capacity *= 2;
		}
		if (capacity > SIZE_MAX / sizeof(*c->sort_cache)) { c->sort_cache_count = 0; return; }
		struct live_asn *rows = realloc(c->sort_cache, capacity * sizeof(*rows));
		if (rows == NULL) { c->sort_cache_count = 0; return; }
		c->sort_cache = rows;
		c->sort_cache_capacity = capacity;
	}
	if (count != 0) memcpy(c->sort_cache, snapshot->asns, count * sizeof(*c->sort_cache));
	if (ui_context_search(c, UI_PAGE_NETWORKS) != NULL) {
		size_t kept = 0;
		for (size_t i = 0; i < count; i++)
			if (asn_match(c->search[UI_PAGE_NETWORKS], &c->sort_cache[i])) c->sort_cache[kept++] = c->sort_cache[i];
		count = kept;
	}
	c->sort_cache_count = count;
	ui_asn_sort(c, c->sort_cache, count);
	c->cache_generation++;
}

/* Case-insensitive substring match; an empty needle matches everything. */
int
ui_search_match(const char *needle, const char *text)
{
	size_t n;
	if (needle == NULL || needle[0] == '\0') return 1;
	if (text == NULL) return 0;
	n = strlen(needle);
	for (const char *start = text; *start != '\0'; start++) {
		size_t i = 0;
		while (i < n && start[i] != '\0' &&
		    tolower((unsigned char)start[i]) == tolower((unsigned char)needle[i])) i++;
		if (i == n) return 1;
	}
	return 0;
}

const char *
ui_context_search(const struct ui_context *c, int page)
{
	if (c == NULL || !ui_page_searchable(page) || c->search[page][0] == '\0') return NULL;
	return c->search[page];
}

/* A country matches on its code or its full name ("cn" or "china"). */
static int
country_match(const char *needle, const char *code)
{
	return ui_search_match(needle, code) || ui_search_match(needle, ui_country_name(code));
}

static int
source_match(const char *needle, const struct live_source *s)
{
	char asn[16];
	(void)snprintf(asn, sizeof(asn), "%u", (unsigned int)s->asn);
	return ui_search_match(needle, s->text) || ui_search_match(needle, s->asn_org) ||
	    (s->asn != 0 && ui_search_match(needle, asn)) ||
	    country_match(needle, s->country[0] ? s->country : "??");
}

static int
asn_match(const char *needle, const struct live_asn *a)
{
	char asn[16];
	(void)snprintf(asn, sizeof(asn), "%u", (unsigned int)a->asn);
	return ui_search_match(needle, asn) || ui_search_match(needle, a->org) ||
	    country_match(needle, a->country);
}

int
ui_context_filter_rows(const struct ui_context *c, const struct row *rows, int count, struct row *out)
{
	const char *needle = ui_context_search(c, UI_PAGE_COUNTRY);
	int kept = 0;
	for (int i = 0; i < count; i++)
		if (needle == NULL || country_match(needle, rows[i].country)) out[kept++] = rows[i];
	return kept;
}

/* Matching sources are copied into UI-owned storage; the snapshot is never
 * modified. On allocation failure the unfiltered rows are returned (-1). */
int
ui_context_filter_sources(struct ui_context *c, const struct live_source *sources, int count,
    const struct live_source **out)
{
	const char *needle = ui_context_search(c, UI_PAGE_SOURCES);
	int kept = 0;
	*out = sources;
	if (needle == NULL || sources == NULL || count <= 0) return count;
	if ((size_t)count > c->source_filter_capacity) {
		struct live_source *rows = realloc(c->source_filter, (size_t)count * sizeof(*rows));
		if (rows == NULL) return -1;
		c->source_filter = rows;
		c->source_filter_capacity = (size_t)count;
	}
	for (int i = 0; i < count; i++)
		if (source_match(needle, &sources[i])) c->source_filter[kept++] = sources[i];
	*out = c->source_filter;
	return kept;
}

/* Esc starts both a cancel and every arrow-key sequence. Remember the search
 * (typed or applied) and its scroll position so an arrow sequence restores it. */
void
ui_context_escape_begin(struct ui_context *c)
{
	int page = c->search_editing;
	if (page == 0 && !c->help_visible && ui_context_search(c, c->page) != NULL) page = c->page;
	c->escape_search = page;
	c->escape_was_editing = c->search_editing != 0;
	if (page == 0) return;
	memcpy(c->escape_text, c->search[page], sizeof(c->escape_text));
	c->escape_offset = *search_offset(c, page);
}

/* Returns 1 when the restored search was being typed: the arrow is then ignored. */
int
ui_context_escape_sequence(struct ui_context *c)
{
	int page = c->escape_search;
	c->escape_search = 0;
	if (page == 0) return 0;
	memcpy(c->search[page], c->escape_text, sizeof(c->search[page]));
	*search_offset(c, page) = c->escape_offset;
	c->search_editing = c->escape_was_editing ? page : 0;
	return c->escape_was_editing;
}

void
ui_context_scroll_help(struct ui_context *c, int direction, size_t page_rows)
{
	size_t step = direction == 2 || direction == -2 ? (page_rows > 1 ? page_rows - 1 : 1) : 1;
	if (direction < 0) c->help_scroll = c->help_scroll > step ? c->help_scroll - step : 0;
	else if (c->help_scroll <= SIZE_MAX - step) c->help_scroll += step; /* clamped when drawn */
}

/* Tables move their first row and clamp to their row count here; text views
 * move their first line and clamp when drawn, where the length is known. */
int
ui_context_scroll(struct ui_context *c, int direction, size_t page_rows)
{
	size_t *offset, count = 0, before;
	size_t step = direction == 2 || direction == -2 ? (page_rows > 1 ? page_rows : 1) : 1;
	int table = 0;
	if (c->page == UI_PAGE_COUNTRY) {
		if (c->traffic_detail_view) offset = &c->traffic_detail_scroll;
		else if (c->country_view == 2) offset = &c->traffic_detail_offset;
		else { offset = &c->traffic_row_offset; count = c->traffic_row_count; table = 1; }
	} else if (c->page == UI_PAGE_NETWORKS) {
		if (c->asn_detail_visible) offset = &c->asn_detail_scroll;
		else { offset = &c->asn_row_offset; count = c->sort_cache_count; table = 1; }
	} else if (c->page == UI_PAGE_SOURCES) {
		if (c->source_detail_visible) offset = &c->source_detail_scroll;
		else { offset = &c->source_row_offset; count = c->source_row_count; table = 1; }
	} else if (c->page == UI_PAGE_PROTOCOL) offset = &c->ntp_row_offset;
	else if (c->page == UI_PAGE_POPULATION) offset = &c->population_row_offset;
	else if (c->page == UI_PAGE_HEALTH) offset = c->rates_view ? &c->rates_offset : &c->health_row_offset;
	else return 0;
	if (table && count == 0) return 0;
	before = *offset;
	if (direction < 0) *offset = *offset > step ? *offset - step : 0;
	else if (table) *offset = *offset + step < count - 1 && *offset + step > *offset ? *offset + step : count - 1;
	else *offset = *offset <= SIZE_MAX - step ? *offset + step : SIZE_MAX;
	return *offset != before ? UI_ACTION_REDRAW : 0;
}

static int
search_key(struct ui_context *c, unsigned char ch)
{
	char *text = c->search[c->search_editing];
	size_t length = strlen(text);
	if (ch == '\r' || ch == '\n') c->search_editing = 0;
	else if (ch == 0x1b) { text[0] = '\0'; c->search_editing = 0; }
	else if (ch == 0x7f || ch == 0x08) { if (length) text[length - 1] = '\0'; }
	else if (ch == 0x15) text[0] = '\0'; /* Ctrl-U clears the line */
	else if (ch >= 0x20 && ch <= 0x7e && length + 1 < UI_SEARCH_MAX) { text[length] = (char)ch; text[length + 1] = '\0'; }
	else return UI_ACTION_REDRAW;
	if (c->search_editing == UI_PAGE_NETWORKS) { c->asn_row_offset = c->asn_detail_scroll = 0; c->cache_generation++; }
	else if (c->search_editing == UI_PAGE_SOURCES) c->source_row_offset = c->source_detail_offset = c->source_detail_scroll = 0;
	else c->traffic_row_offset = c->traffic_detail_offset = c->traffic_detail_scroll = 0;
	return UI_ACTION_REDRAW | UI_ACTION_INVALIDATE;
}
void
ui_context_destroy(struct ui_context *c)
{
	free(c->sort_cache);
	free(c->source_filter);
	ui_context_init(c);
}

int
ui_context_key(struct ui_context *cxt, unsigned char c)
{
	int result = 0;
	/* While typing a search every printable key, including q and digits, is text. */
	if (cxt->search_editing && cxt->search_editing != cxt->page) cxt->search_editing = 0;
	if (cxt->search_editing && c != 3) return search_key(cxt, c);
	if (c == 'q' || c == 3) {
		result |= UI_ACTION_STOP;
	
		return result;
	}
	if (c == '?') {
		cxt->help_visible = !cxt->help_visible;
		cxt->help_scroll = 0;
		result |= UI_ACTION_REDRAW;
	} else if (c == 0x1b) {
		if (cxt->help_visible) {
			cxt->help_visible = 0;
			result |= UI_ACTION_REDRAW;
		} else if (ui_context_search(cxt, cxt->page) != NULL) {
			cxt->search[cxt->page][0] = '\0';
			*search_offset(cxt, cxt->page) = 0;
			cxt->cache_generation++;
			result |= UI_ACTION_REDRAW | UI_ACTION_INVALIDATE;
		}
	} else if (c == '/' && !cxt->help_visible && ui_page_searchable(cxt->page)) {
		/* Search filters the table the view shows, so the view stays; only a
		 * detail view, which shows one item, goes back to its table. */
		if (cxt->page == UI_PAGE_COUNTRY) cxt->traffic_detail_view = 0;
		else if (cxt->page == UI_PAGE_SOURCES) cxt->source_detail_visible = 0;
		else cxt->asn_detail_visible = 0;
		cxt->search_editing = cxt->page;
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
	}
	else if (c == 'v' && (cxt->page == UI_PAGE_COUNTRY || cxt->page == UI_PAGE_NETWORKS || cxt->page == UI_PAGE_PROTOCOL)) {
		if (cxt->page == UI_PAGE_COUNTRY) {
			cxt->traffic_detail_view = 0;
			cxt->traffic_detail_offset = 0;
			cxt->traffic_detail_scroll = 0;
			cxt->country_view = (cxt->country_view + 1) % 3;
		}
		else if (cxt->page == UI_PAGE_NETWORKS) {
			cxt->asn_view = (cxt->asn_view + 1) % 3;
			cxt->asn_detail_visible = 0;
			cxt->asn_row_offset = cxt->asn_detail_scroll = 0;
		}
		else {
			cxt->ntp_view = (cxt->ntp_view + 1) % 4;
			cxt->ntp_detail_visible = 0;
			cxt->ntp_row_offset = cxt->ntp_col_offset = 0;
		}
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_COUNTRY && c == 'd') {
		cxt->traffic_detail_view = !cxt->traffic_detail_view;
		cxt->country_view = 0;
		/* Detail opens on the focused (top) row of the table. */
		cxt->traffic_detail_offset = cxt->traffic_row_offset;
		cxt->traffic_detail_scroll = 0;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_COUNTRY && (c == '[' || c == ']') &&
	    cxt->traffic_detail_view == 0 && cxt->country_view == 1) {
		/* The version table scrolls with the ranking, one row at a time. */
		if (c == ']' && cxt->traffic_row_offset + 1 < cxt->traffic_row_count) cxt->traffic_row_offset++;
		else if (c == '[' && cxt->traffic_row_offset != 0) cxt->traffic_row_offset--;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_COUNTRY && (c == '[' || c == ']') &&
	    (cxt->traffic_detail_view != 0 || cxt->country_view != 0)) {
		if (c == ']' && cxt->traffic_detail_offset < SIZE_MAX) cxt->traffic_detail_offset++;
		else if (c == '[' && cxt->traffic_detail_offset != 0) cxt->traffic_detail_offset--;
		cxt->traffic_detail_scroll = 0;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_COUNTRY && cxt->traffic_detail_view != 0 && (c == '{' || c == '}')) {
		if (c == '}' && cxt->traffic_detail_scroll < SIZE_MAX) cxt->traffic_detail_scroll++;
		else if (c == '{' && cxt->traffic_detail_scroll != 0) cxt->traffic_detail_scroll--;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_NETWORKS && c == 'n') {
		cxt->aliases_enabled = !cxt->aliases_enabled;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_NETWORKS && c == 'd') {
		cxt->asn_detail_visible = !cxt->asn_detail_visible;
		cxt->asn_detail_scroll = 0;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_NETWORKS && (c == '[' || c == ']')) {
		if (c == ']' && cxt->asn_row_offset < SIZE_MAX) cxt->asn_row_offset++;
		else if (c == '[' && cxt->asn_row_offset != 0) cxt->asn_row_offset--;
		cxt->asn_detail_scroll = 0;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_NETWORKS && (cxt->asn_detail_visible || cxt->asn_view != 0) && (c == '{' || c == '}')) {
		if (c == '}' && cxt->asn_detail_scroll < SIZE_MAX) cxt->asn_detail_scroll++;
		else if (c == '{' && cxt->asn_detail_scroll != 0) cxt->asn_detail_scroll--;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_PROTOCOL && c == 'd') {
		cxt->ntp_detail_visible = !cxt->ntp_detail_visible;
		cxt->ntp_row_offset = 0;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_PROTOCOL && (c == '[' || c == ']')) {
		size_t *offset = cxt->ntp_view != 0 && !cxt->ntp_detail_visible ? &cxt->ntp_col_offset : &cxt->ntp_row_offset;
		if (c == ']' && *offset < SIZE_MAX) (*offset)++;
		else if (c == '[' && *offset != 0) (*offset)--;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_PROTOCOL && cxt->ntp_view != 0 && !cxt->ntp_detail_visible && (c == '{' || c == '}')) {
		if (c == '}' && cxt->ntp_row_offset < SIZE_MAX) cxt->ntp_row_offset++;
		else if (c == '{' && cxt->ntp_row_offset != 0) cxt->ntp_row_offset--;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_SOURCES && c == 'd') {
		cxt->source_detail_visible = !cxt->source_detail_visible;
		cxt->source_detail_offset = cxt->source_row_offset;
		cxt->source_detail_scroll = 0;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_SOURCES && cxt->source_detail_visible && (c == '[' || c == ']')) {
		if (c == ']' && cxt->source_detail_offset < SIZE_MAX) cxt->source_detail_offset++;
		else if (c == '[' && cxt->source_detail_offset != 0) cxt->source_detail_offset--;
		cxt->source_detail_scroll = 0;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_SOURCES && cxt->source_detail_visible && (c == '{' || c == '}')) {
		if (c == '}' && cxt->source_detail_scroll < SIZE_MAX) cxt->source_detail_scroll++;
		else if (c == '{' && cxt->source_detail_scroll != 0) cxt->source_detail_scroll--;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_HEALTH && c == 'r') {
		cxt->rates_view = !cxt->rates_view;
		cxt->rates_offset = 0;
		cxt->health_detail_visible = 0;
		cxt->health_row_offset = 0;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_HEALTH && cxt->rates_view && (c == '[' || c == ']')) {
		if (c == ']' && cxt->rates_offset < SIZE_MAX) cxt->rates_offset++;
		else if (c == '[' && cxt->rates_offset != 0) cxt->rates_offset--;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_HEALTH && c == 'd') {
		cxt->rates_view = 0;
		cxt->health_detail_visible = !cxt->health_detail_visible;
		cxt->health_row_offset = 0;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_HEALTH && (c == '[' || c == ']')) {
		if (c == ']' && cxt->health_row_offset < SIZE_MAX) cxt->health_row_offset++;
		else if (c == '[' && cxt->health_row_offset != 0) cxt->health_row_offset--;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_POPULATION && c == 'b') {
		cxt->population_detail_visible = 0; cxt->population_row_offset = 0;
		cxt->population_model_view = 0;
		cxt->population_poll_view = 0;
		cxt->population_bucket_view = !cxt->population_bucket_view;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_POPULATION && c == 'p') {
		cxt->population_detail_visible = 0; cxt->population_row_offset = 0;
		cxt->population_model_view = 0;
		cxt->population_bucket_view = 0;
		cxt->population_poll_view = (cxt->population_poll_view + 1) % 3;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_POPULATION && c == 'm') {
		cxt->population_detail_visible = 0; cxt->population_row_offset = 0;
		cxt->population_poll_view = cxt->population_bucket_view = 0;
		cxt->population_model_view = !cxt->population_model_view;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_POPULATION && c == 'd') {
		cxt->population_detail_visible = !cxt->population_detail_visible;
		cxt->population_row_offset = 0;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_POPULATION && (c == '[' || c == ']')) {
		if (c == ']' && cxt->population_row_offset < SIZE_MAX) cxt->population_row_offset++;
		else if (c == '[' && cxt->population_row_offset != 0) cxt->population_row_offset--;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == UI_PAGE_NETWORKS && (c == 's' || c == 'P' || c == 'S' || c == 'a' || c == 'r')) {
		cxt->sort_mode = c == 's' ? ASN_SORT_SOURCES :
		    c == 'P' ? ASN_SORT_PACKETS : c == 'S' ? ASN_SORT_SHARE :
		    c == 'a' ? ASN_SORT_ACTIVE5 : ASN_SORT_PACKET_SOURCE;
		cxt->sort_cache_count = 0;
		cxt->cache_generation++;
		result |= UI_ACTION_INVALIDATE;
		cxt->asn_row_offset = cxt->asn_detail_scroll = 0;
		result |= UI_ACTION_REDRAW;
	}
	return result;
}
