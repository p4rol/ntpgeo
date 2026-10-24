#include "ui_context.h"
#include "analysis_snapshot.h"

#include <stdlib.h>
#include <string.h>

void
ui_context_init(struct ui_context *c)
{
	memset(c, 0, sizeof(*c));
	c->page = 1;
	c->aliases_enabled = 1;
	c->sort_mode = ASN_SORT_SHARE;
}

int ui_context_next_page(struct ui_context *c) { return c->page = c->page % 5 + 1; }
int ui_context_previous_page(struct ui_context *c) { return c->page = c->page > 1 ? c->page - 1 : 5; }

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
	c->sort_cache_count = count;
	ui_asn_sort(c, c->sort_cache, count);
	c->cache_generation++;
}

void
ui_context_destroy(struct ui_context *c)
{
	free(c->sort_cache);
	ui_context_init(c);
}

int
ui_context_key(struct ui_context *cxt, unsigned char c)
{
	int result = 0;
	if (c == 'q' || c == 3) {
		result |= UI_ACTION_STOP;
	
		return result;
	}
	if (c == '?') {
		cxt->help_visible = !cxt->help_visible;
		result |= UI_ACTION_REDRAW;
	} else if (c == 0x1b) {
		if (cxt->help_visible) {
			cxt->help_visible = 0;
			result |= UI_ACTION_REDRAW;
		}
	} else if (c == 'C') {
		cxt->monochrome = !cxt->monochrome;
		result |= UI_ACTION_REDRAW;
	} else if (c == '\t') {
		cxt->page = cxt->page % 5 + 1;
		result |= UI_ACTION_REDRAW;
	} else if (c >= '1' && c <= '5') {
		cxt->page = c - '0';
		result |= UI_ACTION_REDRAW;
	}
	else if (c == 'v' && cxt->page >= 1 && cxt->page <= 3) {
		if (cxt->page == 1) {
			cxt->traffic_detail_view = 0;
			cxt->traffic_detail_offset = 0;
			cxt->traffic_detail_scroll = 0;
			cxt->traffic_rates_view = 0;
			cxt->country_view = (cxt->country_view + 1) % 3;
		}
		else if (cxt->page == 2) {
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
	else if (cxt->page == 1 && c == 'r') {
		cxt->traffic_detail_view = 0;
		cxt->traffic_detail_offset = 0;
		cxt->traffic_detail_scroll = 0;
		cxt->country_view = 0;
		cxt->traffic_rates_view = !cxt->traffic_rates_view;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == 1 && c == 'd') {
		cxt->traffic_detail_view = (cxt->traffic_detail_view + 1) % 4;
		cxt->traffic_detail_offset = 0;
		cxt->traffic_detail_scroll = 0;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == 1 && (c == '[' || c == ']') &&
	    (cxt->traffic_detail_view >= 2 || cxt->traffic_rates_view || cxt->country_view != 0)) {
		if (c == ']' && cxt->traffic_detail_offset < SIZE_MAX) cxt->traffic_detail_offset++;
		else if (c == '[' && cxt->traffic_detail_offset != 0) cxt->traffic_detail_offset--;
		cxt->traffic_detail_scroll = 0;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == 1 && cxt->traffic_detail_view != 0 && (c == '{' || c == '}')) {
		if (c == '}' && cxt->traffic_detail_scroll < SIZE_MAX) cxt->traffic_detail_scroll++;
		else if (c == '{' && cxt->traffic_detail_scroll != 0) cxt->traffic_detail_scroll--;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == 2 && c == 'n') {
		cxt->aliases_enabled = !cxt->aliases_enabled;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == 2 && c == 'd') {
		cxt->asn_detail_visible = !cxt->asn_detail_visible;
		cxt->asn_detail_scroll = 0;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == 2 && (c == '[' || c == ']')) {
		if (c == ']' && cxt->asn_row_offset < SIZE_MAX) cxt->asn_row_offset++;
		else if (c == '[' && cxt->asn_row_offset != 0) cxt->asn_row_offset--;
		cxt->asn_detail_scroll = 0;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == 2 && (cxt->asn_detail_visible || cxt->asn_view != 0) && (c == '{' || c == '}')) {
		if (c == '}' && cxt->asn_detail_scroll < SIZE_MAX) cxt->asn_detail_scroll++;
		else if (c == '{' && cxt->asn_detail_scroll != 0) cxt->asn_detail_scroll--;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == 3 && c == 'd') {
		cxt->ntp_detail_visible = !cxt->ntp_detail_visible;
		cxt->ntp_row_offset = 0;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == 3 && (c == '[' || c == ']')) {
		size_t *offset = cxt->ntp_view != 0 && !cxt->ntp_detail_visible ? &cxt->ntp_col_offset : &cxt->ntp_row_offset;
		if (c == ']' && *offset < SIZE_MAX) (*offset)++;
		else if (c == '[' && *offset != 0) (*offset)--;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == 3 && cxt->ntp_view != 0 && !cxt->ntp_detail_visible && (c == '{' || c == '}')) {
		if (c == '}' && cxt->ntp_row_offset < SIZE_MAX) cxt->ntp_row_offset++;
		else if (c == '{' && cxt->ntp_row_offset != 0) cxt->ntp_row_offset--;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == 4 && c == 'd') {
		cxt->health_detail_visible = !cxt->health_detail_visible;
		cxt->health_row_offset = 0;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == 4 && (c == '[' || c == ']')) {
		if (c == ']' && cxt->health_row_offset < SIZE_MAX) cxt->health_row_offset++;
		else if (c == '[' && cxt->health_row_offset != 0) cxt->health_row_offset--;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == 5 && c == 'b') {
		cxt->population_detail_visible = 0; cxt->population_row_offset = 0;
		cxt->population_model_view = 0;
		cxt->population_poll_view = 0;
		cxt->population_bucket_view = !cxt->population_bucket_view;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == 5 && c == 'p') {
		cxt->population_detail_visible = 0; cxt->population_row_offset = 0;
		cxt->population_model_view = 0;
		cxt->population_bucket_view = 0;
		cxt->population_poll_view = (cxt->population_poll_view + 1) % 3;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == 5 && c == 'm') {
		cxt->population_detail_visible = 0; cxt->population_row_offset = 0;
		cxt->population_poll_view = cxt->population_bucket_view = 0;
		cxt->population_model_view = !cxt->population_model_view;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == 5 && c == 'd') {
		cxt->population_detail_visible = !cxt->population_detail_visible;
		cxt->population_row_offset = 0;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == 5 && (c == '[' || c == ']')) {
		if (c == ']' && cxt->population_row_offset < SIZE_MAX) cxt->population_row_offset++;
		else if (c == '[' && cxt->population_row_offset != 0) cxt->population_row_offset--;
		result |= UI_ACTION_REDRAW;
	}
	else if (cxt->page == 2 && (c == 's' || c == 'P' || c == 'S' || c == 'a' || c == 'r')) {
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
