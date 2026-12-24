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
#include "ui_render.h"

/*
 * Page 3, Sources: the busiest sending addresses, full width, with one-address
 * detail (d). Addresses are not devices: NAT merges clients, mobiles roam.
 */

/*
 * The table's columns, in order; s, S and r sort on them. They start as
 * page 2's do: Rank, CC, Country, ASN, then the name.
 */
enum {
	SOURCES_COLUMNS = 10,
	/* Rank, ASN, and Packets to Last seen, right-aligned. */
	SOURCES_NUMERIC = 0x1 | 0x8 | (0xfU << 6)
};

void
traffic_source_cells(struct ui_render_context *ctx,
    const struct live_source *source, uint64_t total, char cells[6][128])
{
	char address[INET6_ADDRSTRLEN];
	const char *org = source->asn_org != NULL ? source->asn_org : "";

	ui_format_sanitize(cells[0], 128,
	    live_source_text(source, address, sizeof(address)));
	ui_format_sanitize(cells[1], 128,
	    source->asn != 0 ?
		ui_context_network_name(ctx->ui, source->asn, org) :
		org[0] ? org :
			 "unknown");
	/* ASN is an identifier, not a packet/source count. */
	if (source->asn != 0)
		ui_format_integer(cells[2], 128, source->asn, 0);
	else
		strlcpy(cells[2], "unknown", 128);
	ui_format_count(cells[3], 128, source->packets);
	ui_format_percent(cells[4], 128,
	    total ? 100.0 * (double)source->packets / (double)total : 0.0,
	    total != 0);
	ui_format_sanitize(cells[5], 128,
	    source->country[0] ? source->country : "??");
}

/* Time since the source's last packet, from the frame's own wall clock. */
static void
source_last_seen(struct ui_render_context *ctx,
    const struct live_source *source, char *dst, size_t size)
{
	time_t now = ctx->view->environment.wall_now;
	ui_format_duration(dst, size,
	    source->last_seen != 0 && now >= source->last_seen ?
		(double)(now - source->last_seen) :
		0.0,
	    UI_TIME_S, source->last_seen != 0 && now >= source->last_seen);
}

static void
source_original(struct ui_render_context *ctx, const char *label,
    const char *original)
{
	char escaped[ASN_ORG_LEN * 4 + 1], line[512];
	size_t pos = 0, used, token,
	       width = ctx->view->environment.width > 2 ?
	    (size_t)ctx->view->environment.width - 2 :
	    1;
	ui_format_original(escaped, sizeof(escaped), original);
	live_frame_printf(ctx, "%s (escaped original):\n", label);
	while (escaped[pos] != '\0') {
		used = 0;
		while (escaped[pos] != '\0') {
			token = escaped[pos] == '\\' ?
			    (escaped[pos + 1] == 'x' ? 4 : 2) :
			    1;
			if (used + token > width ||
			    used + token >= sizeof(line))
				break;
			memcpy(line + used, escaped + pos, token);
			used += token;
			pos += token;
		}
		if (used == 0)
			break;
		line[used] = '\0';
		live_frame_printf(ctx, "  %s\n", line);
	}
}

/* The cloud provider and region holding the address, when one does. */
static void
source_cloud(struct ui_render_context *ctx, const struct live_source *source)
{
	struct sockaddr_storage ss;
	const struct cloud_entry *e;
	const char *region;

	if (ctx->ui->clouds == NULL)
		return;
	memset(&ss, 0, sizeof(ss));
	ss.ss_family = (sa_family_t)source->family;
	if (source->family == AF_INET)
		((struct sockaddr_in *)&ss)->sin_addr = source->addr4;
	else
		((struct sockaddr_in6 *)&ss)->sin6_addr = source->addr6;
	e = cloud_table_lookup(ctx->ui->clouds, (struct sockaddr *)&ss);
	region = cloud_table_region(ctx->ui->clouds, e);
	ui_pair(ctx, "Cloud",
	    e != NULL ? cloud_kind_name(ctx->ui->clouds, e->provider) : "none",
	    "Cloud region", e != NULL && region[0] != '\0' ? region : "-");
}

static void
source_detail(struct ui_render_context *ctx,
    const struct live_source *const *sources, int nsources, uint64_t total,
    int sources_complete)
{
	const struct live_source *source;
	struct live_frame *parent = ctx->frame, body = {0};
	char cells[6][128], index[32], count[32], number[32], seen[64],
	    address[INET6_ADDRSTRLEN];
	live_page_begin(ctx, "Source address detail");
	ctx->frame = &body;
	if (!sources_complete)
		live_text(ctx,
		    "N/A: address tracking incomplete; address counts are a "
		    "retained subset.");
	if (nsources == 0 || sources == NULL) {
		live_text(ctx, "No addresses to show.");
		goto done;
	}
	ctx->ui->source_detail_offset %= (size_t)nsources;
	source = sources[ctx->ui->source_detail_offset];
	ui_format_count(index, sizeof(index),
	    ctx->ui->source_detail_offset + 1);
	ui_format_count(count, sizeof(count), (uint64_t)nsources);
	live_frame_printf(ctx,
	    "Address %s of %s; [/] previous/next; d back to the table\n", index,
	    count);
	traffic_source_cells(ctx, source, total, cells);
	source_original(ctx, "Address",
	    live_source_text(source, address, sizeof(address)));
	ui_pair(ctx, "ASN", cells[2], "Country", cells[5]);
	if (source->asn != 0)
		ui_peeringdb_rows(ctx, source->asn);
	ui_pair(ctx, "Packets", cells[3], "Share", cells[4]);
	source_cloud(ctx, source);
	ui_format_count(number, sizeof(number), source->requests_mode3);
	source_last_seen(ctx, source, seen, sizeof(seen));
	ui_pair(ctx, "Requests", number, "Last seen", seen);
	live_text(ctx,
	    "Share = part of all counted packets; ASN unknown means no network "
	    "matched.");
	if (source->asn_org != NULL && source->asn_org[0] != '\0')
		source_original(ctx, "Organisation", source->asn_org);
	else
		live_text(ctx, "Organisation unavailable: empty stored text.");
done:
	ui_window_at(ctx, parent, &body, &ctx->ui->source_detail_scroll,
	    "; arrows scroll");
}

static const char *const source_headers[] = {"Rank", "CC", "Country", "ASN",
    "Network", "Address", "Packets", "Share", "Requests", "Last seen"};

/* The page's title, totals and notes above the table. */
static void
sources_summary(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, int nsources,
    const uint64_t diagnostics[10], int sources_complete)
{
	char retained[32], count[32];

	live_page_begin(ctx, "Busiest source addresses");
	if (ctx->ui->search_editing == UI_PAGE_SOURCES ||
	    ui_context_search(ctx->ui, UI_PAGE_SOURCES) != NULL) {
		char shown_rows[32], all_rows[32], summary[96];
		ui_format_count(shown_rows, sizeof(shown_rows),
		    (uint64_t)nsources);
		ui_format_count(all_rows, sizeof(all_rows),
		    (uint64_t)ctx->view->traffic.nsources);
		snprintf(summary, sizeof(summary), "%s of %s addresses match",
		    shown_rows, all_rows);
		ui_search_status(ctx, summary);
	}
	ui_format_count(retained, sizeof(retained), diagnostics[3]);
	if (snapshot == NULL)
		live_text(ctx,
		    "Addresses N/A: waiting for the first analysis.");
	else if ((uint64_t)ctx->view->traffic.nsources < diagnostics[3] &&
	    ctx->view->traffic.nsources != UI_SOURCE_CACHE_MAX) {
		/* A full cache is the normal state of a busy server. */
		ui_format_count(count, sizeof(count),
		    (uint64_t)ctx->view->traffic.nsources);
		ui_pair(ctx, "Listed (partial)", count, "kept", retained);
	}
	if (diagnostics[4] != 0)
		live_text(ctx,
		    "Address tracking ran out of memory; page 6 (d) has the "
		    "exact counts.");
	if (!sources_complete)
		live_text(ctx,
		    "N/A: address tracking incomplete; rows describe the "
		    "addresses kept.");
}

/* The width each column would like. */
static void
sources_measure(struct ui_render_context *ctx,
    const struct live_source *const *sources, int nsources, uint64_t total,
    int *sw, int *name_natural)
{
	/* traffic_source_cells index -> table column. */
	static const int fields[] = {5, 4, 3, 6, 7, 1};
	char cells[6][128], requests[32], seen[64];
	int c, i;

	for (i = 0; i < nsources; i++) {
		traffic_source_cells(ctx, sources[i], total, cells);
		for (c = 0; c < 6; c++)
			if (c != 1 && (int)strlen(cells[c]) > sw[fields[c]])
				sw[fields[c]] = (int)strlen(cells[c]);
		if ((int)strlen(cells[1]) > *name_natural)
			*name_natural = (int)strlen(cells[1]);
		if ((int)strlen(ui_country_name(cells[5])) > sw[2])
			sw[2] = (int)strlen(ui_country_name(cells[5]));
		ui_format_count(requests, sizeof(requests),
		    sources[i]->requests_mode3);
		if ((int)strlen(requests) > sw[8])
			sw[8] = (int)strlen(requests);
		source_last_seen(ctx, sources[i], seen, sizeof(seen));
		if ((int)strlen(seen) > sw[9])
			sw[9] = (int)strlen(seen);
	}
	if (sw[2] > 20)
		sw[2] = 20;
}

/*
 * Narrow terminals drop the least important columns first; Network takes
 * the rest, as far as its longest name.
 */
static void
sources_fit(struct ui_render_context *ctx, int *sw, int name_natural, int width)
{
	static const int drop[] = {9, 8, 0, 1, 3, 7, 4};
	int sort = ctx->ui->sort_column[UI_TABLE_SOURCES], omitted = 0, space;
	int country = sw[2];
	size_t d;

	/* Country, the name of CC's code, has only the room names leave. */
	if (sort != 2)
		sw[2] = 0;
	for (d = 0; d < sizeof(drop) / sizeof(drop[0]) &&
	    ui_columns_width(ctx, sw, SOURCES_COLUMNS) > width;
	    d++) {
		if (drop[d] == sort)
			continue;
		sw[drop[d]] = 0;
		omitted = 1;
	}
	/* Address is cut only when nothing else can go. */
	if (ui_columns_width(ctx, sw, SOURCES_COLUMNS) > width)
		sw[5] -= ui_columns_width(ctx, sw, SOURCES_COLUMNS) - width;
	if (sw[5] < 1)
		sw[5] = 1;
	space = width - ui_columns_width(ctx, sw, SOURCES_COLUMNS);
	if (sw[4] != 0 && name_natural > sw[4] && space > 0)
		sw[4] += name_natural - sw[4] < space ? name_natural - sw[4] :
							space;
	space = width - ui_columns_width(ctx, sw, SOURCES_COLUMNS);
	if (sw[2] == 0 && space > country)
		sw[2] = country;
	if (omitted)
		live_text(ctx,
		    "Lower-priority columns omitted for width; d shows an "
		    "address in full.");
}

/* The header and the rows that fit from the scroll offset. */
static void
sources_rows(struct ui_render_context *ctx,
    const struct analysis_result *snapshot,
    const struct live_source *const *sources, int nsources, uint64_t total,
    const int *sw, const char *const *header_values, int height)
{
	char count[32], cells[6][128], rank[32], requests[32], seen[64],
	    line[512];
	int i, shown, rows_left;

	rows_left = height - 2 - ui_rows(ctx, ctx->frame) - 2;
	if (rows_left < 0)
		rows_left = 0;
	shown = nsources > (int)ctx->ui->source_row_offset ?
	    nsources - (int)ctx->ui->source_row_offset :
	    0;
	if (shown > rows_left)
		shown = rows_left;
	ctx->frame->focus_row = (size_t)ui_rows(ctx, ctx->frame) + 1;
	ctx->frame->focus_row_set = ctx->ui->source_row_count != 0;
	ui_sort_mark(ctx, UI_TABLE_SOURCES, header_values, sw, SOURCES_COLUMNS,
	    SOURCES_NUMERIC);
	ui_table_row(ctx, line, sizeof(line), header_values, sw,
	    SOURCES_COLUMNS, SOURCES_NUMERIC);
	live_text(ctx, line);
	if (nsources == 0)
		live_text(ctx,
		    snapshot == NULL ? "Addresses unavailable." :
				       "No addresses yet.");
	for (i = 0; i < shown; i++) {
		const struct live_source *source =
		    sources[ctx->ui->source_row_offset + (size_t)i];
		ui_format_count(rank, sizeof(rank),
		    ui_context_source_rank(ctx->ui,
			ctx->ui->source_row_offset + (size_t)i));
		traffic_source_cells(ctx, source, total, cells);
		ui_format_count(requests, sizeof(requests),
		    source->requests_mode3);
		source_last_seen(ctx, source, seen, sizeof(seen));
		const char *country = ui_country_name(cells[5]);
		const char *values[] = {rank, cells[5],
		    strlen(country) <= (size_t)sw[2] ? country : cells[5],
		    cells[2], cells[1], cells[0], cells[3], cells[4], requests,
		    seen};
		ui_table_row(ctx, line, sizeof(line), values, sw,
		    SOURCES_COLUMNS, SOURCES_NUMERIC);
		live_text(ctx, line);
	}
	ui_format_count(count, sizeof(count), (uint64_t)(nsources - shown));
	ui_pair(ctx, "Addresses not shown", count, NULL, NULL);
}

void
render_sources_page(struct ui_render_context *ctx,
    const struct analysis_result *snapshot,
    const struct live_source *const *sources, int nsources, uint64_t total,
    const uint64_t diagnostics[10])
{
	char marked[SOURCES_COLUMNS][48];
	const char *header_values[SOURCES_COLUMNS];
	int width = ctx->view->environment.width > 0 ?
	    ctx->view->environment.width :
	    80;
	int height = ctx->view->environment.height > 0 ?
	    ctx->view->environment.height :
	    24;
	int sw[SOURCES_COLUMNS] = {4, 2, 7, 7, 8, 16, 8, 6, 8, 9}, c,
	    name_natural = 0;
	int sources_complete =
	    source_tracking_complete(diagnostics[4], diagnostics[9]);
	if (ctx->ui->source_detail_visible) {
		source_detail(ctx, sources, nsources, total, sources_complete);
		return;
	}
	ctx->ui->source_row_count = (size_t)nsources;
	if (nsources != 0)
		ctx->ui->source_row_offset %= (size_t)nsources;
	else
		ctx->ui->source_row_offset = 0;
	sources_summary(ctx, snapshot, nsources, diagnostics, sources_complete);
	for (c = 0; c < SOURCES_COLUMNS; c++) {
		ui_sort_header(ctx, UI_TABLE_SOURCES, c,
		    c == 4 && !ctx->ui->aliases_enabled ? "Registry name" :
							  source_headers[c],
		    marked[c], sizeof(marked[c]));
		header_values[c] = marked[c];
		if ((int)strlen(marked[c]) > sw[c])
			sw[c] = (int)strlen(marked[c]);
	}
	sources_measure(ctx, sources, nsources, total, sw, &name_natural);
	sources_fit(ctx, sw, name_natural, width);
	sources_rows(ctx, snapshot, sources, nsources, total, sw, header_values,
	    height);
}

int
ui_page_sources_render(struct ui_render_context *ctx)
{
	const struct ui_traffic_view *v = &ctx->view->traffic;
	const struct live_source *const *sources;
	/*
	 * Filtered and sorted as pointers into the snapshot, cached per
	 * snapshot.
	 */
	int nsources = ui_context_order_sources(ctx->ui, ctx->view->asof_ns,
	    v->sources, v->nsources, &sources);
	/* Unfiltered or unsorted rows under the status lines would mislead. */
	if (nsources < 0) {
		ctx->frame->failed = 1;
		return -1;
	}
	render_sources_page(ctx, ctx->view->analysis, sources, nsources,
	    v->total, v->diagnostics);
	return ctx->frame->failed ? -1 : 0;
}
