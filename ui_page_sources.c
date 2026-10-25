#include "ui_render.h"

/* Page 3, Sources: the busiest sending addresses, full width, with one-address
 * detail (d). Addresses are not devices: NAT merges clients, mobiles roam. */

void
traffic_source_cells(struct ui_render_context *ctx, const struct live_source *source, uint64_t total, char cells[6][128])
{
	(void)ctx;
	ui_format_sanitize(cells[0], 128, source->text);
	ui_format_sanitize(cells[1], 128, source->asn_org[0] ? source->asn_org : "unknown");
	/* ASN is an identifier, not a packet/source count. */
	if (source->asn != 0) ui_format_integer(cells[2], 128, source->asn, 0);
	else strlcpy(cells[2], "unknown", 128);
	ui_format_count(cells[3], 128, source->packets);
	ui_format_percent(cells[4], 128, total ?
	    100.0 * (double)source->packets / (double)total : 0.0, total != 0);
	ui_format_sanitize(cells[5], 128, source->country[0] ? source->country : "??");
}

/* Time since the source's last packet, from the frame's own wall clock. */
static void
source_last_seen(struct ui_render_context *ctx, const struct live_source *source, char *dst, size_t size)
{
	time_t now = ctx->view->environment.wall_now;
	ui_format_duration(dst, size, source->last_seen != 0 && now >= source->last_seen ?
	    (double)(now - source->last_seen) : 0.0, UI_TIME_S, source->last_seen != 0 && now >= source->last_seen);
}

static void
source_original(struct ui_render_context *ctx, const char *label, const char *original)
{
	char escaped[ASN_ORG_LEN * 4 + 1], line[512];
	size_t pos = 0, used, token, width = ctx->view->environment.width > 2 ? (size_t)ctx->view->environment.width - 2 : 1;
	ui_format_original(escaped, sizeof(escaped), original);
	live_frame_printf(ctx, "%s (escaped original):\n", label);
	while (escaped[pos] != '\0') {
		used = 0;
		while (escaped[pos] != '\0') {
			token = escaped[pos] == '\\' ? (escaped[pos + 1] == 'x' ? 4 : 2) : 1;
			if (used + token > width || used + token >= sizeof(line)) break;
			memcpy(line + used, escaped + pos, token); used += token; pos += token;
		}
		if (used == 0) break;
		line[used] = '\0'; live_frame_printf(ctx, "  %s\n", line);
	}
}

static void
source_detail(struct ui_render_context *ctx, const struct live_source *sources, int nsources, uint64_t total, int sources_complete)
{
	struct live_frame *parent = ctx->frame, body = {0};
	char cells[6][128], index[32], count[32], number[32], seen[64];
	live_page_begin(ctx, "Source address detail");
	ctx->frame = &body;
	if (!sources_complete) live_text(ctx, "N/A: source tracking incomplete; source counts are a retained subset.");
	if (nsources == 0 || sources == NULL) { live_text(ctx, "Source rows unavailable or empty."); goto done; }
	ctx->ui->source_detail_offset %= (size_t)nsources;
	const struct live_source *source = &sources[ctx->ui->source_detail_offset];
	ui_format_count(index, sizeof(index), ctx->ui->source_detail_offset + 1);
	ui_format_count(count, sizeof(count), (uint64_t)nsources);
	live_frame_printf(ctx, "Source row %s of %s; [/] select; d back to the table\n", index, count);
	traffic_source_cells(ctx, source, total, cells);
	source_original(ctx, "Address", source->text);
	ui_pair(ctx, "ASN", cells[2], "Country", cells[5]);
	ui_pair(ctx, "DataPkts", cells[3], "Share", cells[4]);
	ui_format_count(number, sizeof(number), source->requests_mode3);
	source_last_seen(ctx, source, seen, sizeof(seen));
	ui_pair(ctx, "Requests (mode 3)", number, "Last seen", seen);
	live_text(ctx, "Share denominator: all accounted data; ASN 0 means unknown.");
	if (source->asn_org[0] != '\0') source_original(ctx, "Organization", source->asn_org);
	else live_text(ctx, "Organization unavailable: empty stored text.");
done:
	ui_window_at(ctx, parent, &body, &ctx->ui->source_detail_scroll, "; {/} scroll");
}

void
render_sources_page(struct ui_render_context *ctx, const struct analysis_result *snapshot,
    const struct live_source *sources, int nsources, uint64_t total, const uint64_t diagnostics[10])
{
	static const char *const headers[] = {"Rank", "Source address", "Org", "ASN", "CC", "DataPkts", "Share", "Requests", "Last seen"};
	char retained[32], rows_text[32], count[32], cells[6][128], rank[32], requests[32], seen[64], line[512];
	int width = ctx->view->environment.width > 0 ? ctx->view->environment.width : 80;
	int height = ctx->view->environment.height > 0 ? ctx->view->environment.height : 24;
	int sw[] = {4, 16, 8, 7, 2, 8, 6, 8, 9}, omitted = 0, shown, rows_left, space;
	int sources_complete = source_tracking_complete(diagnostics[4], diagnostics[9]);
	if (ctx->ui->source_detail_visible) { source_detail(ctx, sources, nsources, total, sources_complete); return; }
	ctx->ui->source_row_count = (size_t)nsources;
	if (nsources != 0) ctx->ui->source_row_offset %= (size_t)nsources;
	else ctx->ui->source_row_offset = 0;
	live_page_begin(ctx, "Top source addresses");
	if (ctx->ui->search_editing == UI_PAGE_SOURCES || ui_context_search(ctx->ui, UI_PAGE_SOURCES) != NULL) {
		char shown_rows[32], all_rows[32], summary[96];
		ui_format_count(shown_rows, sizeof(shown_rows), (uint64_t)nsources);
		ui_format_count(all_rows, sizeof(all_rows), (uint64_t)ctx->view->traffic.nsources);
		snprintf(summary, sizeof(summary), "%s of %s sources match", shown_rows, all_rows);
		ui_search_status(ctx, summary);
	}
	ui_format_count(retained, sizeof(retained), diagnostics[3]);
	ui_format_count(rows_text, sizeof(rows_text), (uint64_t)ctx->view->traffic.nsources);
	ui_pair(ctx, "SOURCES (retained)", retained, "Busiest shown", rows_text);
	live_text(ctx, "Busiest first. Share = part of all accounted packets; Requests = mode-3 client requests.");
	if (snapshot == NULL) live_text(ctx, "Source rows N/A: awaiting immutable snapshot.");
	else if ((uint64_t)ctx->view->traffic.nsources < diagnostics[3]) {
		ui_format_count(count, sizeof(count), (uint64_t)ctx->view->traffic.nsources);
		ui_pair(ctx, ctx->view->traffic.nsources == UI_SOURCE_CACHE_MAX ? "Partial source cache" : "Partial source snapshot", count, "retained", retained);
	}
	if (diagnostics[4] != 0) live_text(ctx, "Source allocation loss recorded; page 6 (d) has the exact failure counts.");
	if (!sources_complete) live_text(ctx, "N/A: source tracking incomplete; source rows describe retained addresses.");
	for (int i = 0; i < nsources; i++) {
		traffic_source_cells(ctx, &sources[i], total, cells);
		int fields[] = {1, 2, 3, 5, 6, 4};
		for (int c = 0; c < 6; c++) if (c != 1 && (int)strlen(cells[c]) > sw[fields[c]]) sw[fields[c]] = (int)strlen(cells[c]);
		ui_format_count(requests, sizeof(requests), sources[i].requests_mode3);
		if ((int)strlen(requests) > sw[7]) sw[7] = (int)strlen(requests);
		source_last_seen(ctx, &sources[i], seen, sizeof(seen));
		if ((int)strlen(seen) > sw[8]) sw[8] = (int)strlen(seen);
	}
	/* Narrow terminals drop the least important columns first; Org takes the rest. */
	static const int drop[] = {8, 7, 0, 4, 3, 6, 2};
	for (size_t i = 0; i < sizeof(drop) / sizeof(drop[0]) && ui_columns_width(ctx, sw, 9) > width; i++) {
		sw[drop[i]] = 0; omitted = 1;
	}
	if (ui_columns_width(ctx, sw, 9) > width) sw[1] -= ui_columns_width(ctx, sw, 9) - width;
	if (sw[1] < 1) sw[1] = 1;
	space = width - ui_columns_width(ctx, sw, 9);
	if (sw[2] != 0 && space > 0) { int org = sw[2] + space; sw[2] = org > 40 ? 40 : org; }
	if (omitted) live_text(ctx, "Lower-priority columns omitted for width; d shows an address in full.");
	rows_left = height - 2 - ui_rows(ctx, ctx->frame) - 2;
	if (rows_left < 0) rows_left = 0;
	shown = nsources > (int)ctx->ui->source_row_offset ? nsources - (int)ctx->ui->source_row_offset : 0;
	if (shown > rows_left) shown = rows_left;
	ctx->frame->focus_row = (size_t)ui_rows(ctx, ctx->frame) + 1;
	ctx->frame->focus_row_set = ctx->ui->source_row_count != 0;
	ui_table_row(ctx, line, sizeof(line), headers, sw, 9, 480);
	live_text(ctx, line);
	if (nsources == 0) live_text(ctx, snapshot == NULL ? "Source rows unavailable." : "No source rows in snapshot.");
	for (int i = 0; i < shown; i++) {
		const struct live_source *source = &sources[ctx->ui->source_row_offset + (size_t)i];
		ui_format_count(rank, sizeof(rank), (uint64_t)ctx->ui->source_row_offset + (uint64_t)i + 1);
		traffic_source_cells(ctx, source, total, cells);
		ui_format_count(requests, sizeof(requests), source->requests_mode3);
		source_last_seen(ctx, source, seen, sizeof(seen));
		const char *values[] = {rank, cells[0], cells[1], cells[2], cells[5], cells[3], cells[4], requests, seen};
		ui_table_row(ctx, line, sizeof(line), values, sw, 9, 480);
		live_text(ctx, line);
	}
	ui_format_count(count, sizeof(count), (uint64_t)(nsources - shown));
	ui_pair(ctx, "Source rows not shown", count, NULL, NULL);
}

int
ui_page_sources_render(struct ui_render_context *ctx)
{
	const struct ui_traffic_view *v = &ctx->view->traffic;
	const struct live_source *sources = v->sources;
	int nsources = v->nsources;
	if (ui_context_search(ctx->ui, UI_PAGE_SOURCES) != NULL) {
		int kept = ui_context_filter_sources(ctx->ui, v->sources, v->nsources, &sources);
		/* Unfiltered rows under a "N of M match" status would mislead. */
		if (kept < 0) { ctx->frame->failed = 1; return -1; }
		nsources = kept;
	}
	render_sources_page(ctx, ctx->view->analysis, sources, nsources, v->total, v->diagnostics);
	return ctx->frame->failed ? -1 : 0;
}
