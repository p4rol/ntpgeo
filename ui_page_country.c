#include "ui_render.h"

/* Page 1, Country: where the time requests come from. A full-width country
 * ranking, the NTP version table and validation outcomes (v), and
 * one-country detail (d). */

void
traffic_country_cells(struct ui_render_context *ctx, const struct row *row, uint64_t total, int sources_complete, char cells[5][128])
{
	(void)ctx;
	ui_format_sanitize(cells[0], 128, row->country);
	ui_format_count(cells[1], 128, row->count);
	ui_format_count(cells[2], 128, row->sources);
	ui_format_ratio(cells[3], 128, row->sources ?
	    (double)row->requests_mode3 / (double)row->sources : 0.0, sources_complete && row->sources != 0);
	ui_format_percent(cells[4], 128, row->pct, total != 0);
}

/* NTPv1 to NTPv4 data packets, in version order. */
static void
country_version_cells(const struct row *row, char versions[4][32])
{
	for (int v = 0; v < 4; v++) ui_format_count(versions[v], sizeof(versions[v]), row->versions.packets[v + 1]);
}

/* The search status line shared by the ranking and the version table. */
static void
country_search_status(struct ui_render_context *ctx, int nrows)
{
	char shown_rows[32], all_rows[32], summary[96];
	if (ctx->ui->search_editing != UI_PAGE_COUNTRY && ui_context_search(ctx->ui, UI_PAGE_COUNTRY) == NULL) return;
	ui_format_count(shown_rows, sizeof(shown_rows), (uint64_t)nrows);
	ui_format_count(all_rows, sizeof(all_rows), (uint64_t)ctx->view->traffic.nrows);
	snprintf(summary, sizeof(summary), "%s of %s countries match", shown_rows, all_rows);
	ui_search_status(ctx, summary);
}

static void
country_detail(struct ui_render_context *ctx, const struct row *rows, int nrows, uint64_t total, int sources_complete)
{
	struct live_frame *parent = ctx->frame, body = {0};
	char number[128], cells[5][128], index[32], count[32];
	live_page_begin(ctx, "Country detail");
	ctx->frame = &body;
	if (!sources_complete) live_text(ctx, "N/A: address tracking incomplete; address counts are a retained subset.");
	if (nrows == 0) { live_text(ctx, "No accounted country rows."); goto done; }
	ctx->ui->traffic_detail_offset %= (size_t)nrows;
	const struct row *country = &rows[ctx->ui->traffic_detail_offset];
	ui_format_count(index, sizeof(index), ctx->ui->traffic_detail_offset + 1);
	ui_format_count(count, sizeof(count), (uint64_t)nrows);
	live_frame_printf(ctx, "Country %s of %s; [/] previous/next; d back to the ranking\n", index, count);
	traffic_country_cells(ctx, country, total, sources_complete, cells);
	ui_pair(ctx, "Country", ui_country_name(country->country), "Code", cells[0]);
	static const char *const fields[] = {"Packets", "Addresses", "Reqs/addr", "Share"};
	for (int i = 1; i < 5; i++) ui_pair(ctx, fields[i - 1], cells[i], NULL, NULL);
	ui_format_count(number, sizeof(number), country->requests_mode3);
	ui_pair(ctx, "Requests", number, NULL, NULL);
	live_text(ctx, "Reqs/addr = requests / addresses; Share = part of all counted packets.");
	ui_version_rows(ctx, "By NTP version:", &country->versions, sources_complete);
done:
	ui_window_at(ctx, parent, &body, &ctx->ui->traffic_detail_scroll, "; arrows scroll");
}

void
render_country_page(struct ui_render_context *ctx, const struct row *rows, int nrows, uint64_t total,
    const uint64_t diagnostics[10])
{
	static const char *const headers[] = {"Rank", "Country", "CC", "Packets", "NTPv1", "NTPv2", "NTPv3", "NTPv4",
	    "Addresses", "Reqs/addr", "Share"};
	char data[32], countries[32], unknown[32], cells[5][128], rank[32], line[512], count[32], versions[4][32];
	int width = ctx->view->environment.width > 0 ? ctx->view->environment.width : 80;
	int height = ctx->view->environment.height > 0 ? ctx->view->environment.height : 24;
	int cw[] = {4, 7, 2, 7, 5, 5, 5, 5, 9, 9, 5}, omitted = 0, shown, rows_left;
	int sources_complete = source_tracking_complete(diagnostics[4], diagnostics[9]);
	if (ctx->ui->traffic_detail_view != 0) { country_detail(ctx, rows, nrows, total, sources_complete); return; }
	ctx->ui->traffic_row_count = (size_t)nrows;
	if (nrows != 0) ctx->ui->traffic_row_offset %= (size_t)nrows;
	else ctx->ui->traffic_row_offset = 0;
	live_page_begin(ctx, "Country ranking");
	country_search_status(ctx, nrows);
	ui_format_count(data, sizeof(data), total);
	ui_format_count(countries, sizeof(countries), (uint64_t)ctx->view->traffic.nrows);
	ui_format_count(unknown, sizeof(unknown), diagnostics[2]);
	ui_pair(ctx, "Packets", data, "Countries", countries);
	ui_pair(ctx, "Unknown country", unknown, NULL, NULL);
	live_text(ctx, "Share = part of all counted packets; Reqs/addr = requests per address.");
	if (!sources_complete) live_text(ctx, "N/A: address tracking incomplete; Reqs/addr unavailable; packet totals are complete.");
	for (int i = 0; i < nrows; i++) {
		traffic_country_cells(ctx, &rows[i], total, sources_complete, cells);
		int fields[] = {2, 3, 8, 9, 10};
		for (int c = 0; c < 5; c++) if ((int)strlen(cells[c]) > cw[fields[c]]) cw[fields[c]] = (int)strlen(cells[c]);
		country_version_cells(&rows[i], versions);
		for (int v = 0; v < 4; v++) if ((int)strlen(versions[v]) > cw[4 + v]) cw[4 + v] = (int)strlen(versions[v]);
		if ((int)strlen(ui_country_name(rows[i].country)) > cw[1]) cw[1] = (int)strlen(ui_country_name(rows[i].country));
	}
	if (cw[1] > 32) cw[1] = 32;
	/* Narrow terminals drop the least important columns first. */
	static const int drop[] = {9, 8, 2, 4, 5, 6, 7};
	for (size_t i = 0; i < sizeof(drop) / sizeof(drop[0]) && ui_columns_width(ctx, cw, 11) > width; i++) {
		cw[drop[i]] = 0; omitted = 1;
	}
	if (ui_columns_width(ctx, cw, 11) > width) {
		cw[1] -= ui_columns_width(ctx, cw, 11) - width;
		if (cw[1] < 2) cw[1] = 2;
	}
	if (omitted) live_text(ctx, "Lower-priority columns omitted for width; d shows a country in full.");
	rows_left = height - 2 - ui_rows(ctx, ctx->frame) - 2;
	if (rows_left < 0) rows_left = 0;
	shown = nrows > (int)ctx->ui->traffic_row_offset ? nrows - (int)ctx->ui->traffic_row_offset : 0;
	if (shown > rows_left) shown = rows_left;
	ctx->frame->focus_row = (size_t)ui_rows(ctx, ctx->frame) + 1;
	ctx->frame->focus_row_set = ctx->ui->traffic_row_count != 0;
	ui_table_row(ctx, line, sizeof(line), headers, cw, 11, 2040);
	live_text(ctx, line);
	if (nrows == 0) live_text(ctx, "No accounted country rows.");
	for (int i = 0; i < shown; i++) {
		const struct row *row = &rows[ctx->ui->traffic_row_offset + (size_t)i];
		ui_format_count(rank, sizeof(rank), (uint64_t)ctx->ui->traffic_row_offset + (uint64_t)i + 1);
		traffic_country_cells(ctx, row, total, sources_complete, cells);
		const char *name = ui_country_name(cells[0]);
		country_version_cells(row, versions);
		const char *values[] = {rank, (int)strlen(name) <= cw[1] ? name : cells[0], cells[0], cells[1],
		    versions[0], versions[1], versions[2], versions[3], cells[2], cells[3], cells[4]};
		ui_table_row(ctx, line, sizeof(line), values, cw, 11, 2040);
		live_text(ctx, line);
	}
	ui_format_count(count, sizeof(count), (uint64_t)(nrows - shown));
	ui_pair(ctx, "Countries not shown", count, NULL, NULL);
}

static void
country_version_identity(struct ui_render_context *ctx, const void *data, size_t index,
    char cells[UI_VERSION_IDS][128], const struct version_stats **stats, uint64_t *total)
{
	(void)ctx;
	const struct row *row = (const struct row *)data + index;
	ui_format_count(cells[0], 128, (uint64_t)index + 1);
	ui_format_sanitize(cells[2], 128, row->country);
	strlcpy(cells[1], ui_country_name(cells[2]), 128);
	*stats = &row->versions;
	*total = row->count;
}

/* One row per country, in ranking order: addresses using each NTP version
 * and the share of packets from versions 1 to 3. */
void
render_country_versions(struct ui_render_context *ctx, const struct row *rows, int nrows, int sources_complete)
{
	static const char *const headers[] = {"Rank", "Country", "CC"};
	const struct ui_version_layout layout = {.headers = headers, .ids = 3, .numeric_ids = 0,
	    .name = 1, .fallback = 2, .optional = 2, .sources_complete = sources_complete,
	    .empty = "No accounted country rows.", .not_shown = "Countries not shown",
	    .data = rows, .identity = country_version_identity};
	ctx->ui->traffic_row_count = (size_t)nrows;
	live_page_begin(ctx, "Country NTP versions");
	country_search_status(ctx, nrows);
	live_text(ctx, "Addresses seen using each NTP version; one address can use several.");
	live_text(ctx, "Old ver% = share of a country's packets sent as NTPv1 to NTPv3.");
	if (!sources_complete) live_text(ctx, "N/A: address tracking incomplete; address counts are a retained subset.");
	ui_version_table(ctx, &layout, (size_t)nrows, &ctx->ui->traffic_row_offset);
}

static int
cmp_row_desc(const void *a, const void *b)
{
	return ui_row_compare_desc(a, b);
}

void
render_country_alternate(struct ui_render_context *ctx, const struct analysis_result *snapshot)
{
	(void)ctx;
	struct live_frame *parent = ctx->frame, body = {0};
	live_page_begin(ctx, "Country validation outcomes");
	if (snapshot == NULL) { live_text(ctx, "N/A: waiting for immutable snapshot; v=next"); return; }
	ctx->frame = &body;
	if (!analysis_sources_complete(snapshot))
		live_text(ctx, "N/A: address tracking incomplete; address columns describe the addresses kept.");
	struct row groups[NCOUNTRY];
	int count = 0;
	for (int i = 0; i < NCOUNTRY; i++) {
		const struct obs_country *country = &snapshot->country_stats[i];
		if (validation_total(ctx, &country->validation) == 0) continue;
		strlcpy(groups[count].country, snapshot->countries[i].code, CODELEN);
		groups[count].count = snapshot->countries[i].total;
		groups[count++].sources = (uint64_t)i; /* snapshot slot, not source count */
	}
	qsort(groups, (size_t)count, sizeof(groups[0]), cmp_row_desc);
	if (ui_context_search(ctx->ui, UI_PAGE_COUNTRY) != NULL) {
		struct row matching[NCOUNTRY];
		count = ui_context_filter_rows(ctx->ui, groups, count, matching);
		memcpy(groups, matching, (size_t)count * sizeof(groups[0]));
	}
	/* The search line stays above the scrolled body. */
	ctx->frame = parent;
	country_search_status(ctx, count);
	ctx->frame = &body;
	if (count == 0) live_text(ctx, ui_context_search(ctx->ui, UI_PAGE_COUNTRY) != NULL ?
	    "No countries match the search." : "No attributed country rows.");
	live_text(ctx, "Invalid% = invalid / recognized UDP123; unsafe pre-IP rejects excluded");
	ui_validation_rows(ctx, "UNATTR", &snapshot->phase4.unattributable[ATTR_COUNTRY]);
	int shown = 0;
	for (; shown < count; shown++) {
		const struct obs_country *country = &snapshot->country_stats[groups[shown].sources];
		char label[128];
		snprintf(label, sizeof(label), "%s [%s]", ui_country_name(groups[shown].country), groups[shown].country);
		ui_validation_rows(ctx, label, &country->validation);
	}
	ui_window(ctx, parent, &body);
}

int
ui_page_country_render(struct ui_render_context *ctx)
{
	const struct ui_traffic_view *v = &ctx->view->traffic;
	struct row filtered[NCOUNTRY];
	const struct row *rows = v->rows;
	int nrows = v->nrows;
	/* / search narrows the ranking; totals and shares stay whole-capture. */
	if (ui_context_search(ctx->ui, UI_PAGE_COUNTRY) != NULL && nrows <= NCOUNTRY) {
		nrows = ui_context_filter_rows(ctx->ui, v->rows, v->nrows, filtered);
		rows = filtered;
	}
	if (ctx->ui->traffic_detail_view == 0 && ctx->ui->country_view == 1)
		render_country_versions(ctx, rows, nrows, source_tracking_complete(v->diagnostics[4], v->diagnostics[9]));
	else if (ctx->ui->traffic_detail_view == 0 && ctx->ui->country_view != 0)
		render_country_alternate(ctx, ctx->view->analysis);
	else render_country_page(ctx, rows, nrows, v->total, v->diagnostics);
	return ctx->frame->failed ? -1 : 0;
}
