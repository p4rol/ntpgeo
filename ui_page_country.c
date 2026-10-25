#include "ui_render.h"

/* Page 1, Country: where the time requests come from. A full-width country
 * ranking, two alternate country tables (v) and one-country detail (d). */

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
	const uint64_t counts[] = {row->v1, row->v2, row->v3, row->v4};
	for (int v = 0; v < 4; v++) ui_format_count(versions[v], sizeof(versions[v]), counts[v]);
}

static void
country_detail(struct ui_render_context *ctx, const struct row *rows, int nrows, uint64_t total, int sources_complete)
{
	struct live_frame *parent = ctx->frame, body = {0};
	char number[128], cells[5][128], index[32], count[32];
	live_page_begin(ctx, "Country detail");
	ctx->frame = &body;
	if (!sources_complete) live_text(ctx, "N/A: source tracking incomplete; source counts are a retained subset.");
	if (nrows == 0) { live_text(ctx, "No accounted country rows."); goto done; }
	ctx->ui->traffic_detail_offset %= (size_t)nrows;
	const struct row *country = &rows[ctx->ui->traffic_detail_offset];
	ui_format_count(index, sizeof(index), ctx->ui->traffic_detail_offset + 1);
	ui_format_count(count, sizeof(count), (uint64_t)nrows);
	live_frame_printf(ctx, "Country row %s of %s; [/] select; d back to the ranking\n", index, count);
	traffic_country_cells(ctx, country, total, sources_complete, cells);
	ui_pair(ctx, "Country", ui_country_name(country->country), "Code", cells[0]);
	static const char *const fields[] = {"DataPkts", "Sources", "M3/src", "Share"};
	for (int i = 1; i < 5; i++) ui_pair(ctx, fields[i - 1], cells[i], NULL, NULL);
	char versions[4][32];
	country_version_cells(country, versions);
	ui_pair(ctx, "NTPv1 packets", versions[0], "NTPv2 packets", versions[1]);
	ui_pair(ctx, "NTPv3 packets", versions[2], "NTPv4 packets", versions[3]);
	ui_format_count(number, sizeof(number), country->requests_mode3);
	ui_pair(ctx, "Retained mode3", number, NULL, NULL);
	live_text(ctx, "M3/src = retained mode3 / sources; Share = all accounted data.");
done:
	ui_window_at(ctx, parent, &body, &ctx->ui->traffic_detail_scroll, "; {/} scroll");
}

void
render_country_page(struct ui_render_context *ctx, const struct row *rows, int nrows, uint64_t total,
    const uint64_t diagnostics[10])
{
	static const char *const headers[] = {"Rank", "Country", "Code", "DataPkts", "NTPv1", "NTPv2", "NTPv3", "NTPv4",
	    "Sources", "M3/src", "Share"};
	char data[32], countries[32], unknown[32], cells[5][128], rank[32], line[512], count[32], versions[4][32];
	int width = ctx->view->environment.width > 0 ? ctx->view->environment.width : 80;
	int height = ctx->view->environment.height > 0 ? ctx->view->environment.height : 24;
	int cw[] = {4, 7, 4, 8, 5, 5, 5, 5, 7, 6, 6}, omitted = 0, shown, rows_left;
	int sources_complete = source_tracking_complete(diagnostics[4], diagnostics[9]);
	if (ctx->ui->traffic_detail_view != 0) { country_detail(ctx, rows, nrows, total, sources_complete); return; }
	ctx->ui->traffic_row_count = (size_t)nrows;
	if (nrows != 0) ctx->ui->traffic_row_offset %= (size_t)nrows;
	else ctx->ui->traffic_row_offset = 0;
	live_page_begin(ctx, "Country ranking");
	if (ctx->ui->search_editing == UI_PAGE_COUNTRY || ui_context_search(ctx->ui, UI_PAGE_COUNTRY) != NULL) {
		char shown_rows[32], all_rows[32], summary[96];
		ui_format_count(shown_rows, sizeof(shown_rows), (uint64_t)nrows);
		ui_format_count(all_rows, sizeof(all_rows), (uint64_t)ctx->view->traffic.nrows);
		snprintf(summary, sizeof(summary), "%s of %s countries match", shown_rows, all_rows);
		ui_search_status(ctx, summary);
	}
	ui_format_count(data, sizeof(data), total);
	ui_format_count(countries, sizeof(countries), (uint64_t)ctx->view->traffic.nrows);
	ui_format_count(unknown, sizeof(unknown), diagnostics[2]);
	ui_pair(ctx, "DATA packets", data, "Countries", countries);
	ui_pair(ctx, "Unknown country", unknown, NULL, NULL);
	live_text(ctx, "Share = part of all accounted packets; M3/src = mode-3 requests per source address.");
	if (!sources_complete) live_text(ctx, "N/A: source tracking incomplete; M3/src unavailable; data totals remain accounted.");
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
	live_page_begin(ctx, ctx->ui->country_view == 1 ? "Country data versions" : "Country validation outcomes");
	if (snapshot == NULL) { live_text(ctx, "N/A: waiting for immutable snapshot; v=next"); return; }
	ctx->frame = &body;
	if (!analysis_sources_complete(snapshot))
		live_text(ctx, "N/A: source tracking incomplete; source columns describe retained addresses.");
	struct row groups[NCOUNTRY];
	int count = 0;
	for (int i = 0; i < NCOUNTRY; i++) {
		const struct obs_country *country = &snapshot->country_stats[i];
		uint64_t packets = 0;
		for (int v = 1; v < NTP_VERSION_MAX; v++) packets += country->versions.packets[v];
		if (ctx->ui->country_view == 1 ? packets == 0 : validation_total(ctx, &country->validation) == 0) continue;
		strlcpy(groups[count].country, snapshot->countries[i].code, CODELEN);
		groups[count].count = snapshot->countries[i].total;
		groups[count++].sources = (uint64_t)i; /* snapshot slot, not source count */
	}
	qsort(groups, (size_t)count, sizeof(groups[0]), cmp_row_desc);
	if (count == 0) live_text(ctx, "No attributed country rows.");
	if (ctx->ui->country_view == 2) {
		live_text(ctx, "Invalid% = invalid / recognized UDP123; unsafe pre-IP rejects excluded");
		ui_validation_rows(ctx, "UNATTR", &snapshot->phase4.unattributable[ATTR_COUNTRY]);
	} else live_text(ctx, "DataPkts=accounted; distinct sources=first-country owner, overlap");
	int shown = 0;
	for (; shown < count; shown++) {
		const struct obs_country *country = &snapshot->country_stats[groups[shown].sources];
		char label[128];
		snprintf(label, sizeof(label), "%s [%s]", ui_country_name(groups[shown].country), groups[shown].country);
		if (ctx->ui->country_view == 1) ui_version_rows(ctx, label, &country->versions, analysis_sources_complete(snapshot));
		else ui_validation_rows(ctx, label, &country->validation);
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
	if (ctx->ui->traffic_detail_view == 0 && ctx->ui->country_view != 0)
		render_country_alternate(ctx, ctx->view->analysis);
	else render_country_page(ctx, rows, nrows, v->total, v->diagnostics);
	return ctx->frame->failed ? -1 : 0;
}
