#include "ui_render.h"

/*
 * Page 1, Country: where the time requests come from. A full-width country
 * ranking, the NTP version table and validation outcomes (v), and
 * one-country detail (d).
 */

void
traffic_country_cells(struct ui_render_context *ctx, const struct row *row,
    uint64_t total, int sources_complete, char cells[5][128])
{
	ui_format_sanitize(cells[0], 128, row->country);
	ui_format_count(cells[1], 128, row->count);
	/* With tracking off the count is an estimate (hll.h). */
	if (ctx->ui->tracking_off && row->sources != 0) {
		cells[2][0] = '~';
		ui_format_count(cells[2] + 1, 127, row->sources);
	} else
		ui_format_count(cells[2], 128, row->sources);
	/* The last 24 hours' requests over the last 24 hours' addresses. */
	ui_format_ratio(cells[3], 128,
	    row->sources ? (double)row->day[DAY_RING_REQUESTS] /
		    (double)row->sources :
			   0.0,
	    sources_complete && row->sources != 0);
	ui_format_percent(cells[4], 128, row->pct, total != 0);
}

/* NTPv1 to NTPv4 data packets, in version order. */
static void
country_version_cells(const struct row *row, char versions[4][32])
{
	int v;
	for (v = 0; v < 4; v++)
		ui_format_count(versions[v], sizeof(versions[v]),
		    row->versions.packets[v + 1]);
}

/*
 * Country columns: 1 CC, 2 Country; main 3 Packets, 4-7 NTPv1-4 packets,
 * 8 Addresses, 9 Reqs/addr, 10 Share; versions 3-11 and validation 3-10
 * their shared keys (ui_sort.h).
 */
static void
country_key(const struct ui_context *ui, int table, const struct row *row,
    size_t index, struct ui_sort_entry *e)
{
	int column = ui->sort_column[table];
	memset(e, 0, sizeof(*e));
	e->packets = row->count;
	e->id = index;
	e->index = index;
	e->reverse = ui->sort_reverse[table];
	if (column < 1) {
		e->kind = UI_SORT_RANKING;
		return;
	}
	if (column == 1) {
		e->kind = UI_SORT_TEXT;
		e->text = row->country;
		return;
	}
	if (column == 2) {
		e->kind = UI_SORT_TEXT;
		e->text = ui_country_name(row->country);
		return;
	}
	if (table == UI_TABLE_COUNTRY_VERSIONS) {
		ui_sort_version_key(e, &row->versions, row->day, row->count,
		    column - 3);
		return;
	}
	if (table == UI_TABLE_COUNTRY_VALIDATION) {
		ui_sort_validation_key(e, &row->validation, column - 3);
		return;
	}
	e->kind = UI_SORT_COUNT;
	if (column >= 4 && column <= 7)
		e->count = row->versions.packets[column - 3];
	else if (column == 8)
		e->count = row->sources;
	else if (column == 9)
		ui_sort_ratio(e, row->day[DAY_RING_REQUESTS], row->sources);
	else
		e->count = row->count;
}

/* Copies rows into out in the table's sort order. */
static void
country_sort(struct ui_render_context *ctx, int table, const struct row *rows,
    int nrows, struct row *out)
{
	int i;
	struct ui_sort_entry entries[NCOUNTRY];
	if (nrows > NCOUNTRY)
		nrows = NCOUNTRY;
	for (i = 0; i < nrows; i++)
		country_key(ctx->ui, table, &rows[i], (size_t)i, &entries[i]);
	ui_sort_entries(entries, (size_t)nrows);
	for (i = 0; i < nrows; i++)
		out[i] = rows[entries[i].index];
}

/*
 * Every row in the table's order with its rank, then the rows the search
 * keeps: a search hides rows, it does not renumber the rest.
 */
static int
country_ranked(struct ui_render_context *ctx, int table, const struct row *rows,
    int nrows, struct row *out)
{
	struct row sorted[NCOUNTRY];
	int i;

	if (nrows > NCOUNTRY)
		nrows = NCOUNTRY;
	country_sort(ctx, table, rows, nrows, sorted);
	for (i = 0; i < nrows; i++)
		sorted[i].rank = (size_t)i + 1;
	return ui_context_filter_rows(ctx->ui, sorted, nrows, out);
}

/*
 * Every country with packets or validation outcomes, from the snapshot:
 * the validation table also lists countries that sent only bad packets.
 */
static int
country_validation_rows(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, struct row all[NCOUNTRY])
{
	int i;
	int count = 0;
	for (i = 0; i < NCOUNTRY; i++) {
		const struct obs_country *country = &snapshot->country_stats[i];
		if (snapshot->countries[i].total == 0 &&
		    validation_total(ctx, &country->validation) == 0)
			continue;
		memset(&all[count], 0, sizeof(all[count]));
		strlcpy(all[count].country, snapshot->countries[i].code,
		    CODELEN);
		all[count].count = snapshot->countries[i].total;
		all[count].sources = country->sources;
		all[count].requests_mode3 = country->requests_mode3;
		all[count].versions = country->versions;
		all[count].validation = country->validation;
		memcpy(all[count].day, country->day, sizeof(all[count].day));
		all[count].pct = snapshot->requests ? 100.0 *
			(double)all[count].count / (double)snapshot->requests :
						      0.0;
		count++;
	}
	return count;
}

/* The search status line shared by the ranking and the version table. */
static void
country_search_status(struct ui_render_context *ctx, int nrows)
{
	char shown_rows[32], all_rows[32], summary[96];
	if (ctx->ui->search_editing != UI_PAGE_COUNTRY &&
	    ui_context_search(ctx->ui, UI_PAGE_COUNTRY) == NULL)
		return;
	ui_format_count(shown_rows, sizeof(shown_rows), (uint64_t)nrows);
	ui_format_count(all_rows, sizeof(all_rows),
	    (uint64_t)ctx->view->traffic.nrows);
	snprintf(summary, sizeof(summary), "%s of %s countries match",
	    shown_rows, all_rows);
	ui_search_status(ctx, summary);
}

/*
 * The country's packets from address kinds (page 4), by provider, as a share
 * of the country's packets; nothing without the ranges.
 */
static void
country_kinds(struct ui_render_context *ctx, const char *code)
{
	const struct analysis_result *snapshot = ctx->view->analysis;
	char line[512], part[64], share[32], name[CLOUD_NAME_MAX + 1];
	uint64_t all = 0, total;
	int slot, p;

	if (snapshot == NULL || ctx->ui->clouds == NULL ||
	    snapshot->cloud_countries == NULL)
		return;
	for (slot = 0; slot < NCOUNTRY; slot++)
		if (snapshot->countries[slot].total != 0 &&
		    strcmp(snapshot->countries[slot].code, code) == 0)
			break;
	if (slot == NCOUNTRY)
		return;
	total = snapshot->countries[slot].total;
	for (p = CLOUD_NONE + 1; (size_t)p < snapshot->cloud_kinds; p++)
		all += snapshot->cloud_countries[p][slot].packets;
	ui_format_percent(share, sizeof(share),
	    total ? 100.0 * (double)all / (double)total : 0.0, total != 0);
	snprintf(line, sizeof(line), "From address kinds: %s", share);
	for (p = CLOUD_NONE + 1; (size_t)p < snapshot->cloud_kinds && all != 0;
	    p++) {
		uint64_t packets = snapshot->cloud_countries[p][slot].packets;

		if (packets == 0)
			continue;
		ui_format_percent(share, sizeof(share),
		    100.0 * (double)packets / (double)total, 1);
		ui_format_sanitize(name, sizeof(name),
		    cloud_kind_name(ctx->ui->clouds, p));
		snprintf(part, sizeof(part), "%s%s %s",
		    strchr(line, '(') == NULL ? " (" : ", ", name, share);
		strlcat(line, part, sizeof(line));
	}
	if (strchr(line, '(') != NULL)
		strlcat(line, ")", sizeof(line));
	live_text(ctx, line);
}

/*
 * The country's located packets registered in another country, as a share
 * of those whose registration is known, with the busiest of the others.
 */
static void
country_registry(struct ui_render_context *ctx, const char *code)
{
	const struct analysis_result *snapshot = ctx->view->analysis;
	const struct registry_located *r;
	char line[256], part[64], share[32];
	int slot, k;

	if (snapshot == NULL || !snapshot->registry_loaded)
		return;
	for (slot = 0; slot < NCOUNTRY; slot++)
		if (snapshot->countries[slot].total != 0 &&
		    strcmp(snapshot->countries[slot].code, code) == 0)
			break;
	if (slot == NCOUNTRY || snapshot->registry[slot].known == 0)
		return;
	r = &snapshot->registry[slot];
	ui_format_percent(share, sizeof(share),
	    100.0 * (double)r->elsewhere / (double)r->known, 1);
	snprintf(line, sizeof(line), "Registered elsewhere: %s", share);
	for (k = 0; k < 3 && r->top_packets[k] != 0; k++) {
		ui_format_percent(share, sizeof(share),
		    100.0 * (double)r->top_packets[k] / (double)r->known, 1);
		snprintf(part, sizeof(part), "%s%s %s", k == 0 ? " (" : ", ",
		    r->top[k], share);
		strlcat(line, part, sizeof(line));
	}
	if (k > 0)
		strlcat(line, ")", sizeof(line));
	live_text(ctx, line);
}

static void
country_detail(struct ui_render_context *ctx, const struct row *rows, int nrows,
    uint64_t total, int sources_complete)
{
	const struct row *country;
	int i;
	struct live_frame *parent = ctx->frame, body = {0};
	char number[128], cells[5][128], index[32], count[32];
	live_page_begin(ctx, "Country detail");
	ctx->frame = &body;
	if (!sources_complete)
		live_text(ctx,
		    "N/A: address tracking incomplete; address counts are a "
		    "retained subset.");
	if (nrows == 0) {
		live_text(ctx, "No accounted country rows.");
		goto done;
	}
	ctx->ui->traffic_detail_offset %= (size_t)nrows;
	country = &rows[ctx->ui->traffic_detail_offset];
	ui_format_count(index, sizeof(index),
	    ctx->ui->traffic_detail_offset + 1);
	ui_format_count(count, sizeof(count), (uint64_t)nrows);
	live_frame_printf(ctx,
	    "Country %s of %s; [/] previous/next; d back to the table\n", index,
	    count);
	traffic_country_cells(ctx, country, total, sources_complete, cells);
	ui_pair(ctx, "Country", ui_country_name(country->country), "Code",
	    cells[0]);
	static const char *const fields[] = {"Packets", "Addresses",
	    "Reqs/addr", "Share"};
	for (i = 1; i < 5; i++)
		ui_pair(ctx, fields[i - 1], cells[i], NULL, NULL);
	ui_format_count(number, sizeof(number), country->requests_mode3);
	ui_pair(ctx, "Requests", number, NULL, NULL);
	ui_format_count(number, sizeof(number),
	    country->day[DAY_RING_REQUESTS]);
	ui_pair(ctx, "Requests, last 24 hours", number, NULL, NULL);
	live_text(ctx,
	    "Reqs/addr = requests / addresses, both of the last 24 hours; "
	    "Share = part of all counted packets.");
	country_kinds(ctx, country->country);
	country_registry(ctx, country->country);
	ui_version_rows(ctx, "By NTP version:", &country->versions,
	    country->day, sources_complete);
	ui_outcome_rows(ctx,
	    "By validation outcome (UDP 123 packets):", &country->validation);
done:
	ui_window_at(ctx, parent, &body, &ctx->ui->traffic_detail_scroll,
	    "; arrows scroll");
}

static const char *const country_headers[] = {"Rank", "CC", "Country",
    "Packets", "NTPv1", "NTPv2", "NTPv3", "NTPv4", "Addresses", "Reqs/addr",
    "Share"};

/* Detail steps through the table it was opened from, in its order. */
static void
country_open_detail(struct ui_render_context *ctx, const struct row *rows,
    int nrows, uint64_t total, int sources_complete)
{
	struct row listed[NCOUNTRY], sorted[NCOUNTRY];
	int table = ui_context_view_table(ctx->ui);

	if (table < UI_TABLE_COUNTRY || table > UI_TABLE_COUNTRY_VALIDATION)
		table = UI_TABLE_COUNTRY;
	if (table == UI_TABLE_COUNTRY_VALIDATION &&
	    ctx->view->analysis != NULL)
		nrows = country_validation_rows(ctx, ctx->view->analysis,
		    listed),
		rows = listed;
	nrows = country_ranked(ctx, table, rows, nrows, sorted);
	country_detail(ctx, sorted, nrows, total, sources_complete);
}

/* The page's title, and what the table above all needs saying. */
static void
country_summary(struct ui_render_context *ctx, int nrows, int sources_complete)
{
	live_page_begin(ctx, "Country ranking");
	country_search_status(ctx, nrows);
	if (!sources_complete)
		live_text(ctx,
		    "N/A: address tracking incomplete; Reqs/addr unavailable; "
		    "packet totals are complete.");
	if (ctx->ui->tracking_off)
		live_text(ctx,
		    "~ Addresses: tracking is off; an estimate of the last 24 "
		    "hours, within about 3%.");
}

/* The width each column would like. */
static void
country_measure(struct ui_render_context *ctx, const struct row *rows,
    int nrows, uint64_t total, int sources_complete, int *cw)
{
	static const int fields[] = {1, 3, 8, 9, 10};
	char cells[5][128], versions[4][32];
	int c, i, v;

	for (i = 0; i < nrows; i++) {
		traffic_country_cells(ctx, &rows[i], total, sources_complete,
		    cells);
		for (c = 0; c < 5; c++)
			if ((int)strlen(cells[c]) > cw[fields[c]])
				cw[fields[c]] = (int)strlen(cells[c]);
		country_version_cells(&rows[i], versions);
		for (v = 0; v < 4; v++)
			if ((int)strlen(versions[v]) > cw[4 + v])
				cw[4 + v] = (int)strlen(versions[v]);
		if ((int)strlen(ui_country_name(rows[i].country)) > cw[2])
			cw[2] = (int)strlen(ui_country_name(rows[i].country));
	}
	if (cw[2] > 32)
		cw[2] = 32;
}

/* Narrow terminals drop the least important columns first. */
static void
country_fit(struct ui_render_context *ctx, int *cw, int width)
{
	static const int drop[] = {9, 8, 1, 4, 5, 6, 7};
	int sort = ctx->ui->sort_column[UI_TABLE_COUNTRY], omitted = 0;
	size_t d;

	for (d = 0; d < sizeof(drop) / sizeof(drop[0]) &&
	    ui_columns_width(ctx, cw, 11) > width;
	    d++) {
		if (drop[d] == sort)
			continue;
		cw[drop[d]] = 0;
		omitted = 1;
	}
	if (ui_columns_width(ctx, cw, 11) > width) {
		cw[2] -= ui_columns_width(ctx, cw, 11) - width;
		if (cw[2] < 2)
			cw[2] = 2;
	}
	if (omitted)
		live_text(ctx,
		    "Lower-priority columns omitted for width; d shows a "
		    "country in full.");
}

/* The header and the rows that fit from the scroll offset. */
static void
country_table_rows(struct ui_render_context *ctx, const struct row *rows,
    int nrows, uint64_t total, int sources_complete, const int *cw,
    const char *const *header_values, int height)
{
	char cells[5][128], rank[32], line[512], count[32], versions[4][32];
	int i, shown, rows_left;

	rows_left = height - 2 - ui_rows(ctx, ctx->frame) - 2;
	if (rows_left < 0)
		rows_left = 0;
	shown = nrows > (int)ctx->ui->traffic_row_offset ?
	    nrows - (int)ctx->ui->traffic_row_offset :
	    0;
	if (shown > rows_left)
		shown = rows_left;
	ctx->frame->focus_row = (size_t)ui_rows(ctx, ctx->frame) + 1;
	ctx->frame->focus_row_set = ctx->ui->traffic_row_count != 0;
	ui_sort_mark(ctx, UI_TABLE_COUNTRY, header_values, cw, 11, 2041);
	ui_table_row(ctx, line, sizeof(line), header_values, cw, 11, 2041);
	live_text(ctx, line);
	if (nrows == 0)
		live_text(ctx, "No accounted country rows.");
	for (i = 0; i < shown; i++) {
		const char *name;
		const struct row *row =
		    &rows[ctx->ui->traffic_row_offset + (size_t)i];
		ui_format_count(rank, sizeof(rank), row->rank);
		traffic_country_cells(ctx, row, total, sources_complete, cells);
		name = ui_country_name(cells[0]);
		country_version_cells(row, versions);
		const char *values[] = {rank, cells[0],
		    (int)strlen(name) <= cw[2] ? name : cells[0], cells[1],
		    versions[0], versions[1], versions[2], versions[3],
		    cells[2], cells[3], cells[4]};
		ui_table_row(ctx, line, sizeof(line), values, cw, 11, 2041);
		live_text(ctx, line);
	}
	ui_format_count(count, sizeof(count), (uint64_t)(nrows - shown));
	ui_pair(ctx, "Countries not shown", count, NULL, NULL);
}

void
render_country_page(struct ui_render_context *ctx, const struct row *rows,
    int nrows, uint64_t total, const uint64_t diagnostics[10])
{
	char marked[11][48];
	const char *header_values[11];
	struct row sorted[NCOUNTRY];
	int width = ctx->view->environment.width > 0 ?
	    ctx->view->environment.width :
	    80;
	int height = ctx->view->environment.height > 0 ?
	    ctx->view->environment.height :
	    24;
	int cw[] = {4, 2, 7, 7, 5, 5, 5, 5, 9, 9, 5}, c;
	int sources_complete =
	    source_tracking_complete(diagnostics[4], diagnostics[9]);
	if (nrows > NCOUNTRY)
		nrows = NCOUNTRY;
	if (ctx->ui->traffic_detail_view != 0) {
		country_open_detail(ctx, rows, nrows, total, sources_complete);
		return;
	}
	nrows = country_ranked(ctx, UI_TABLE_COUNTRY, rows, nrows, sorted);
	rows = sorted;
	for (c = 0; c < 11; c++) {
		ui_sort_header(ctx, UI_TABLE_COUNTRY, c, country_headers[c],
		    marked[c], sizeof(marked[c]));
		header_values[c] = marked[c];
		if ((int)strlen(marked[c]) > cw[c])
			cw[c] = (int)strlen(marked[c]);
	}
	ctx->ui->traffic_row_count = (size_t)nrows;
	if (nrows != 0)
		ctx->ui->traffic_row_offset %= (size_t)nrows;
	else
		ctx->ui->traffic_row_offset = 0;
	country_summary(ctx, nrows, sources_complete);
	country_measure(ctx, rows, nrows, total, sources_complete, cw);
	country_fit(ctx, cw, width);
	country_table_rows(ctx, rows, nrows, total, sources_complete, cw,
	    header_values, height);
}

static void
country_version_identity(struct ui_render_context *ctx, const void *data,
    size_t index, char cells[UI_VERSION_IDS][128], const uint64_t **day,
    const struct version_stats **stats, uint64_t *total)
{
	const struct row *row;
	(void)ctx;
	row = (const struct row *)data + index;
	ui_format_count(cells[0], 128, row->rank);
	ui_format_sanitize(cells[1], 128, row->country);
	strlcpy(cells[2], ui_country_name(cells[1]), 128);
	*day = row->day;
	*stats = &row->versions;
	*total = row->count;
}

/*
 * One row per country, in ranking order: addresses using each NTP version
 * and the share of packets from versions 1 to 3.
 */
void
render_country_versions(struct ui_render_context *ctx, const struct row *rows,
    int nrows, int sources_complete)
{
	static const char *const headers[] = {"Rank", "CC", "Country"};
	static const char *const all_headers[] = {"Rank", "CC", "Country",
	    "NTPv1", "NTPv2", "NTPv3", "NTPv4", "Old ver%", "v1 Pkts/addr",
	    "v2 Pkts/addr", "v3 Pkts/addr", "v4 Pkts/addr"};
	struct row sorted[NCOUNTRY];
	nrows = country_ranked(ctx, UI_TABLE_COUNTRY_VERSIONS, rows, nrows,
	    sorted);
	const struct ui_version_layout layout = {.table =
						     UI_TABLE_COUNTRY_VERSIONS,
	    .headers = headers,
	    .ids = 3,
	    .numeric_ids = 1,
	    .name = 2,
	    .fallback = 1,
	    .optional = 1,
	    .sources_complete = sources_complete,
	    .empty = ui_context_search(ctx->ui, UI_PAGE_COUNTRY) != NULL ?
		"No countries match the search." :
		"No accounted country rows.",
	    .not_shown = "Countries not shown",
	    .data = sorted,
	    .identity = country_version_identity};
	ctx->ui->traffic_row_count = (size_t)nrows;
	live_page_begin(ctx, "Country NTP versions");
	country_search_status(ctx, nrows);
	live_text(ctx,
	    "Addresses seen using each NTP version; one address can use "
	    "several.");
	live_text(ctx,
	    "Old ver% = share of a country's packets sent as NTPv1 to NTPv3.");
	ui_sort_status(ctx, UI_TABLE_COUNTRY_VERSIONS, all_headers);
	if (!sources_complete)
		live_text(ctx,
		    "N/A: address tracking incomplete; address counts are a "
		    "retained subset.");
	ui_version_table(ctx, &layout, (size_t)nrows,
	    &ctx->ui->traffic_row_offset);
}

static void
country_validation_identity(struct ui_render_context *ctx, const void *data,
    size_t index, char cells[UI_VERSION_IDS][128],
    const struct validation_stats **stats)
{
	const struct row *row;
	(void)ctx;
	row = (const struct row *)data + index;
	ui_format_count(cells[0], 128, row->rank);
	ui_format_sanitize(cells[1], 128, row->country);
	strlcpy(cells[2], ui_country_name(cells[1]), 128);
	*stats = &row->validation;
}

/* One row per country: its UDP 123 packets by validation outcome. */
void
render_country_alternate(struct ui_render_context *ctx,
    const struct analysis_result *snapshot)
{
	int count;
	static const char *const headers[] = {"Rank", "CC", "Country"};
	static const char *const all_headers[] = {"Rank", "CC", "Country",
	    "UDP 123", "Data", "Control", "Private", "Invalid", "Truncated",
	    "Invalid%", "Valid%"};
	struct row rows[NCOUNTRY], sorted[NCOUNTRY];
	char line[256], total_text[32], invalid_text[32], percent[32],
	    truncated_text[32], unattributed[32];
	live_page_begin(ctx, "Country validation outcomes");
	if (snapshot == NULL) {
		live_text(ctx, "N/A: waiting for the first analysis.");
		return;
	}
	count = country_validation_rows(ctx, snapshot, rows);
	count = country_ranked(ctx, UI_TABLE_COUNTRY_VALIDATION, rows, count,
	    sorted);
	ctx->ui->traffic_row_count = (size_t)count;
	country_search_status(ctx, count);
	/*
	 * Totals cover every country, attributed or not, whatever the search.
	 */
	const struct validation_stats
	    *all = &snapshot->phase4.attributed[ATTR_COUNTRY],
	    *none = &snapshot->phase4.unattributable[ATTR_COUNTRY];
	uint64_t total =
	    validation_total(ctx, all) + validation_total(ctx, none);
	uint64_t invalid = all->outcomes[3] + none->outcomes[3],
		 truncated = all->outcomes[4] + none->outcomes[4];
	ui_format_count(total_text, sizeof(total_text), total);
	ui_format_count(invalid_text, sizeof(invalid_text), invalid);
	ui_format_count(truncated_text, sizeof(truncated_text), truncated);
	ui_format_percent(percent, sizeof(percent),
	    total ? 100.0 * (double)invalid / (double)total : 0.0, total != 0);
	snprintf(line, sizeof(line),
	    "UDP 123 packets %s | Invalid %s (%s) | Truncated %s", total_text,
	    invalid_text, percent, truncated_text);
	live_text(ctx, line);
	ui_format_count(unattributed, sizeof(unattributed),
	    validation_total(ctx, none));
	snprintf(line, sizeof(line), "Not attributed to a country: %s packets",
	    unattributed);
	live_text(ctx, line);
	ui_sort_status(ctx, UI_TABLE_COUNTRY_VALIDATION, all_headers);
	const struct ui_validation_layout layout =
	    {.table = UI_TABLE_COUNTRY_VALIDATION,
		.headers = headers,
		.ids = 3,
		.numeric_ids = 1,
		.name = 2,
		.fallback = 1,
		.optional = 1,
		.empty = ui_context_search(ctx->ui, UI_PAGE_COUNTRY) != NULL ?
		    "No countries match the search." :
		    "No UDP 123 packets yet.",
		.not_shown = "Countries not shown",
		.data = sorted,
		.identity = country_validation_identity};
	ui_validation_table(ctx, &layout, (size_t)count,
	    &ctx->ui->traffic_row_offset);
}

int
ui_page_country_render(struct ui_render_context *ctx)
{
	const struct ui_traffic_view *v = &ctx->view->traffic;
	const struct row *rows = v->rows;
	int nrows = v->nrows;
	/*
	 * / search narrows each table after it is ranked (country_ranked);
	 * totals and shares stay whole-capture.
	 */
	if (ctx->ui->traffic_detail_view == 0 && ctx->ui->country_view == 1)
		render_country_versions(ctx, rows, nrows,
		    source_tracking_complete(v->diagnostics[4],
			v->diagnostics[9]));
	else if (ctx->ui->traffic_detail_view == 0 &&
	    ctx->ui->country_view != 0)
		render_country_alternate(ctx, ctx->view->analysis);
	else
		render_country_page(ctx, rows, nrows, v->total, v->diagnostics);
	return ctx->frame->failed ? -1 : 0;
}
