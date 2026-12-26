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
#include "peeringdb.h"
#include "ui_render.h"

/*
 * Page 4, Kinds: traffic from addresses of known kinds (the ranges clouds,
 * CDNs, relays, Starlink and crawlers publish), one row per provider with
 * traffic, and one provider's regions and countries in detail: on its own
 * (d), or beside the table when there is room.
 */

enum {
	KINDS_COLUMNS = 8,
	KINDS_DETAIL_ROWS = 20,
	/* What the detail needs to keep its tables whole. */
	KINDS_PANEL_MIN = 60,
	KINDS_PANEL_GAP = 3
};

struct kinds_row {
	int provider;
	const struct cloud_stats *stats;
};

struct kinds_table {
	struct kinds_row rows[CLOUD_KINDS_MAX];
	size_t count;
	uint64_t total; /* every counted packet, for the shares */
};

static const char *
kinds_kind(const struct ui_context *ui, int provider)
{
	return cloud_kind_category(ui->clouds, provider);
}

/* A kind's counts in the snapshot; zero when it has none for it. */
static const struct cloud_stats *
kinds_stats(const struct analysis_result *snapshot, int provider)
{
	static const struct cloud_stats none;

	return snapshot->clouds != NULL &&
		(size_t)provider < snapshot->cloud_kinds ?
	    &snapshot->clouds[provider] :
	    &none;
}

/*
 * Kinds columns: 1 Kind, 2 Provider, 3 Packets, 4 Requests, 5 Addresses,
 * 6 Reqs/addr, 7 Share.
 */
static void
kinds_key(const struct ui_context *ui, const struct kinds_row *row,
    size_t index, struct ui_sort_entry *e)
{
	int column = ui->sort_column[UI_TABLE_KINDS];

	memset(e, 0, sizeof(*e));
	e->packets = row->stats->packets;
	e->id = (uint64_t)row->provider;
	e->index = index;
	e->reverse = ui->sort_reverse[UI_TABLE_KINDS];
	e->kind = UI_SORT_COUNT;
	if (column < 1)
		e->kind = UI_SORT_RANKING;
	else if (column == 1 || column == 2) {
		e->kind = UI_SORT_TEXT;
		e->text = column == 1 ? kinds_kind(ui, row->provider) :
					cloud_kind_name(ui->clouds,
					    row->provider);
	} else if (column == 4)
		e->count = row->stats->requests;
	else if (column == 5)
		e->count = row->stats->sources;
	else if (column == 6)
		ui_sort_ratio(e, row->stats->day_requests, row->stats->sources);
	else
		e->count = row->stats->packets;
}

/* Every provider with traffic, in the table's sort order. */
static void
kinds_rows(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, struct kinds_table *t)
{
	struct ui_sort_entry entries[CLOUD_KINDS_MAX];
	struct kinds_row rows[CLOUD_KINDS_MAX];
	size_t i, n = 0;
	int p;

	for (p = CLOUD_NONE + 1; (size_t)p < cloud_kind_slots(ctx->ui->clouds);
	    p++) {
		if (ctx->ui->clouds->providers[p] == 0)
			continue;
		rows[n].provider = p;
		rows[n].stats = kinds_stats(snapshot, p);
		if (rows[n].stats->packets == 0)
			continue;
		kinds_key(ctx->ui, &rows[n], n, &entries[n]);
		n++;
	}
	ui_sort_entries(entries, n);
	for (i = 0; i < n; i++)
		t->rows[i] = rows[entries[i].index];
	t->count = n;
	t->total = snapshot->requests;
}

static void
kinds_cells(const struct ui_context *ui, const struct kinds_row *row,
    uint64_t total, char cells[UI_RANKED_MAX][128])
{
	static const struct cloud_stats none;
	const struct cloud_stats *s = row->stats != NULL ? row->stats : &none;

	ui_format_sanitize(cells[1], 128, kinds_kind(ui, row->provider));
	ui_format_sanitize(cells[2], 128,
	    cloud_kind_name(ui->clouds, row->provider));
	ui_format_count(cells[3], 128, s->packets);
	ui_format_count(cells[4], 128, s->requests);
	/* With tracking off the count is an estimate (hll.h), as on Country. */
	if (ui->tracking_off && s->sources != 0) {
		cells[5][0] = '~';
		ui_format_count(cells[5] + 1, 127, s->sources);
	} else
		ui_format_count(cells[5], 128, s->sources);
	/* The last 24 hours' requests over the last 24 hours' addresses. */
	ui_format_ratio(cells[6], 128,
	    s->sources ? (double)s->day_requests / (double)s->sources : 0.0,
	    s->sources != 0);
	ui_format_percent(cells[7], 128,
	    total ? 100.0 * (double)s->packets / (double)total : 0.0,
	    total != 0);
}

static void
kinds_row_cells(struct ui_render_context *ctx, const void *data, size_t index,
    char cells[UI_RANKED_MAX][128])
{
	const struct kinds_table *t = data;

	ui_format_count(cells[0], 128, (uint64_t)index + 1);
	kinds_cells(ctx->ui, &t->rows[index], t->total, cells);
}

/* A provider's busiest regions, as the snapshot keeps them. */
static void
kinds_regions(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, int provider, uint64_t total)
{
	static const char *const headers[] = {"Region", "Packets", "Requests",
	    "Addresses", "Share"};
	char cells[KINDS_DETAIL_ROWS][8][64];
	size_t i;
	int n = 0;

	for (i = 0; i < snapshot->cloud_region_rows && n < KINDS_DETAIL_ROWS;
	    i++) {
		const struct cloud_region_row *r = &snapshot->cloud_regions[i];

		if (r->provider != provider)
			continue;
		ui_format_sanitize(cells[n][0], 64,
		    r->name[0] != '\0' ? r->name : "-");
		ui_format_count(cells[n][1], 64, r->stats.packets);
		ui_format_count(cells[n][2], 64, r->stats.requests);
		/* Not estimated per region: no addresses are kept. */
		if (ctx->ui->tracking_off)
			strlcpy(cells[n][3], "N/A", 64);
		else
			ui_format_count(cells[n][3], 64, r->stats.sources);
		ui_format_percent(cells[n][4], 64,
		    total ? 100.0 * (double)r->stats.packets / (double)total :
			    0.0,
		    total != 0);
		n++;
	}
	live_text(ctx, "Regions, busiest first (the provider's own names):");
	if (n == 0)
		live_text(ctx, "  none with packets yet");
	else
		ui_table(ctx, headers, cells, n, 5, 0x1e);
}

/* The countries a provider's addresses are located in, busiest first. */
static void
kinds_countries(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, int provider)
{
	static const char *const headers[] = {"Country", "CC", "Packets",
	    "Addresses"};
	const struct cloud_country_stats *by;
	char cells[KINDS_DETAIL_ROWS][8][64];
	int order[KINDS_DETAIL_ROWS], n = 0, i, j;

	if (snapshot->cloud_countries == NULL ||
	    (size_t)provider >= snapshot->cloud_kinds) {
		live_text(ctx, "Countries the addresses are located in:");
		live_text(ctx, "  none with packets yet");
		return;
	}
	by = snapshot->cloud_countries[provider];
	for (i = 0; i < NCOUNTRY; i++) {
		if (by[i].packets == 0 || (n == KINDS_DETAIL_ROWS &&
		    by[i].packets <= by[order[n - 1]].packets))
			continue;
		for (j = n < KINDS_DETAIL_ROWS ? n : KINDS_DETAIL_ROWS - 1;
		    j > 0 && by[order[j - 1]].packets < by[i].packets; j--)
			order[j] = order[j - 1];
		if (j < KINDS_DETAIL_ROWS) {
			order[j] = i;
			if (n < KINDS_DETAIL_ROWS)
				n++;
		}
	}
	for (i = 0; i < n; i++) {
		const char *code = snapshot->countries[order[i]].code;

		ui_format_sanitize(cells[i][0], 64, ui_country_name(code));
		ui_format_sanitize(cells[i][1], 64, code);
		ui_format_count(cells[i][2], 64, by[order[i]].packets);
		if (ctx->ui->tracking_off)
			strlcpy(cells[i][3], "N/A", 64);
		else
			ui_format_count(cells[i][3], 64, by[order[i]].sources);
	}
	live_text(ctx, "Countries the addresses are located in:");
	if (n == 0)
		live_text(ctx, "  none with packets yet");
	else
		ui_table(ctx, headers, cells, n, 4, 0x0c);
}

/* The longest line of a frame's text. */
static int
kinds_frame_width(const struct live_frame *frame)
{
	const char *p = frame->data, *end;
	int widest = 0;

	while (p != NULL && *p != '\0') {
		end = strchr(p, '\n');
		if (end == NULL)
			end = p + strlen(p);
		if ((int)(end - p) > widest)
			widest = (int)(end - p);
		p = *end != '\0' ? end + 1 : end;
	}
	return widest;
}

/* The next line of text in OUT; returns the one after, NULL at the end. */
static const char *
kinds_next_line(const char *line, char *out, size_t size)
{
	const char *end;
	size_t length;

	out[0] = '\0';
	if (line == NULL || *line == '\0')
		return NULL;
	end = strchr(line, '\n');
	length = end != NULL ? (size_t)(end - line) : strlen(line);
	snprintf(out, size, "%.*s", (int)length, line);
	return end != NULL && end[1] != '\0' ? end + 1 : NULL;
}

/*
 * Regions and countries side by side when both fit, each drawn alone
 * first to find out; otherwise one after the other.
 */
static void
kinds_places(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, int provider, uint64_t total)
{
	struct ui_render_context part = {NULL, ctx->ui, ctx->view};
	struct live_frame regions = {0}, countries = {0};
	const char *a, *b;
	char first[512], second[512], line[1024];
	int width = ctx->view->environment.width > 0 ?
	    ctx->view->environment.width :
	    80;
	int left;

	part.frame = &regions;
	kinds_regions(&part, snapshot, provider, total);
	part.frame = &countries;
	kinds_countries(&part, snapshot, provider);
	left = kinds_frame_width(&regions);
	if (left + KINDS_PANEL_GAP + kinds_frame_width(&countries) > width) {
		kinds_regions(ctx, snapshot, provider, total);
		kinds_countries(ctx, snapshot, provider);
	} else {
		a = regions.data;
		b = countries.data;
		while (a != NULL || b != NULL) {
			a = kinds_next_line(a, first, sizeof(first));
			b = kinds_next_line(b, second, sizeof(second));
			snprintf(line, sizeof(line), "%-*s%*s%s", left, first,
			    KINDS_PANEL_GAP, "", second);
			live_text(ctx, line);
		}
	}
	if (regions.failed || countries.failed)
		ctx->frame->failed = 1;
	ctx->frame->clipped += regions.clipped + countries.clipped;
	free(regions.data);
	free(countries.data);
}

/* A provider's figures, regions and countries. */
static void
kinds_detail_rows(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, const struct kinds_table *t,
    const struct kinds_row *row)
{
	static const char *const headers[] = {"Provider", "Kind", "Packets",
	    "Requests", "Addresses", "Share"};
	static const int from[] = {2, 1, 3, 4, 5, 7};
	char cells[UI_RANKED_MAX][128], table[1][8][64];
	int c;

	kinds_cells(ctx->ui, row, t->total, cells);
	for (c = 0; c < 6; c++)
		strlcpy(table[0][c], cells[from[c]], sizeof(table[0][c]));
	ui_table(ctx, headers, table, 1, 6, 0x3c);
	live_text(ctx, "");
	kinds_places(ctx, snapshot, row->provider, t->total);
}

static void
kinds_detail(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, const struct kinds_table *t)
{
	struct live_frame *parent = ctx->frame, body = {0};
	char index[32], count[32];

	live_page_begin(ctx, "Kind detail");
	ctx->frame = &body;
	if (t->count == 0) {
		live_text(ctx, "No kinds to show.");
		goto done;
	}
	ctx->ui->kinds_detail_offset %= t->count;
	ui_format_count(index, sizeof(index), ctx->ui->kinds_detail_offset + 1);
	ui_format_count(count, sizeof(count), (uint64_t)t->count);
	live_frame_printf(ctx,
	    "Kind %s of %s; [/] previous/next; d back to the table\n", index,
	    count);
	kinds_detail_rows(ctx, snapshot, t,
	    &t->rows[ctx->ui->kinds_detail_offset]);
done:
	ui_window_at(ctx, parent, &body, &ctx->ui->kinds_detail_scroll,
	    "; arrows scroll");
}

/* The table's part of a row, styled as it would be alone. */
static void
kinds_table_spans(struct ui_render_context *ctx, const struct live_frame *table,
    size_t index, size_t row, const char *text)
{
	size_t length = strlen(text), start = table->sort_start,
	       after = table->sort_start + table->sort_length;
	int style = (int)ui_presentation_row_style(UI_PAGE_KINDS, text);

	if (table->focus_row_set && index == table->focus_row)
		style = UI_STYLE_FOCUS;
	else if (table->sort_length != 0 && index == table->sort_row &&
	    after <= length) {
		ui_frame_span(ctx->frame, row, 0, start, UI_STYLE_HEADING);
		ui_frame_span(ctx->frame, row, start, table->sort_length,
		    UI_STYLE_SELECTED);
		start = after;
		ui_frame_span(ctx->frame, row, start, length - start,
		    UI_STYLE_HEADING);
		return;
	}
	if (style != UI_STYLE_NONE)
		ui_frame_span(ctx->frame, row, 0, length, style);
}

/*
 * The table and the panel side by side, in the ROWS there are; a panel too
 * long for them says so on its last one.
 */
static void
kinds_merge(struct ui_render_context *ctx, const struct live_frame *table,
    const struct live_frame *panel, int left, int rows)
{
	const char *a = table->data, *b = panel->data;
	char first[512], second[512], line[1024];
	int i;

	for (i = 0; i < rows && (a != NULL || b != NULL); i++) {
		size_t row = (size_t)ui_rows(ctx, ctx->frame);
		int style;

		a = kinds_next_line(a, first, sizeof(first));
		b = kinds_next_line(b, second, sizeof(second));
		if (i + 1 == rows && b != NULL)
			strlcpy(second, "More: d shows it all.",
			    sizeof(second));
		snprintf(line, sizeof(line), "%-*s%*s%s", left, first,
		    KINDS_PANEL_GAP, "", second);
		/* Styled by parts, whatever the row would be alone. */
		ui_frame_span(ctx->frame, row, 0, 0, UI_STYLE_NONE);
		kinds_table_spans(ctx, table, (size_t)i, row, first);
		style = (int)ui_presentation_row_style(UI_PAGE_KINDS, second);
		if (style != UI_STYLE_NONE)
			ui_frame_span(ctx->frame, row,
			    (size_t)left + KINDS_PANEL_GAP, strlen(second),
			    style);
		live_text(ctx, line);
	}
}

/*
 * The table with the top row's detail beside it, when both fit whole. The
 * rest of the page's frame is shared, so each part is drawn alone first.
 * 0, with nothing drawn, when they do not.
 */
static int
kinds_beside(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, const struct kinds_table *t,
    const struct ui_ranked_layout *layout)
{
	struct ui_view_input view = *ctx->view;
	struct ui_render_context part = {NULL, ctx->ui, &view};
	struct live_frame table = {0}, panel = {0};
	int width = view.environment.width > 0 ? view.environment.width : 80;
	int height = view.environment.height > 0 ? view.environment.height : 24;
	int rows = height - ui_rows(ctx, ctx->frame), left, shown = 0;

	view.environment.height = rows;
	part.frame = &table;
	ui_ranked_table(&part, layout, t->count, &ctx->ui->kinds_row_offset);
	left = kinds_frame_width(&table);
	if (width - left - KINDS_PANEL_GAP >= KINDS_PANEL_MIN) {
		view.environment.width = width - left - KINDS_PANEL_GAP;
		part.frame = &panel;
		live_text(&part, "Kind detail");
		kinds_detail_rows(&part, snapshot, t,
		    &t->rows[ctx->ui->kinds_row_offset]);
		kinds_merge(ctx, &table, &panel, left, rows - 2);
		shown = 1;
	}
	if (table.failed || panel.failed)
		ctx->frame->failed = 1;
	ctx->frame->clipped += table.clipped + panel.clipped;
	free(table.data);
	free(panel.data);
	return shown;
}

int
ui_page_kinds_render(struct ui_render_context *ctx)
{
	static const char *const headers[KINDS_COLUMNS] = {"Rank", "Kind",
	    "Provider", "Packets", "Requests", "Addresses", "Reqs/addr",
	    "Share"};
	static const int drop[] = {4, 1, 6};
	const struct analysis_result *snapshot = ctx->view->analysis;
	struct kinds_table t;

	memset(&t, 0, sizeof(t));
	if (ctx->ui->clouds == NULL || snapshot == NULL) {
		live_page_begin(ctx, "Address kinds");
		if (ctx->ui->clouds == NULL)
			live_text(ctx,
			    "No address ranges loaded: run doas sh "
			    "/usr/local/share/ntpgeo/setup-kinds.sh, then "
			    "restart ntpgeo.");
		else
			live_text(ctx, "N/A: waiting for the first analysis");
		return ctx->frame->failed ? -1 : 0;
	}
	kinds_rows(ctx, snapshot, &t);
	ctx->ui->kinds_row_count = t.count;
	if (ctx->ui->kinds_detail_visible) {
		kinds_detail(ctx, snapshot, &t);
		return ctx->frame->failed ? -1 : 0;
	}
	live_page_begin(ctx, "Address kinds");
	const struct ui_ranked_layout layout = {.table = UI_TABLE_KINDS,
	    .headers = headers,
	    .columns = KINDS_COLUMNS,
	    .numeric = 0xf9,
	    .name = 2,
	    .fallback = -1,
	    .group_first = -1,
	    .group_last = -1,
	    .drop = drop,
	    .drops = 3,
	    .empty = "No traffic from known kinds yet.",
	    .not_shown = "Kinds not shown",
	    .omitted = "Some columns omitted for width; d shows them all.",
	    .data = &t,
	    .row = kinds_row_cells};
	if (t.count == 0 || !kinds_beside(ctx, snapshot, &t, &layout))
		ui_ranked_table(ctx, &layout, t.count,
		    &ctx->ui->kinds_row_offset);
	return ctx->frame->failed ? -1 : 0;
}
