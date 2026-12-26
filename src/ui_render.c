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

int
live_frame_printf(struct ui_render_context *ctx, const char *fmt, ...)
{
	va_list ap;
	size_t i;
	size_t start, suffix = 0, format_length = strlen(fmt);
	if (ctx->frame == NULL || ctx->frame->failed)
		return -1;
	start = ctx->frame->length;
	va_start(ap, fmt);
	int rc = ui_frame_vprintf(ctx->frame, fmt, ap);
	va_end(ap);
	while (
	    suffix < format_length && fmt[format_length - suffix - 1] == '\n')
		suffix++;
	if (rc == 0)
		for (i = start; i < ctx->frame->length - suffix; i++) {
			unsigned char c = (unsigned char)ctx->frame->data[i];
			if (c < 0x20 || c > 0x7e)
				ctx->frame->data[i] = '?';
		}
	return rc;
}

/* Each page's name; its number is its key, from the enum's order. */
static const char *const page_names[UI_PAGE_COUNT + 1] = {
    [UI_PAGE_COUNTRY] = "Country",
    [UI_PAGE_NETWORKS] = "Networks",
    [UI_PAGE_SOURCES] = "Sources",
    [UI_PAGE_PROTOCOL] = "Protocol",
    [UI_PAGE_KINDS] = "Kinds",
    [UI_PAGE_HEALTH] = "Health"};

const char *
ui_page_label(int page, char *out, size_t size)
{
	if (page < 1 || page > UI_PAGE_COUNT)
		page = UI_PAGE_COUNTRY;
	snprintf(out, size, "%d %s", page, page_names[page]);
	return out;
}

void
live_page_header(struct ui_render_context *ctx, const char *name,
    uint64_t uptime, int available)
{
	int page;
	char elapsed[40] = "N/A", line[256], tab[32], requests[32], rate[32],
	    health_page[32], warning[64];
	const struct analysis_result *snapshot = ctx->view->analysis;
	const char *health = ctx->view->health.health;
	if (available)
		ui_format_uptime(elapsed, sizeof(elapsed), uptime);
	ctx->frame->chrome = 1;
	live_frame_printf(ctx, "ntpgeo %s | runtime %s | %s\n",
	    ctx->view->environment.version, elapsed, name);
	line[0] = '\0';
	/* Every tab keeps room for the brackets, so that no name moves. */
	for (page = 1; page <= UI_PAGE_COUNT; page++) {
		snprintf(tab, sizeof(tab),
		    page == ctx->ui->page ? "[%d %s]" : " %d %s ", page,
		    page_names[page]);
		strlcat(line, tab, sizeof(line));
	}
	live_frame_printf(ctx, "%s\n", line);
	/*
	 * Every page carries the request summary, and a loss warning when the
	 * Health page would report one, so neither depends on the page shown.
	 * Addresses off comes last: at 80 columns it must not cost the warning.
	 */
	ui_format_count(requests, sizeof(requests),
	    ctx->view->traffic.requests);
	ui_format_rate(rate, sizeof(rate),
	    snapshot != NULL ? (double)snapshot->rates[0].current_count : 0.0,
	    snapshot != NULL && snapshot->start_ns != 0 &&
		snapshot->asof_ns / 1000000000ULL >
		    (snapshot->start_ns + 999999999ULL) / 1000000000ULL);
	snprintf(line, sizeof(line), "Requests %s | %s", requests, rate);
	ui_page_label(UI_PAGE_HEALTH, health_page, sizeof(health_page));
	if (ctx->ui->page != UI_PAGE_HEALTH && health != NULL &&
	    strcmp(health, "LOSS/FAILURE") == 0) {
		snprintf(warning, sizeof(warning),
		    " | ! capture loss: see %s", health_page);
		strlcat(line, warning, sizeof(line));
	} else if (ctx->ui->page != UI_PAGE_HEALTH &&
	    ctx->view->health.disk_low) {
		snprintf(warning, sizeof(warning),
		    " | ! disk nearly full: see %s", health_page);
		strlcat(line, warning, sizeof(line));
	}
	if (ctx->ui->tracking_off)
		strlcat(line, " | addresses off", sizeof(line));
	live_frame_printf(ctx, "%s\n", line);
}

void
live_page_begin(struct ui_render_context *ctx, const char *name)
{
	live_page_header(ctx, name, ctx->view->environment.uptime,
	    ctx->view->environment.capture_started);
}

void
live_help_page(struct ui_render_context *ctx)
{
	int height;
	height = ctx->view->environment.height > 0 ?
	    ctx->view->environment.height :
	    24;
	live_page_begin(ctx, "Help");
	/*
	 * The frame keeps height - 2 rows; the page header uses three of them.
	 */
	struct ui_help_search search;
	char place[32];

	ui_context_help_search(ctx->ui, &search);
	search.place = ui_page_label(ctx->ui->page, place, sizeof(place));
	ui_help_render(ctx->frame, ctx->ui->page, ctx->view->environment.width,
	    height > 6 ? height - 5 : 1, &ctx->ui->help_scroll, &search);
}

void
live_frame_append(struct ui_render_context *ctx, struct live_frame *frame,
    const char *text, size_t length)
{
	(void)ctx;
	if (frame->failed || ui_frame_reserve(frame, length) == -1) {
		frame->failed = 1;
		return;
	}
	memcpy(frame->data + frame->length, text, length);
	frame->length += length;
	frame->data[frame->length] = '\0';
}

void
live_styled_row(struct ui_render_context *ctx, struct live_frame *frame,
    const char *row, enum ui_style style, int colors)
{
	const char *sgr;
	sgr = colors ? ui_presentation_style(style) : "";
	live_frame_append(ctx, frame, sgr, strlen(sgr));
	live_frame_append(ctx, frame, row, strlen(row));
	if (*sgr != '\0')
		live_frame_append(ctx, frame, "\033[0m", 4);
	live_frame_append(ctx, frame, "\n", 1);
}

/*
 * A row made of side-by-side parts: each span in its own style, the rest
 * plain. Spans are in row order, left to right, and clipped to the row.
 */
static int
live_span_row(struct ui_render_context *ctx, struct live_frame *out,
    const struct live_frame *frame, size_t index, const char *row, int colors)
{
	size_t i;
	size_t length = strlen(row), at = 0;
	int found = 0;
	for (i = 0; i < frame->span_count; i++) {
		size_t start;
		const struct ui_frame_span *span = &frame->spans[i];
		if (span->row != index)
			continue;
		found = 1;
		start = span->start < length ? span->start : length;
		size_t end = start + span->length < length ?
		    start + span->length :
		    length;
		const char *sgr = colors ?
		    ui_presentation_style((enum ui_style)span->style) :
		    "";
		if (start < at || end == start || *sgr == '\0')
			continue;
		live_frame_append(ctx, out, row + at, start - at);
		live_frame_append(ctx, out, sgr, strlen(sgr));
		live_frame_append(ctx, out, row + start, end - start);
		live_frame_append(ctx, out, "\033[0m", 4);
		at = end;
	}
	if (!found && !frame->spans_only)
		return 0;
	live_frame_append(ctx, out, row + at, length - at);
	live_frame_append(ctx, out, "\n", 1);
	return 1;
}

/*
 * The sort column's header highlighted in its row. The span is UI-owned
 * metadata, applied only after plain clipping.
 */
static void
frame_sort_row(struct ui_render_context *ctx, struct live_frame *out,
    const struct live_frame *frame, const char *row)
{
	const char *bold = ui_presentation_style(UI_STYLE_HEADING);
	const char *sgr = ui_presentation_style(UI_STYLE_SELECTED);

	live_frame_append(ctx, out, bold, strlen(bold));
	live_frame_append(ctx, out, row, frame->sort_start);
	live_frame_append(ctx, out, sgr, strlen(sgr));
	live_frame_append(ctx, out, row + frame->sort_start,
	    frame->sort_length);
	live_frame_append(ctx, out, "\033[0m", 4);
	live_frame_append(ctx, out, bold, strlen(bold));
	live_frame_append(ctx, out,
	    row + frame->sort_start + frame->sort_length,
	    strlen(row) - frame->sort_start - frame->sort_length);
	live_frame_append(ctx, out, "\033[0m", 4);
	live_frame_append(ctx, out, "\n", 1);
}

/* One clipped row of the frame, styled by what it is. */
static void
frame_row(struct ui_render_context *ctx, struct live_frame *out,
    const struct live_frame *frame, int rows, char *row, int colors)
{
	char *selected = strchr(row, '['),
	     *close = selected != NULL ? strchr(selected, ']') : NULL,
	     *name = rows == 0 ? strrchr(row, '|') : NULL;

	if (colors && name != NULL && name[1] == ' ') {
		/* The title: version and runtime plain, the page's name lit. */
		live_frame_append(ctx, out, row, (size_t)(name + 2 - row));
		live_styled_row(ctx, out, name + 2, UI_STYLE_SELECTED, colors);
	} else if (rows == 1 && colors && close != NULL) {
		live_frame_append(ctx, out, row, (size_t)(selected - row));
		live_frame_append(ctx, out,
		    ui_presentation_style(UI_STYLE_SELECTED), 7);
		live_frame_append(ctx, out, selected,
		    (size_t)(close - selected + 1));
		live_frame_append(ctx, out, "\033[0m", 4);
		live_frame_append(ctx, out, close + 1, strlen(close + 1));
		live_frame_append(ctx, out, "\n", 1);
	} else if ((ui_page_searchable(ctx->ui->page) ||
		       ctx->ui->page == UI_PAGE_KINDS) &&
	    colors && frame->focus_row_set &&
	    (size_t)rows == frame->focus_row) {
		live_styled_row(ctx, out, row, UI_STYLE_FOCUS, colors);
	} else if (colors && frame->sort_length != 0 &&
	    (size_t)rows == frame->sort_row &&
	    frame->sort_start <= strlen(row) &&
	    frame->sort_length <= strlen(row) - frame->sort_start) {
		frame_sort_row(ctx, out, frame, row);
	} else if (rows > 2 &&
	    live_span_row(ctx, out, frame, (size_t)rows, row, colors)) {
		/* styled part by part */
	} else
		live_styled_row(ctx, out, row,
		    rows == 0 ?
			UI_STYLE_SELECTED :
			rows == 2 ?
			(strstr(row, "! capture loss") != NULL ||
				    strstr(row, "! disk nearly full") != NULL ?
				UI_STYLE_FAILURE :
				UI_STYLE_HEADING) :
			ui_presentation_row_style(ctx->ui->page, row),
		    colors);
}

/* Page keys; the arrows scroll every view, so they are listed once. */
static const char *
footer_keys(const struct ui_render_context *ctx)
{
	return ctx->ui->page == UI_PAGE_COUNTRY &&
		ctx->ui->traffic_detail_view != 0 ?
	    "  d Back [/] Country" :
	    ctx->ui->page == UI_PAGE_COUNTRY ?
	    "  s/S/r Sort v Views d Detail" :
	    ctx->ui->page == UI_PAGE_NETWORKS && ctx->ui->asn_detail_visible ?
	    "  d Back [/] Network n Names" :
	    ctx->ui->page == UI_PAGE_NETWORKS && ctx->ui->asn_view != 0 ?
	    "  s/S/r Sort v Views d Detail" :
	    ctx->ui->page == UI_PAGE_NETWORKS ?
	    "  s/S/r Sort v Views n Names d Detail" :
	    ctx->ui->page == UI_PAGE_SOURCES && ctx->ui->source_detail_visible ?
	    "  d Back [/] Source" :
	    ctx->ui->page == UI_PAGE_SOURCES ?
	    "  s/S/r Sort n Names d Detail" :
	    ctx->ui->page == UI_PAGE_KINDS && ctx->ui->kinds_detail_visible ?
	    "  d Back [/] Kind" :
	    ctx->ui->page == UI_PAGE_KINDS ?
	    "  s/S/r Sort d Detail" :
	    ctx->ui->page == UI_PAGE_PROTOCOL && ctx->ui->ntp_detail_visible ?
	    "  d Back v Views" :
	    ctx->ui->page == UI_PAGE_PROTOCOL && ctx->ui->ntp_view != 0 ?
	    "  v Views [/] Columns d Detail" :
	    ctx->ui->page == UI_PAGE_PROTOCOL ?
	    "  v Views d Detail" :
	    ctx->ui->page == UI_PAGE_HEALTH && ctx->ui->rates_view ?
	    "  r Health" :
	    ctx->ui->page == UI_PAGE_HEALTH && ctx->ui->health_detail_visible ?
	    "  [/] Section r Rates d Summary" :
	    ctx->ui->page == UI_PAGE_HEALTH ? "  r Rates d Technical" :
					      "";
}

/* The footer: the keys that fit, or the question being asked. */
static void
footer_text(const struct ui_render_context *ctx, char *footer, size_t size,
    int width)
{
	const char *keys = footer_keys(ctx);
	char now[32], max[32];

	if (strlen(footer) + strlen(keys) <= (size_t)width)
		strlcat(footer, keys, size);
	/* Search before the arrows: help describes the arrows on every page. */
	if (ui_page_searchable(ctx->ui->page) && !ctx->ui->help_visible &&
	    strlen(footer) + 10 <= (size_t)width)
		strlcat(footer, "  / Search", size);
	if (!ctx->ui->help_visible && strlen(footer) + 15 <= (size_t)width)
		strlcat(footer, "  Arrows Scroll", size);
	if (ctx->ui->help_visible && strlen(footer) + 10 <= (size_t)width)
		strlcat(footer, "  / Search", size);
	if (ctx->ui->help_visible && ctx->ui->help_word[0] != '\0' &&
	    strlen(footer) + 11 <= (size_t)width)
		strlcat(footer, "  n/N Match", size);
	if (ctx->ui->help_visible && strlen(footer) + 11 <= (size_t)width)
		strlcat(footer, "  Esc Close", size);
	if (strlen(footer) + 8 <= (size_t)width)
		strlcat(footer, "  C Mono", size);
	if (ctx->ui->quit_confirm)
		strlcpy(footer, "Quit ntpgeo and stop capture? y/n", size);
	else if (ctx->ui->tracking_confirm)
		strlcpy(footer,
		    "Turn off address tracking? Kept addresses are "
		    "discarded. y/n",
		    size);
	else if (ctx->ui->budget_confirm) {
		ui_format_bytes(now, sizeof(now), ctx->ui->budget_pending);
		snprintf(footer, size,
		    "Lower the address memory to %s? The oldest addresses "
		    "go. y/n",
		    now);
	} else if (ctx->ui->budget_editing) {
		ui_format_bytes(now, sizeof(now), ctx->ui->budget_now);
		ui_format_bytes(max, sizeof(max), ctx->ui->budget_max);
		snprintf(footer, size,
		    "Address memory (now %s, max %s): %s_%s", now, max,
		    ctx->ui->budget_text,
		    ctx->ui->budget_invalid ? "  16M to max, K/M/G" :
					      "  Enter, Esc");
	}
}

void
live_frame_finish(struct ui_render_context *ctx, struct live_frame *frame)
{
	struct live_frame laid_out = {0};
	int width = ctx->view->environment.width > 0 ?
	    ctx->view->environment.width :
	    80;
	int height = ctx->view->environment.height > 0 ?
	    ctx->view->environment.height :
	    24;
	int limit = height > 1 ? height - 2 : 0, rows = 0;
	int colors = ctx->view->environment.colors;
	char *row, *start, *end, footer[128];
	int asking;
	snprintf(footer, sizeof(footer), "1-%d Pages  Tab Next  ? Help  q %s",
	    UI_PAGE_COUNT, ctx->ui->attached ? "Detach" : "Quit");
	if (frame->failed || !frame->chrome)
		return;
	row = malloc((size_t)width + 1);
	if (row == NULL) {
		frame->failed = 1;
		return;
	}
	if (ctx->view->environment.terminal_controls)
		live_frame_append(ctx, &laid_out, "\033[2J\033[H", 7);
	for (start = frame->data;
	    rows < limit && start != NULL && *start != '\0'; start = end + 1) {
		int last;
		end = strchr(start, '\n');
		if (end == NULL)
			end = start + strlen(start);
		last = *end == '\0';
		*end = '\0';
		ui_format_layout(row, (size_t)width + 1, start, (size_t)width,
		    0, 0);
		frame_row(ctx, &laid_out, frame, rows, row, colors);
		rows++;
		if (last)
			break;
	}
	while (rows++ < limit)
		live_frame_append(ctx, &laid_out, "\n", 1);
	footer_text(ctx, footer, sizeof(footer), width);
	asking = ctx->ui->quit_confirm || ctx->ui->tracking_confirm ||
	    ctx->ui->budget_confirm || ctx->ui->budget_editing;
	ui_format_layout(row, (size_t)width + 1, footer, (size_t)width, 0, 0);
	if (height > 1)
		live_styled_row(ctx, &laid_out, row,
		    asking ? UI_STYLE_FAILURE : UI_STYLE_NONE,
		    asking ? colors : 0);
	free(row);
	free(frame->data);
	*frame = laid_out;
}

void
live_text(struct ui_render_context *ctx, const char *text)
{
	live_frame_printf(ctx, "%.*s\n",
	    ctx->view->environment.width > 0 ? ctx->view->environment.width :
					       80,
	    text);
}

uint64_t
validation_total(struct ui_render_context *ctx,
    const struct validation_stats *stats)
{
	int i;
	(void)ctx;
	uint64_t total = 0;
	for (i = 0; i < VALIDATION_OUTCOMES; i++)
		total += stats->outcomes[i];
	return total;
}

int
ui_rows(struct ui_render_context *ctx, const struct live_frame *frame)
{
	size_t i;
	(void)ctx;
	int rows = 0;
	for (i = 0; i < frame->length; i++)
		if (frame->data[i] == '\n')
			rows++;
	return rows;
}

void
ui_pair(struct ui_render_context *ctx, const char *a, const char *value_a,
    const char *b, const char *value_b)
{
	int width;
	width = ctx->view->environment.width > 0 ?
	    ctx->view->environment.width :
	    80;
	if (b != NULL &&
	    strlen(a) + strlen(value_a) + strlen(b) + strlen(value_b) + 7 <=
		(size_t)width)
		live_frame_printf(ctx, "%s %s | %s %s\n", a, value_a, b,
		    value_b);
	else {
		int i;
		for (i = 0; i < (b != NULL ? 2 : 1); i++) {
			const char *label = i == 0 ? a : b,
				   *value = i == 0 ? value_a : value_b;
			if (strlen(label) + strlen(value) + 1 <= (size_t)width)
				live_frame_printf(ctx, "%s %s\n", label, value);
			else {
				live_text(ctx, label);
				live_frame_printf(ctx, "%s\n", value);
			}
		}
	}
}

void
ui_table_row(struct ui_render_context *ctx, char *line, size_t size,
    const char *const cells[], const int widths[], int columns,
    unsigned int numeric)
{
	int i;
	char field[512];
	int first = 1;
	line[0] = '\0';
	/* A row wider than the terminal loses its last columns: counted. */
	if (ctx != NULL && ctx->frame != NULL && ctx->view != NULL &&
	    ctx->view->environment.width > 0 &&
	    ui_columns_width(ctx, widths, columns) >
		ctx->view->environment.width)
		ctx->frame->clipped++;
	for (i = 0; i < columns; i++) {
		if (widths[i] == 0)
			continue;
		ui_format_field(field, sizeof(field), cells[i],
		    (size_t)widths[i], (numeric & (1U << i)) != 0);
		strlcat(line, first ? "" : " ", size);
		strlcat(line, field, size);
		first = 0;
	}
}

int
ui_columns_width(struct ui_render_context *ctx, const int widths[], int count)
{
	int total;
	int i;
	(void)ctx;
	total = -1;
	for (i = 0; i < count; i++)
		if (widths[i] != 0)
			total += widths[i] + 1;
	return total < 0 ? 0 : total;
}

void
ui_window_at(struct ui_render_context *ctx, struct live_frame *parent,
    struct live_frame *body, size_t *position, const char *keys)
{
	int height;
	size_t i;
	height = ctx->view->environment.height > 0 ?
	    ctx->view->environment.height :
	    24;
	int limit = height - 3 - ui_rows(ctx, parent);
	int count = ui_rows(ctx, body), shown = 0;
	size_t offset = *position;
	char *line = body->data, *end, first[32], last[32], all[32];
	ctx->frame = parent;
	parent->clipped += body->clipped;
	if (body->failed) {
		parent->failed = 1;
		free(body->data);
		return;
	}
	if (limit < 0)
		limit = 0;
	if (offset > (size_t)(count > limit ? count - limit : 0))
		offset = (size_t)(count > limit ? count - limit : 0);
	*position = offset;
	for (i = 0; i < offset && line != NULL; i++) {
		end = strchr(line, '\n');
		line = end != NULL ? end + 1 : NULL;
	}
	while (shown < limit && line != NULL && *line != '\0') {
		end = strchr(line, '\n');
		if (end == NULL)
			break;
		*end = '\0';
		live_frame_printf(ctx, "%s\n", line);
		line = end + 1;
		shown++;
	}
	ui_format_count(first, sizeof(first), shown ? offset + 1 : 0);
	ui_format_count(last, sizeof(last), offset + (size_t)shown);
	ui_format_count(all, sizeof(all), (uint64_t)count);
	live_frame_printf(ctx, "Rows %s-%s of %s%s\n", first, last, all,
	    count > limit ? keys : "");
	free(body->data);
}

/* UDP 123, Data, Control, Private, Invalid, Truncated, Invalid%, Valid%. */
void
ui_validation_cells(struct ui_render_context *ctx,
    const struct validation_stats *stats, char cells[UI_VALIDATION_KEYS][128])
{
	int i;
	uint64_t total = validation_total(ctx, stats);
	ui_format_count(cells[0], 128, total);
	for (i = 0; i < VALIDATION_OUTCOMES; i++)
		ui_format_count(cells[i + 1], 128, stats->outcomes[i]);
	ui_format_percent(cells[6], 128,
	    total ? 100.0 * (double)stats->outcomes[3] / (double)total : 0.0,
	    total != 0);
	ui_format_percent(cells[7], 128,
	    total ? 100.0 *
		    (double)(stats->outcomes[0] + stats->outcomes[1] +
			stats->outcomes[2]) /
		    (double)total :
		    0.0,
	    total != 0);
}

/*
 * One country's or network's packets by validation outcome, for detail views.
 */
void
ui_outcome_rows(struct ui_render_context *ctx, const char *label,
    const struct validation_stats *stats)
{
	int i;
	static const char *const headers[] = {"Outcome", "Packets", "Share"};
	static const char *const names[] = {"Data", "Control", "Private",
	    "Invalid", "Truncated", "UDP 123"};
	char cells[6][8][64];
	uint64_t total = validation_total(ctx, stats);
	for (i = 0; i < 6; i++) {
		uint64_t value =
		    i < VALIDATION_OUTCOMES ? stats->outcomes[i] : total;
		strlcpy(cells[i][0], names[i], sizeof(cells[i][0]));
		ui_format_count(cells[i][1], sizeof(cells[i][1]), value);
		ui_format_percent(cells[i][2], sizeof(cells[i][2]),
		    total ? 100.0 * (double)value / (double)total : 0.0,
		    total != 0);
	}
	if (label != NULL)
		live_text(ctx, label);
	ui_table(ctx, headers, cells, 6, 3, 6);
}

/* A few labelled validation rows in one table (Protocol detail). */
void
ui_validation_summary(struct ui_render_context *ctx, const char *const labels[],
    const struct validation_stats *const stats[], int rows)
{
	int r;
	static const char *const headers[] = {"Packets", "UDP 123", "Data",
	    "Control", "Private", "Invalid", "Truncated", "Invalid%"};
	char cells[8][8][64], values[UI_VALIDATION_KEYS][128];
	if (rows > 8)
		rows = 8;
	for (r = 0; r < rows; r++) {
		int c;
		ui_validation_cells(ctx, stats[r], values);
		strlcpy(cells[r][0], labels[r], sizeof(cells[r][0]));
		for (c = 1; c < 8; c++)
			strlcpy(cells[r][c], values[c - 1],
			    sizeof(cells[r][c]));
	}
	ui_table(ctx, headers, cells, rows, 8, 0xfe);
}

void
ui_peeringdb_rows(struct ui_render_context *ctx, uint32_t asn)
{
	const struct peeringdb_table *table = ctx->ui->peeringdb;
	const struct peeringdb_entry *entry = peeringdb_find(table, asn);
	char page[64];
	if (table == NULL) {
		ui_pair(ctx, "PeeringDB", "off", NULL, NULL);
		return;
	}
	if (entry == NULL) {
		ui_pair(ctx, "PeeringDB", "not listed", NULL, NULL);
		return;
	}
	const char *name = peeringdb_name(table, entry),
		   *aka = peeringdb_aka(table, entry);
	const char *type = peeringdb_type_name(entry->type),
		   *scope = peeringdb_scope_name(entry->scope);
	/* The network chose its type itself; nobody checks it. */
	ui_pair(ctx, "PeeringDB", name[0] ? name : "(no ASCII name)",
	    "Declared type", type[0] ? type : "not given");
	if (aka[0] != '\0')
		ui_pair(ctx, "Also known as", aka, NULL, NULL);
	if (entry->org != 0 && peeringdb_org_name(table, entry)[0] != '\0')
		ui_pair(ctx, "Organisation", peeringdb_org_name(table, entry),
		    NULL, NULL);
	snprintf(page, sizeof(page), "peeringdb.com/net/%u",
	    (unsigned int)entry->id);
	ui_pair(ctx, "Scope", scope[0] ? scope : "not given", "Page", page);
}

/*
 * Per-version detail for one country or network: packets, addresses and
 * packets per address for NTPv1 to NTPv4.
 */
void
ui_version_rows(struct ui_render_context *ctx, const char *label,
    const struct version_stats *stats, const uint64_t day[DAY_RING_LANES],
    int ratio_available)
{
	int v;

	static const char *const headers[] = {"Version", "Packets", "Addresses",
	    "Pkts/addr"};
	char cells[NTP_VERSION_MAX - 1][4][128], line[512];
	int widths[] = {7, 7, 9, 9};
	for (v = 1; v < NTP_VERSION_MAX; v++) {
		int c;
		snprintf(cells[v - 1][0], 128, "NTPv%d", v);
		ui_format_count(cells[v - 1][1], 128, stats->packets[v]);
		ui_format_count(cells[v - 1][2], 128, stats->sources[v]);
		ui_format_ratio(cells[v - 1][3], 128,
		    stats->sources[v] ?
			(double)day[v] / (double)stats->sources[v] :
			0.0,
		    ratio_available && stats->sources[v] != 0);
		for (c = 1; c < 4; c++)
			if ((int)strlen(cells[v - 1][c]) > widths[c])
				widths[c] = (int)strlen(cells[v - 1][c]);
	}
	if (label != NULL)
		live_text(ctx, label);
	if (ui_columns_width(ctx, widths, 4) <= ctx->view->environment.width) {
		ui_table_row(ctx, line, sizeof(line), headers, widths, 4, 14);
		live_text(ctx, line);
		for (v = 1; v < NTP_VERSION_MAX; v++) {
			const char *values[] = {cells[v - 1][0],
			    cells[v - 1][1], cells[v - 1][2], cells[v - 1][3]};
			ui_table_row(ctx, line, sizeof(line), values, widths, 4,
			    14);
			live_text(ctx, line);
		}
	} else {
		/*
		 * Keep complete fields, including UINT64_MAX, rather than clip
		 * a row.
		 */
		for (v = 1; v < NTP_VERSION_MAX; v++) {
			live_text(ctx, cells[v - 1][0]);
			ui_pair(ctx, headers[1], cells[v - 1][1], headers[2],
			    cells[v - 1][2]);
			ui_pair(ctx, headers[3], cells[v - 1][3], NULL, NULL);
		}
	}
}

/* The country ranking rows, largest first, from per-slot totals and stats. */
int
ui_country_rows(const struct mem_country countries[NCOUNTRY],
    const struct obs_country stats[NCOUNTRY], uint64_t total,
    struct row rows[NCOUNTRY])
{
	int i;
	int nrows = 0;
	for (i = 0; i < NCOUNTRY; i++) {
		if (countries[i].total == 0)
			continue;
		memset(&rows[nrows], 0, sizeof(rows[nrows]));
		strlcpy(rows[nrows].country, countries[i].code,
		    sizeof(rows[nrows].country));
		rows[nrows].count = countries[i].total;
		rows[nrows].sources = stats[i].sources;
		rows[nrows].requests_mode3 = stats[i].requests_mode3;
		rows[nrows].versions = stats[i].versions;
		rows[nrows].validation = stats[i].validation;
		memcpy(rows[nrows].day, stats[i].day, sizeof(rows[nrows].day));
		rows[nrows].pct = total != 0 ?
		    ((double)rows[nrows].count * 100.0) / (double)total :
		    0.0;
		nrows++;
	}
	qsort(rows, (size_t)nrows, sizeof(rows[0]), ui_row_compare_desc);
	return nrows;
}

void
ui_version_cells(struct ui_render_context *ctx,
    const struct version_stats *stats, const uint64_t day[DAY_RING_LANES],
    uint64_t total, int sources_complete, char cells[UI_VERSION_CELLS][32])
{
	double old;
	int v;
	(void)ctx;
	old = 0.0;
	for (v = 1; v < NTP_VERSION_MAX; v++) {
		char *addresses = cells[v - 1],
		     *ratio = cells[NTP_VERSION_MAX - 1 + v];
		/*
		 * "-" only when the version was never seen; a retained subset
		 * can hold packets from addresses it no longer counts.
		 */
		if (stats->packets[v] == 0 && stats->sources[v] == 0) {
			strlcpy(addresses, "-", 32);
			strlcpy(ratio, "-", 32);
		} else {
			ui_format_count(addresses, 32, stats->sources[v]);
			ui_format_ratio(ratio, 32,
			    stats->sources[v] != 0 ?
				(double)day[v] / (double)stats->sources[v] :
				0.0,
			    sources_complete && stats->sources[v] != 0);
		}
		if (v < NTP_VERSION_MAX - 1)
			old += (double)stats->packets[v];
	}
	ui_format_percent(cells[NTP_VERSION_MAX - 1], 32,
	    total != 0 ? 100.0 * old / (double)total : 0.0, total != 0);
}

/*
 * The column whose header shows the sort, or -1 for none. A version table's
 * packet ranking (-1) has no column of its own, so Rank (0) shows it.
 */
static int
sort_marked(const struct ui_render_context *ctx, int table)
{
	int column = ctx->ui->sort_column[table];
	if (column < 0 && (table == UI_TABLE_COUNTRY_VERSIONS ||
			      table == UI_TABLE_NETWORK_VERSIONS))
		return 0;
	return column > 0 ? column : -1;
}

/* The sorted column's header carries * (natural order) or ^ (reversed). */
void
ui_sort_header(struct ui_render_context *ctx, int table, int column,
    const char *name, char *out, size_t size)
{
	int sorted = table >= 0 && sort_marked(ctx, table) == column;
	snprintf(out, size, "%s%s", name,
	    !sorted                          ? "" :
		ctx->ui->sort_reverse[table] ? "^" :
					       "*");
}

/*
 * After the widths are final and before the header row is written: the
 * columns shown (which s and S visit) and the sorted header's span.
 */
void
ui_sort_mark(struct ui_render_context *ctx, int table,
    const char *const headers[], const int widths[], int columns,
    unsigned int numeric)
{
	size_t length;
	int c;
	int sort = sort_marked(ctx, table), start = 0;
	uint32_t shown = 0;
	for (c = 1; c < columns && c < 32; c++)
		if (widths[c] != 0)
			shown |= 1U << c;
	ctx->ui->sort_shown[table] = shown;
	ctx->frame->sort_length = 0;
	if (sort < 0 || sort >= columns || widths[sort] == 0)
		return;
	for (c = 0; c < sort; c++)
		if (widths[c] != 0)
			start += widths[c] + 1;
	length = strlen(headers[sort]);
	if (length > (size_t)widths[sort])
		length = (size_t)widths[sort];
	if (numeric & (1U << sort))
		start += widths[sort] - (int)length;
	ctx->frame->sort_row = (size_t)ui_rows(ctx, ctx->frame);
	ctx->frame->sort_start = (size_t)start;
	ctx->frame->sort_length = length;
}

/*
 * Narrows a ranked table to the screen: columns dropped in the layout's
 * order, then the name cut. 1 when a column was left out.
 */
static int
ranked_fit(struct ui_render_context *ctx,
    const struct ui_ranked_layout *layout, int *widths, int columns, int width)
{
	int sort = ctx->ui->sort_column[layout->table], omitted = 0, c, i;
	int natural = widths[layout->name], space;

	if (widths[layout->name] > 40)
		widths[layout->name] = 40;
	/*
	 * An all-or-nothing group goes first, unless it holds the sorted
	 * column.
	 */
	if (layout->group_first >= 0 &&
	    ui_columns_width(ctx, widths, columns) > width &&
	    !(sort >= layout->group_first && sort <= layout->group_last))
		for (c = layout->group_first; c <= layout->group_last; c++)
			widths[c] = 0;
	for (i = 0;
	    i < layout->drops && ui_columns_width(ctx, widths, columns) > width;
	    i++) {
		c = layout->drop[i];
		if (c < 0 || c == sort || widths[c] == 0)
			continue;
		widths[c] = 0;
		omitted = 1;
	}
	if (ui_columns_width(ctx, widths, columns) > width) {
		widths[layout->name] -=
		    ui_columns_width(ctx, widths, columns) - width;
		if (widths[layout->name] < 2)
			widths[layout->name] = 2;
	}
	/* Room left over goes to a name that was cut. */
	space = width - ui_columns_width(ctx, widths, columns);
	if (space > natural - widths[layout->name])
		space = natural - widths[layout->name];
	if (space > 0)
		widths[layout->name] += space;
	return omitted;
}

void
ui_ranked_table(struct ui_render_context *ctx,
    const struct ui_ranked_layout *layout, size_t count, size_t *offset)
{
	size_t r;
	int c, i;
	char cells[UI_RANKED_MAX][128], marked[UI_RANKED_MAX][48], line[2048],
	    remaining[32];
	const char *headers[UI_RANKED_MAX], *values[UI_RANKED_MAX];
	int columns =
	    layout->columns < UI_RANKED_MAX ? layout->columns : UI_RANKED_MAX;
	int widths[UI_RANKED_MAX] = {0}, omitted, shown, rows_left;
	int width = ctx->view->environment.width > 0 ?
	    ctx->view->environment.width :
	    80;
	int height = ctx->view->environment.height > 0 ?
	    ctx->view->environment.height :
	    24;
	for (c = 0; c < columns; c++) {
		ui_sort_header(ctx, layout->table, c, layout->headers[c],
		    marked[c], sizeof(marked[c]));
		headers[c] = marked[c];
		widths[c] = (int)strlen(headers[c]);
	}
	/*
	 * Rank is as wide as the ranks a screen from the offset can show, as
	 * on the main tables, not as the last row's.
	 */
	size_t first = count != 0 ? *offset % count : 0;
	int rank = columns > 0 && strcmp(layout->headers[0], "Rank") == 0;
	for (r = 0; r < count; r++) {
		layout->row(ctx, layout->data, r, cells);
		for (c = 0; c < columns; c++)
			if ((c != 0 || !rank ||
				(r >= first && r < first + (size_t)height)) &&
			    (int)strlen(cells[c]) > widths[c])
				widths[c] = (int)strlen(cells[c]);
	}
	omitted = ranked_fit(ctx, layout, widths, columns, width);
	if (omitted && layout->omitted != NULL)
		live_text(ctx, layout->omitted);
	if (count != 0)
		*offset %= count;
	else
		*offset = 0;
	rows_left = height - 2 - ui_rows(ctx, ctx->frame) - 2;
	if (rows_left < 0)
		rows_left = 0;
	shown = count > *offset ? (int)(count - *offset) : 0;
	if (shown > rows_left)
		shown = rows_left;
	ctx->frame->focus_row = (size_t)ui_rows(ctx, ctx->frame) + 1;
	ctx->frame->focus_row_set = count != 0;
	ui_sort_mark(ctx, layout->table, headers, widths, columns,
	    layout->numeric);
	ui_table_row(ctx, line, sizeof(line), headers, widths, columns,
	    layout->numeric);
	live_text(ctx, line);
	if (count == 0)
		live_text(ctx, layout->empty);
	for (i = 0; i < shown; i++) {
		layout->row(ctx, layout->data, *offset + (size_t)i, cells);
		for (c = 0; c < columns; c++)
			values[c] = cells[c];
		if (layout->fallback >= 0 &&
		    (int)strlen(cells[layout->name]) > widths[layout->name])
			values[layout->name] = cells[layout->fallback];
		ui_table_row(ctx, line, sizeof(line), values, widths, columns,
		    layout->numeric);
		live_text(ctx, line);
	}
	ui_format_count(remaining, sizeof(remaining),
	    (uint64_t)count - (uint64_t)shown);
	ui_pair(ctx, layout->not_shown, remaining, NULL, NULL);
}

static void
version_row(struct ui_render_context *ctx, const void *data, size_t index,
    char cells[UI_RANKED_MAX][128])
{
	int c;
	const struct ui_version_layout *layout = data;
	char ids[UI_VERSION_IDS][128], versions[UI_VERSION_CELLS][32];
	const struct version_stats *stats;
	const uint64_t *day;
	uint64_t total;
	layout->identity(ctx, layout->data, index, ids, &day, &stats, &total);
	ui_version_cells(ctx, stats, day, total, layout->sources_complete,
	    versions);
	for (c = 0; c < layout->ids; c++)
		strlcpy(cells[c], ids[c], 128);
	for (c = 0; c < UI_VERSION_CELLS; c++)
		strlcpy(cells[layout->ids + c], versions[c], 128);
}

void
ui_version_table(struct ui_render_context *ctx,
    const struct ui_version_layout *layout, size_t count, size_t *offset)
{
	int c;
	static const char *const version_headers[] = {"NTPv1", "NTPv2", "NTPv3",
	    "NTPv4", "Old ver%", "v1 Pkts/addr", "v2 Pkts/addr", "v3 Pkts/addr",
	    "v4 Pkts/addr"};
	const char *headers[UI_RANKED_MAX];
	int first = layout->ids, old = layout->ids + NTP_VERSION_MAX - 1;
	const int drop[] = {layout->optional, old, first, first + 1};
	for (c = 0; c < layout->ids; c++)
		headers[c] = layout->headers[c];
	for (c = 0; c < UI_VERSION_CELLS; c++)
		headers[layout->ids + c] = version_headers[c];
	/*
	 * Packets per address is an extra for wide terminals: all four or none.
	 */
	const struct ui_ranked_layout ranked = {.table = layout->table,
	    .headers = headers,
	    .columns = layout->ids + UI_VERSION_CELLS,
	    .numeric = layout->numeric_ids |
		(((1U << UI_VERSION_CELLS) - 1) << layout->ids),
	    .name = layout->name,
	    .fallback = layout->fallback,
	    .group_first = old + 1,
	    .group_last = layout->ids + UI_VERSION_CELLS - 1,
	    .drop = drop,
	    .drops = 4,
	    .empty = layout->empty,
	    .not_shown = layout->not_shown,
	    .omitted = "Some columns omitted for width; d shows every version.",
	    .data = layout,
	    .row = version_row};
	ui_ranked_table(ctx, &ranked, count, offset);
}

static void
validation_row(struct ui_render_context *ctx, const void *data, size_t index,
    char cells[UI_RANKED_MAX][128])
{
	int c;
	const struct ui_validation_layout *layout = data;
	char ids[UI_VERSION_IDS][128], values[UI_VALIDATION_KEYS][128];
	const struct validation_stats *stats;
	layout->identity(ctx, layout->data, index, ids, &stats);
	ui_validation_cells(ctx, stats, values);
	for (c = 0; c < layout->ids; c++)
		strlcpy(cells[c], ids[c], 128);
	for (c = 0; c < UI_VALIDATION_KEYS; c++)
		strlcpy(cells[layout->ids + c], values[c], 128);
}

void
ui_validation_table(struct ui_render_context *ctx,
    const struct ui_validation_layout *layout, size_t count, size_t *offset)
{
	int c;
	static const char *const validation_headers[] = {"UDP 123", "Data",
	    "Control", "Private", "Invalid", "Truncated", "Invalid%", "Valid%"};
	const char *headers[UI_RANKED_MAX];
	int first = layout->ids;
	/*
	 * Valid% first, then Private, Control, Truncated and Data; UDP 123,
	 * Invalid and Invalid% stay.
	 */
	const int drop[] = {first + 7, first + 3, first + 2, first + 5,
	    first + 1, layout->optional};
	for (c = 0; c < layout->ids; c++)
		headers[c] = layout->headers[c];
	for (c = 0; c < UI_VALIDATION_KEYS; c++)
		headers[first + c] = validation_headers[c];
	const struct ui_ranked_layout ranked = {.table = layout->table,
	    .headers = headers,
	    .columns = layout->ids + UI_VALIDATION_KEYS,
	    .numeric = layout->numeric_ids |
		(((1U << UI_VALIDATION_KEYS) - 1) << layout->ids),
	    .name = layout->name,
	    .fallback = layout->fallback,
	    .group_first = -1,
	    .group_last = -1,
	    .drop = drop,
	    .drops = 6,
	    .empty = layout->empty,
	    .not_shown = layout->not_shown,
	    .omitted = "Some columns omitted for width; d shows every outcome.",
	    .data = layout,
	    .row = validation_row};
	ui_ranked_table(ctx, &ranked, count, offset);
}

void
ui_table(struct ui_render_context *ctx, const char *const headers[],
    char cells[][8][64], int rows, int columns, unsigned int numeric)
{
	int c;
	int widths[8] = {0};
	char line[1024];
	for (c = 0; c < columns; c++) {
		int r;
		widths[c] = (int)strlen(headers[c]);
		for (r = 0; r < rows; r++)
			if ((int)strlen(cells[r][c]) > widths[c])
				widths[c] = (int)strlen(cells[r][c]);
	}
	if (ui_columns_width(ctx, widths, columns) <=
	    ctx->view->environment.width) {
		int r;
		ui_table_row(ctx, line, sizeof(line), headers, widths, columns,
		    numeric);
		live_text(ctx, line);
		for (r = 0; r < rows; r++) {
			const char *values[8];
			for (c = 0; c < columns; c++)
				values[c] = cells[r][c];
			ui_table_row(ctx, line, sizeof(line), values, widths,
			    columns, numeric);
			live_text(ctx, line);
		}
	} else {
		int r;
		for (r = 0; r < rows; r++) {
			live_text(ctx, cells[r][0]);
			for (c = 1; c < columns; c += 2)
				ui_pair(ctx, headers[c], cells[r][c],
				    c + 1 < columns ? headers[c + 1] : NULL,
				    c + 1 < columns ? cells[r][c + 1] : NULL);
		}
	}
}

/* One status line for the / search on the Traffic and Networks pages. */
void
ui_search_status(struct ui_render_context *ctx, const char *summary)
{
	int page = ctx->ui->page;
	const char *text =
	    ui_page_searchable(page) ? ctx->ui->search[page] : "";
	if (ctx->ui->search_editing == page)
		live_frame_printf(ctx,
		    "Search: %s_   (type a word; Enter keeps it, Esc clears)\n",
		    text);
	else if (text[0] != '\0')
		live_frame_printf(ctx,
		    "Filter \"%s\": %s   (/ change, Esc clear)\n", text,
		    summary);
}

