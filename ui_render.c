#include "ui_render.h"

int
live_frame_printf(struct ui_render_context *ctx, const char *fmt, ...)
{
	(void)ctx;
	va_list ap;
	size_t start, suffix = 0, format_length = strlen(fmt);
	if (ctx->frame == NULL || ctx->frame->failed) return -1;
	start = ctx->frame->length;
	va_start(ap, fmt);
	int rc = ui_frame_vprintf(ctx->frame, fmt, ap);
	va_end(ap);
	while (suffix < format_length && fmt[format_length - suffix - 1] == '\n') suffix++;
	if (rc == 0) for (size_t i = start; i < ctx->frame->length - suffix; i++) {
		unsigned char c = (unsigned char)ctx->frame->data[i];
		if (c < 0x20 || c > 0x7e) ctx->frame->data[i] = '?';
	}
	return rc;
}

void
live_page_header(struct ui_render_context *ctx, const char *name, time_t now, uint64_t uptime, int available)
{
	(void)ctx;
	static const char *const tabs[UI_PAGE_COUNT + 1] = {
		[UI_PAGE_COUNTRY] = "Country", [UI_PAGE_NETWORKS] = "Networks", [UI_PAGE_SOURCES] = "Sources",
		[UI_PAGE_PROTOCOL] = "Protocol", [UI_PAGE_POPULATION] = "Population", [UI_PAGE_HEALTH] = "Health"
	};
	char clock[16] = "N/A", elapsed[40] = "N/A", line[256], tab[32], requests[32], rate[32];
	const struct analysis_result *snapshot = ctx->view->analysis;
	const char *health = ctx->view->health.health;
	struct tm local;
	if (localtime_r(&now, &local) != NULL)
		snprintf(clock, sizeof(clock), "%02d:%02d:%02d", local.tm_hour, local.tm_min, local.tm_sec);
	if (available)
		ui_format_uptime(elapsed, sizeof(elapsed), uptime);
	ctx->frame->chrome = 1;
	live_frame_printf(ctx, "ntpgeo %s | local %s | runtime %s\n", ctx->view->environment.version, clock, elapsed);
	line[0] = '\0';
	for (int page = 1; page <= UI_PAGE_COUNT; page++) {
		snprintf(tab, sizeof(tab), page == ctx->ui->page ? "[%d %s]" : "%d %s", page, tabs[page]);
		strlcat(line, page == 1 ? "" : "  ", sizeof(line));
		strlcat(line, tab, sizeof(line));
	}
	live_frame_printf(ctx, "%s\n", line);
	/* Every page carries the request summary, and a loss warning when the
	 * Health page would report one, so neither depends on the page shown. */
	ui_format_count(requests, sizeof(requests), ctx->view->traffic.requests);
	ui_format_rate(rate, sizeof(rate), snapshot != NULL ? (double)snapshot->rates[0].current_count : 0.0,
	    snapshot != NULL && snapshot->start_ns != 0 &&
	    snapshot->asof_ns / 1000000000ULL > (snapshot->start_ns + 999999999ULL) / 1000000000ULL);
	snprintf(line, sizeof(line), "Page %d/%d | %s | Requests %s | %s", ctx->ui->page, UI_PAGE_COUNT, name, requests, rate);
	if (ctx->ui->page != UI_PAGE_HEALTH && health != NULL && strcmp(health, "LOSS/FAILURE") == 0)
		strlcat(line, " | ! capture loss: see 6 Health", sizeof(line));
	live_frame_printf(ctx, "%s\n", line);
}

void
live_page_begin(struct ui_render_context *ctx, const char *name)
{
	(void)ctx;
	live_page_header(ctx, name, ctx->view->environment.wall_now, ctx->view->environment.uptime, ctx->view->environment.capture_started);
}

void
live_help_page(struct ui_render_context *ctx)
{
	(void)ctx;
	int height = ctx->view->environment.height > 0 ? ctx->view->environment.height : 24;
	live_page_begin(ctx, "Help");
	/* The frame keeps height - 2 rows; the page header uses three of them. */
	ui_help_render(ctx->frame, ctx->ui->page, ctx->view->environment.width,
	    height > 6 ? height - 5 : 1, &ctx->ui->help_scroll);
}

void
live_frame_append(struct ui_render_context *ctx, struct live_frame *frame, const char *text, size_t length)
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
live_styled_row(struct ui_render_context *ctx, struct live_frame *frame, const char *row, enum ui_style style, int colors)
{
	(void)ctx;
	const char *sgr = colors ? ui_presentation_style(style) : "";
	live_frame_append(ctx, frame, sgr, strlen(sgr));
	live_frame_append(ctx, frame, row, strlen(row));
	if (*sgr != '\0')
		live_frame_append(ctx, frame, "\033[0m", 4);
	live_frame_append(ctx, frame, "\n", 1);
}

void
live_frame_finish(struct ui_render_context *ctx, struct live_frame *frame)
{
	(void)ctx;
	struct live_frame laid_out = {0};
	int width = ctx->view->environment.width > 0 ? ctx->view->environment.width : 80;
	int height = ctx->view->environment.height > 0 ? ctx->view->environment.height : 24;
	int limit = height > 1 ? height - 2 : 0, rows = 0;
	int colors = ctx->view->environment.colors;
	char *row, *start, *end, footer[128];
	snprintf(footer, sizeof(footer), "1-%d Pages  Tab Next  ? Help  q Quit", UI_PAGE_COUNT);
	if (frame->failed || !frame->chrome)
		return;
	row = malloc((size_t)width + 1);
	if (row == NULL) { frame->failed = 1; return; }
	if (ctx->view->environment.terminal_controls)
		live_frame_append(ctx, &laid_out, "\033[2J\033[H", 7);
	for (start = frame->data; rows < limit && start != NULL && *start != '\0'; start = end + 1) {
		end = strchr(start, '\n');
		if (end == NULL) end = start + strlen(start);
		int last = *end == '\0';
		*end = '\0';
		ui_format_layout(row, (size_t)width + 1, start, (size_t)width, 0, 0);
		char *selected = strchr(row, '['), *close = selected != NULL ? strchr(selected, ']') : NULL;
		if (rows == 1 && colors && close != NULL) {
			live_frame_append(ctx, &laid_out, row, (size_t)(selected - row));
			live_frame_append(ctx, &laid_out, ui_presentation_style(UI_STYLE_SELECTED), 7);
			live_frame_append(ctx, &laid_out, selected, (size_t)(close - selected + 1));
			live_frame_append(ctx, &laid_out, "\033[0m", 4);
			live_frame_append(ctx, &laid_out, close + 1, strlen(close + 1));
			live_frame_append(ctx, &laid_out, "\n", 1);
		} else if (ui_page_searchable(ctx->ui->page) && colors && frame->focus_row_set &&
		    (size_t)rows == frame->focus_row) {
			live_styled_row(ctx, &laid_out, row, UI_STYLE_FOCUS, colors);
		} else if (ctx->ui->page == UI_PAGE_NETWORKS && colors && frame->sort_length != 0 &&
		    (size_t)rows == frame->sort_row && frame->sort_start <= strlen(row) &&
		    frame->sort_length <= strlen(row) - frame->sort_start) {
			/* Header span is UI-owned metadata, applied only after plain clipping. */
			const char *bold = ui_presentation_style(UI_STYLE_HEADING);
			const char *sgr = ui_presentation_style(UI_STYLE_SELECTED);
			live_frame_append(ctx, &laid_out, bold, strlen(bold));
			live_frame_append(ctx, &laid_out, row, frame->sort_start);
			live_frame_append(ctx, &laid_out, sgr, strlen(sgr));
			live_frame_append(ctx, &laid_out, row + frame->sort_start, frame->sort_length);
			live_frame_append(ctx, &laid_out, "\033[0m", 4);
			live_frame_append(ctx, &laid_out, bold, strlen(bold));
			live_frame_append(ctx, &laid_out, row + frame->sort_start + frame->sort_length,
			    strlen(row) - frame->sort_start - frame->sort_length);
			live_frame_append(ctx, &laid_out, "\033[0m", 4);
			live_frame_append(ctx, &laid_out, "\n", 1);
		} else
			live_styled_row(ctx, &laid_out, row, rows == 0 ? UI_STYLE_SELECTED :
			    rows == 2 ? (strstr(row, "! capture loss") != NULL ? UI_STYLE_FAILURE : UI_STYLE_HEADING) :
			    ui_presentation_row_style(ctx->ui->page, row), colors);
		rows++;
		if (last) break;
	}
	while (rows++ < limit)
		live_frame_append(ctx, &laid_out, "\n", 1);
	const char *keys = ctx->ui->page == UI_PAGE_COUNTRY && ctx->ui->traffic_detail_view != 0 ? "  d Back [/] Country {/} Scroll" :
	    ctx->ui->page == UI_PAGE_COUNTRY && ctx->ui->country_view != 0 ? "  v Views [/] Rows d Detail" :
	    ctx->ui->page == UI_PAGE_COUNTRY ? "  v Views d Detail" :
	    ctx->ui->page == UI_PAGE_NETWORKS && ctx->ui->asn_detail_visible ? "  d Back [/] Row {/} Scroll n Names" :
	    ctx->ui->page == UI_PAGE_NETWORKS && ctx->ui->asn_view == 1 ? "  v Views [/] Rows d Detail" :
	    ctx->ui->page == UI_PAGE_NETWORKS && ctx->ui->asn_view != 0 ? "  v Views [/] ASN {/} Rows d Detail" :
	    ctx->ui->page == UI_PAGE_NETWORKS ? "  s/P/S/a/r Sort v Views n Names d Detail" :
	    ctx->ui->page == UI_PAGE_SOURCES && ctx->ui->source_detail_visible ? "  d Back [/] Source {/} Scroll" :
	    ctx->ui->page == UI_PAGE_SOURCES ? "  d Detail" :
	    ctx->ui->page == UI_PAGE_PROTOCOL && ctx->ui->ntp_detail_visible ? "  d Back [/] Scroll v Views" :
	    ctx->ui->page == UI_PAGE_PROTOCOL && ctx->ui->ntp_view != 0 ? "  v Views [/] Cols {/} Rows d Detail" :
	    ctx->ui->page == UI_PAGE_PROTOCOL ? "  v Views [/] Scroll d Detail" :
	    ctx->ui->page == UI_PAGE_POPULATION ? "  b Buckets p Poll m Model d Detail [/]" :
	    ctx->ui->page == UI_PAGE_HEALTH && ctx->ui->rates_view ? "  r Health [/] Scroll" :
	    ctx->ui->page == UI_PAGE_HEALTH ? "  r Rates d Technical [/] Scroll" : "";
	if (strlen(footer) + strlen(keys) <= (size_t)width)
		strlcat(footer, keys, sizeof(footer));
	if (ui_page_searchable(ctx->ui->page) && !ctx->ui->help_visible && strlen(footer) + 10 <= (size_t)width)
		strlcat(footer, "  / Search", sizeof(footer));
	if (ctx->ui->help_visible && strlen(footer) + 11 <= (size_t)width)
		strlcat(footer, "  Esc Close", sizeof(footer));
	if (strlen(footer) + 8 <= (size_t)width)
		strlcat(footer, "  C Mono", sizeof(footer));
	ui_format_layout(row, (size_t)width + 1, footer, (size_t)width, 0, 0);
	if (height > 1)
		live_styled_row(ctx, &laid_out, row, UI_STYLE_NONE, 0);
	free(row);
	free(frame->data);
	*frame = laid_out;
}

void
live_text(struct ui_render_context *ctx, const char *text)
{
	(void)ctx;
	live_frame_printf(ctx, "%.*s\n", ctx->view->environment.width > 0 ? ctx->view->environment.width : 80, text);
}

uint64_t
validation_total(struct ui_render_context *ctx, const struct validation_stats *stats)
{
	(void)ctx;
	uint64_t total = 0;
	for (int i = 0; i < VALIDATION_OUTCOMES; i++) total += stats->outcomes[i];
	return total;
}

int
ui_rows(struct ui_render_context *ctx, const struct live_frame *frame)
{
	(void)ctx;
	int rows = 0;
	for (size_t i = 0; i < frame->length; i++)
		if (frame->data[i] == '\n') rows++;
	return rows;
}

void
ui_pair(struct ui_render_context *ctx, const char *a, const char *value_a, const char *b, const char *value_b)
{
	(void)ctx;
	int width = ctx->view->environment.width > 0 ? ctx->view->environment.width : 80;
	if (b != NULL && strlen(a) + strlen(value_a) + strlen(b) + strlen(value_b) + 7 <= (size_t)width)
		live_frame_printf(ctx, "%s %s | %s %s\n", a, value_a, b, value_b);
	else {
		for (int i = 0; i < (b != NULL ? 2 : 1); i++) {
			const char *label = i == 0 ? a : b, *value = i == 0 ? value_a : value_b;
			if (strlen(label) + strlen(value) + 1 <= (size_t)width)
				live_frame_printf(ctx, "%s %s\n", label, value);
			else { live_text(ctx, label); live_frame_printf(ctx, "%s\n", value); }
		}
	}
}

void
ui_table_row(struct ui_render_context *ctx, char *line, size_t size, const char *const cells[],
    const int widths[], int columns, unsigned int numeric)
{
	(void)ctx;
	char field[512];
	int first = 1;
	line[0] = '\0';
	for (int i = 0; i < columns; i++) {
		if (widths[i] == 0) continue;
		ui_format_field(field, sizeof(field), cells[i], (size_t)widths[i],
		    (numeric & (1U << i)) != 0);
		strlcat(line, first ? "" : " ", size);
		strlcat(line, field, size);
		first = 0;
	}
}

int
ui_columns_width(struct ui_render_context *ctx, const int widths[], int count)
{
	(void)ctx;
	int total = -1;
	for (int i = 0; i < count; i++) if (widths[i] != 0) total += widths[i] + 1;
	return total < 0 ? 0 : total;
}

void
ui_window_at(struct ui_render_context *ctx, struct live_frame *parent, struct live_frame *body, size_t *position,
    const char *keys)
{
	(void)ctx;
	int height = ctx->view->environment.height > 0 ? ctx->view->environment.height : 24;
	int limit = height - 3 - ui_rows(ctx, parent);
	int count = ui_rows(ctx, body), shown = 0;
	size_t offset = *position;
	char *line = body->data, *end, first[32], last[32], all[32];
	ctx->frame = parent;
	if (body->failed) { parent->failed = 1; free(body->data); return; }
	if (limit < 0) limit = 0;
	if (offset > (size_t)(count > limit ? count - limit : 0))
		offset = (size_t)(count > limit ? count - limit : 0);
	*position = offset;
	for (size_t i = 0; i < offset && line != NULL; i++) {
		end = strchr(line, '\n'); line = end != NULL ? end + 1 : NULL;
	}
	while (shown < limit && line != NULL && *line != '\0') {
		end = strchr(line, '\n');
		if (end == NULL) break;
		*end = '\0'; live_frame_printf(ctx, "%s\n", line);
		line = end + 1; shown++;
	}
	ui_format_count(first, sizeof(first), shown ? offset + 1 : 0);
	ui_format_count(last, sizeof(last), offset + (size_t)shown);
	ui_format_count(all, sizeof(all), (uint64_t)count);
	live_frame_printf(ctx, "Rows %s-%s of %s%s\n", first, last, all,
	    count > limit ? keys : "");
	free(body->data);
}

void
ui_window(struct ui_render_context *ctx, struct live_frame *parent, struct live_frame *body)
{
	(void)ctx;
	ui_window_at(ctx, parent, body, &ctx->ui->traffic_detail_offset, "; [/] scroll");
}

void
ui_validation_rows(struct ui_render_context *ctx, const char *label, const struct validation_stats *stats)
{
	(void)ctx;
	uint64_t total = validation_total(ctx, stats);
	char cells[7][128], line[1024], pct[32];
	static const char *const headers[] = {"UDP123", "Data", "Ctrl", "Priv", "Invalid", "Trunc", "Invalid%"};
	const char *values[7];
	int widths[7];
	ui_format_count(cells[0], 128, total);
	for (int i = 0; i < VALIDATION_OUTCOMES; i++) ui_format_count(cells[i + 1], 128, stats->outcomes[i]);
	ui_format_percent(cells[6], 128, total ?
	    100.0 * (double)stats->outcomes[3] / (double)total : 0.0, total != 0);
	for (int i = 0; i < 7; i++) {
		values[i] = cells[i];
		widths[i] = (int)(strlen(headers[i]) > strlen(values[i]) ? strlen(headers[i]) : strlen(values[i]));
	}
	live_frame_printf(ctx, "%s\n", label);
	if (ui_columns_width(ctx, widths, 7) <= ctx->view->environment.width) {
		ui_table_row(ctx, line, sizeof(line), headers, widths, 7, 127); live_text(ctx, line);
		ui_table_row(ctx, line, sizeof(line), values, widths, 7, 127); live_text(ctx, line);
	} else {
		for (int i = 0; i < 6; i += 2) ui_pair(ctx, headers[i], values[i], headers[i + 1], values[i + 1]);
		strlcpy(pct, values[6], sizeof(pct)); ui_pair(ctx, "Invalid%", pct, NULL, NULL);
	}
}

/* Per-version detail for one country or network: packets, addresses and
 * packets per address for NTPv1 to NTPv4. */
void
ui_version_rows(struct ui_render_context *ctx, const char *label, const struct version_stats *stats, int ratio_available)
{
	(void)ctx;
	static const char *const headers[] = {"Version", "Packets", "Addresses", "Pkts/addr"};
	char cells[NTP_VERSION_MAX - 1][4][128], line[512];
	int widths[] = {7, 7, 9, 9};
	for (int v = 1; v < NTP_VERSION_MAX; v++) {
		snprintf(cells[v - 1][0], 128, "NTPv%d", v);
		ui_format_count(cells[v - 1][1], 128, stats->packets[v]);
		ui_format_count(cells[v - 1][2], 128, stats->sources[v]);
		ui_format_ratio(cells[v - 1][3], 128, stats->sources[v] ?
		    (double)stats->packets[v] / (double)stats->sources[v] : 0.0, ratio_available && stats->sources[v] != 0);
		for (int c = 1; c < 4; c++) if ((int)strlen(cells[v - 1][c]) > widths[c]) widths[c] = (int)strlen(cells[v - 1][c]);
	}
	if (label != NULL) live_text(ctx, label);
	if (ui_columns_width(ctx, widths, 4) <= ctx->view->environment.width) {
		ui_table_row(ctx, line, sizeof(line), headers, widths, 4, 14); live_text(ctx, line);
		for (int v = 1; v < NTP_VERSION_MAX; v++) {
			const char *values[] = {cells[v - 1][0], cells[v - 1][1], cells[v - 1][2], cells[v - 1][3]};
			ui_table_row(ctx, line, sizeof(line), values, widths, 4, 14); live_text(ctx, line);
		}
	} else {
		/* Keep complete fields, including UINT64_MAX, rather than clip a row. */
		for (int v = 1; v < NTP_VERSION_MAX; v++) {
			live_text(ctx, cells[v - 1][0]);
			ui_pair(ctx, headers[1], cells[v - 1][1], headers[2], cells[v - 1][2]);
			ui_pair(ctx, headers[3], cells[v - 1][3], NULL, NULL);
		}
	}
}

/* The country ranking rows, largest first, from per-slot totals and stats. */
int
ui_country_rows(const struct mem_country countries[NCOUNTRY], const struct obs_country stats[NCOUNTRY],
    uint64_t total, struct row rows[NCOUNTRY])
{
	int nrows = 0;
	for (int i = 0; i < NCOUNTRY; i++) {
		if (countries[i].total == 0)
			continue;
		memset(&rows[nrows], 0, sizeof(rows[nrows]));
		strlcpy(rows[nrows].country, countries[i].code, sizeof(rows[nrows].country));
		rows[nrows].count = countries[i].total;
		rows[nrows].sources = stats[i].sources;
		rows[nrows].requests_mode3 = stats[i].requests_mode3;
		rows[nrows].versions = stats[i].versions;
		rows[nrows].pct = total != 0 ? ((double)rows[nrows].count * 100.0) / (double)total : 0.0;
		nrows++;
	}
	qsort(rows, (size_t)nrows, sizeof(rows[0]), ui_row_compare_desc);
	return nrows;
}

void
ui_version_cells(struct ui_render_context *ctx, const struct version_stats *stats, uint64_t total,
    int sources_complete, char cells[UI_VERSION_CELLS][32])
{
	(void)ctx;
	double old = 0.0;
	for (int v = 1; v < NTP_VERSION_MAX; v++) {
		char *addresses = cells[v - 1], *ratio = cells[NTP_VERSION_MAX - 1 + v];
		/* "-" only when the version was never seen; a retained subset can
		 * hold packets from addresses it no longer counts. */
		if (stats->packets[v] == 0 && stats->sources[v] == 0) {
			strlcpy(addresses, "-", 32); strlcpy(ratio, "-", 32);
		} else {
			ui_format_count(addresses, 32, stats->sources[v]);
			ui_format_ratio(ratio, 32, stats->sources[v] != 0 ?
			    (double)stats->packets[v] / (double)stats->sources[v] : 0.0,
			    sources_complete && stats->sources[v] != 0);
		}
		if (v < NTP_VERSION_MAX - 1) old += (double)stats->packets[v];
	}
	ui_format_percent(cells[NTP_VERSION_MAX - 1], 32, total != 0 ? 100.0 * old / (double)total : 0.0, total != 0);
}

void
ui_version_table(struct ui_render_context *ctx, const struct ui_version_layout *layout, size_t count, size_t *offset)
{
	static const char *const version_headers[] = {"NTPv1", "NTPv2", "NTPv3", "NTPv4", "Old ver%",
	    "v1 Pkts/addr", "v2 Pkts/addr", "v3 Pkts/addr", "v4 Pkts/addr"};
	enum { MAX_COLUMNS = UI_VERSION_IDS + UI_VERSION_CELLS };
	char ids[UI_VERSION_IDS][128], cells[UI_VERSION_CELLS][32], line[1024], remaining[32];
	const char *headers[MAX_COLUMNS], *values[MAX_COLUMNS];
	const struct version_stats *stats;
	uint64_t total;
	int columns = layout->ids + UI_VERSION_CELLS, widths[MAX_COLUMNS], omitted = 0, shown, rows_left;
	int first_version = layout->ids, old = layout->ids + NTP_VERSION_MAX - 1;
	int width = ctx->view->environment.width > 0 ? ctx->view->environment.width : 80;
	int height = ctx->view->environment.height > 0 ? ctx->view->environment.height : 24;
	unsigned int numeric = layout->numeric_ids | (((1U << UI_VERSION_CELLS) - 1) << layout->ids);
	for (int c = 0; c < columns; c++) {
		headers[c] = c < layout->ids ? layout->headers[c] : version_headers[c - layout->ids];
		widths[c] = (int)strlen(headers[c]);
	}
	for (size_t r = 0; r < count; r++) {
		layout->identity(ctx, layout->data, r, ids, &stats, &total);
		ui_version_cells(ctx, stats, total, layout->sources_complete, cells);
		for (int c = 0; c < columns; c++) {
			int length = (int)strlen(c < layout->ids ? ids[c] : cells[c - layout->ids]);
			if (length > widths[c]) widths[c] = length;
		}
	}
	if (widths[layout->name] > 40) widths[layout->name] = 40;
	/* Packets per address is an extra for wide terminals: all four or none. */
	if (ui_columns_width(ctx, widths, columns) > width)
		for (int c = old + 1; c < columns; c++) widths[c] = 0;
	const int drop[] = {layout->optional, old, first_version, first_version + 1};
	for (size_t i = 0; i < sizeof(drop) / sizeof(drop[0]) && ui_columns_width(ctx, widths, columns) > width; i++) {
		if (drop[i] < 0) continue;
		widths[drop[i]] = 0; omitted = 1;
	}
	if (ui_columns_width(ctx, widths, columns) > width) {
		widths[layout->name] -= ui_columns_width(ctx, widths, columns) - width;
		if (widths[layout->name] < 2) widths[layout->name] = 2;
	}
	if (omitted) live_text(ctx, "Some columns omitted for width; d shows every version.");
	if (count != 0) *offset %= count;
	else *offset = 0;
	rows_left = height - 2 - ui_rows(ctx, ctx->frame) - 2;
	if (rows_left < 0) rows_left = 0;
	shown = count > *offset ? (int)(count - *offset) : 0;
	if (shown > rows_left) shown = rows_left;
	ctx->frame->focus_row = (size_t)ui_rows(ctx, ctx->frame) + 1;
	ctx->frame->focus_row_set = count != 0;
	ui_table_row(ctx, line, sizeof(line), headers, widths, columns, numeric);
	live_text(ctx, line);
	if (count == 0) live_text(ctx, layout->empty);
	for (int i = 0; i < shown; i++) {
		layout->identity(ctx, layout->data, *offset + (size_t)i, ids, &stats, &total);
		ui_version_cells(ctx, stats, total, layout->sources_complete, cells);
		for (int c = 0; c < columns; c++) values[c] = c < layout->ids ? ids[c] : cells[c - layout->ids];
		if (layout->fallback >= 0 && (int)strlen(ids[layout->name]) > widths[layout->name])
			values[layout->name] = ids[layout->fallback];
		ui_table_row(ctx, line, sizeof(line), values, widths, columns, numeric);
		live_text(ctx, line);
	}
	ui_format_count(remaining, sizeof(remaining), (uint64_t)count - (uint64_t)shown);
	ui_pair(ctx, layout->not_shown, remaining, NULL, NULL);
}

void
ui_table(struct ui_render_context *ctx, const char *const headers[], char cells[][8][64], int rows, int columns, unsigned int numeric)
{
	(void)ctx;
	int widths[8] = {0};
	char line[1024];
	for (int c = 0; c < columns; c++) {
		widths[c] = (int)strlen(headers[c]);
		for (int r = 0; r < rows; r++) if ((int)strlen(cells[r][c]) > widths[c]) widths[c] = (int)strlen(cells[r][c]);
	}
	if (ui_columns_width(ctx, widths, columns) <= ctx->view->environment.width) {
		ui_table_row(ctx, line, sizeof(line), headers, widths, columns, numeric); live_text(ctx, line);
		for (int r = 0; r < rows; r++) {
			const char *values[8]; for (int c = 0; c < columns; c++) values[c] = cells[r][c];
			ui_table_row(ctx, line, sizeof(line), values, widths, columns, numeric); live_text(ctx, line);
		}
	} else {
		for (int r = 0; r < rows; r++) {
			live_text(ctx, cells[r][0]);
			for (int c = 1; c < columns; c += 2)
				ui_pair(ctx, headers[c], cells[r][c], c + 1 < columns ? headers[c + 1] : NULL,
				    c + 1 < columns ? cells[r][c + 1] : NULL);
		}
	}
}

/* One status line for the / search on the Traffic and Networks pages. */
void
ui_search_status(struct ui_render_context *ctx, const char *summary)
{
	int page = ctx->ui->page;
	const char *text = ui_page_searchable(page) ? ctx->ui->search[page] : "";
	if (ctx->ui->search_editing == page)
		live_frame_printf(ctx, "Search: %s_   (type a word; Enter keeps it, Esc clears)\n", text);
	else if (text[0] != '\0')
		live_frame_printf(ctx, "Filter \"%s\": %s   (/ change, Esc clear)\n", text, summary);
}

/* A label/value pair of counts, optionally followed by a second pair. */
void
ui_count_pair(struct ui_render_context *ctx, const char *label, uint64_t value, const char *other, uint64_t second)
{
	char a[32], b[32];
	ui_format_count(a, sizeof(a), value);
	ui_format_count(b, sizeof(b), second);
	ui_pair(ctx, label, a, other, b);
}
