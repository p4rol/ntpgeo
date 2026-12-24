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

/* Rows a page with every table needs: see protocol_all_tables(). */
#define PROTOCOL_ALL_HEIGHT 49
/* The spare columns a panel takes, so that tables stay close together. */
#define PROTOCOL_PANEL_SPARE 20

static const char *const ntp_mode_labels[NTP_MODE_MAX] = {"reserved",
    "symmetric-active", "symmetric-passive", "client", "server", "broadcast",
    "control", "private"};

const char *
ui_protocol_mode_label(int mode)
{
	return mode >= 0 && mode < NTP_MODE_MAX ? ntp_mode_labels[mode] :
						  "reserved";
}

const char *
ui_protocol_stratum_label(int stratum)
{
	return stratum == 0 ? "unspecified/KoD" :
	    stratum == 1    ? "primary" :
	    stratum == 16   ? "unsynchronised" :
			      "secondary";
}

static void
protocol_measure(struct ui_render_context *ctx, struct protocol_table *table)
{
	int c;
	(void)ctx;
	for (c = 0; c < table->columns; c++) {
		int r;
		table->widths[c] = (int)strlen(table->headers[c]);
		for (r = 0; r < table->rows; r++)
			if ((int)strlen(table->cells[r][c]) > table->widths[c])
				table->widths[c] =
				    (int)strlen(table->cells[r][c]);
	}
}

void
protocol_tables(struct ui_render_context *ctx, const struct phase4_stats *stats,
    const uint64_t data[NTP_VERSION_MAX], uint64_t mode_total,
    uint64_t strata_total, struct protocol_table tables[3])
{
	int c;
	int v;
	int i;
	static const int mode_order[] = {3, 4, 1, 2, 5, 6, 7, 0};
	static const char *const version_headers[] = {"Version", "Seen",
	    "Packets", "Tracked", "Addresses", "Pkts/addr", "Share"};
	tables[0].title = "VERSION";
	tables[0].legend =
	    "Seen includes control/private; Share = part of counted packets";
	tables[0].columns = 7;
	tables[0].rows = NTP_VERSION_MAX - 1;
	for (c = 0; c < 7; c++)
		tables[0].headers[c] = version_headers[c];
	for (v = 1; v < NTP_VERSION_MAX; v++) {
		char (*cells)[64] = tables[0].cells[v - 1];
		snprintf(cells[0], 64, "v%d", v);
		ui_format_count(cells[1], 64, stats->header_versions[v]);
		ui_format_count(cells[2], 64, data[v]);
		ui_format_count(cells[3], 64,
		    stats->population.tracked_packets[v]);
		ui_format_count(cells[4], 64, stats->population.distinct[v]);
		/* Both of the last 24 hours. */
		ui_format_ratio(cells[5], 64,
		    stats->population.distinct[v] ?
			(double)stats->day[v] /
			    (double)stats->population.distinct[v] :
			0.0,
		    stats->population.distinct[v] != 0);
		ui_format_percent(cells[6], 64,
		    stats->data ?
			100.0 * (double)data[v] / (double)stats->data :
			0.0,
		    stats->data != 0);
	}
	tables[1].title = "MODE";
	tables[1].legend =
	    "Seen% = part of valid modes 1-7; mode 0 is reserved";
	tables[2].title = "STRATUM";
	tables[2].legend = "Share = part of counted packets with stratum 0-16";
	for (i = 1; i < 3; i++) {
		int row;
		tables[i].columns = 3;
		tables[i].rows = i == 1 ? NTP_MODE_MAX : 17;
		tables[i].headers[0] = i == 1 ? "Mode" : "Stratum";
		tables[i].headers[1] = i == 1 ? "Seen" : "Packets";
		tables[i].headers[2] = i == 1 ? "Seen%" : "Share";
		for (row = 0; row < tables[i].rows; row++) {
			int index = i == 1 ? mode_order[row] : row;
			uint64_t value = i == 1 ? stats->header_modes[index] :
						  stats->data_strata[index];
			uint64_t denominator =
			    i == 1 ? mode_total : strata_total;
			snprintf(tables[i].cells[row][0], 64, "%c%d %s",
			    i == 1 ? 'm' : 's', index,
			    i == 1 ? ntp_mode_labels[index] :
				     ui_protocol_stratum_label(index));
			ui_format_count(tables[i].cells[row][1], 64, value);
			ui_format_percent(tables[i].cells[row][2], 64,
			    denominator ?
				100.0 * (double)value / (double)denominator :
				0.0,
			    denominator != 0);
		}
	}
	for (i = 0; i < 3; i++)
		protocol_measure(ctx, &tables[i]);
}

static void
protocol_table_render(struct ui_render_context *ctx,
    const struct protocol_table *table, int width, int full)
{
	static const int version_drop[] = {5, 4, 3, 6};
	int widths[7], omitted = 0;
	char line[1024], text[128];
	memcpy(widths, table->widths, sizeof(widths));
	if (!full) {
		if (table->columns == 7) {
			size_t i;
			for (i = 0; i < sizeof(version_drop) /
				    sizeof(version_drop[0]) &&
			    ui_columns_width(ctx, widths, 7) > width;
			    i++) {
				widths[version_drop[i]] = 0;
				omitted = 1;
			}
		} else if (table->columns == 3 &&
		    ui_columns_width(ctx, widths, 3) > width) {
			widths[2] = 0;
			omitted = 1;
		}
	}
	ui_format_layout(text, sizeof(text), table->title, (size_t)width, 0, 0);
	live_frame_printf(ctx, "%s\n", text);
	ui_format_layout(text, sizeof(text), table->legend, (size_t)width, 0,
	    0);
	live_frame_printf(ctx, "%s\n", text);
	if (omitted) {
		ui_format_layout(text, sizeof(text),
		    "Columns omitted; d full detail", (size_t)width, 0, 0);
		live_frame_printf(ctx, "%s\n", text);
	}
	if (ui_columns_width(ctx, widths, table->columns) <= width) {
		int row;
		ui_table_row(ctx, line, sizeof(line), table->headers, widths,
		    table->columns, 126);
		live_frame_printf(ctx, "%s\n", line);
		for (row = 0; row < table->rows; row++) {
			int c;
			const char *cells[7];
			for (c = 0; c < table->columns; c++)
				cells[c] = table->cells[row][c];
			ui_table_row(ctx, line, sizeof(line), cells, widths,
			    table->columns, 126);
			live_frame_printf(ctx, "%s\n", line);
		}
	} else {
		int row;
		/*
		 * Full diagnostics fold fields instead of clipping exact
		 * numeric tails.
		 */
		for (row = 0; row < table->rows; row++) {
			int c;
			live_frame_printf(ctx, "%s\n", table->cells[row][0]);
			for (c = 1; c < table->columns; c += 2)
				ui_pair(ctx, table->headers[c],
				    table->cells[row][c],
				    c + 1 < table->columns ?
					table->headers[c + 1] :
					NULL,
				    c + 1 < table->columns ?
					table->cells[row][c + 1] :
					NULL);
		}
	}
}

static void
protocol_window(struct ui_render_context *ctx, struct live_frame *parent,
    struct live_frame *body)
{
	int height;
	size_t i;
	height = ctx->view->environment.height > 0 ?
	    ctx->view->environment.height :
	    24;
	int limit = height > 6 ? height - 6 : 0, count = ui_rows(ctx, body),
	    shown = 0;
	size_t offset = ctx->ui->ntp_row_offset;
	char *line = body->data, *end, first[32], last[32], all[32];
	ctx->frame = parent;
	parent->clipped += body->clipped;
	if (body->failed) {
		parent->failed = 1;
		free(body->data);
		return;
	}
	if (offset > (size_t)(count > limit ? count - limit : 0))
		offset = (size_t)(count > limit ? count - limit : 0);
	ctx->ui->ntp_row_offset = offset;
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
	live_frame_printf(ctx, "Protocol rows %s-%s of %s%s\n", first, last,
	    all, count > limit ? "; arrows scroll; d detail" : "");
	free(body->data);
}

static uint64_t
protocol_cross_value(const struct phase4_stats *stats, int view, int row,
    int col)
{
	return view == 1 ? stats->cross.version_mode[row][col] :
	    view == 2	 ? stats->cross.stratum_mode[row][col] :
			   stats->cross.stratum_version[row][col];
}

uint64_t
protocol_matrix_value(struct ui_render_context *ctx,
    const struct phase4_stats *stats, int row, int col)
{
	return protocol_cross_value(stats, ctx->ui->ntp_view, row, col);
}

/*
 * A combination table as a panel: VIEW as in ntp_view, without the rows and
 * columns data cannot reach (v0, m0, m6, m7); the v tables keep those.
 */
static void
protocol_cross_table(struct ui_render_context *ctx,
    const struct phase4_stats *stats, int view, struct protocol_table *table)
{
	static const char *const titles[] = {"VERSION x MODE",
	    "STRATUM x MODE", "STRATUM x VERSION"};
	static const char *const by_mode[] = {"m1", "m2", "m3", "m4", "m5"};
	static const char *const by_version[] = {"v1", "v2", "v3", "v4"};
	const char *const *headers = view == 3 ? by_version : by_mode;
	int first_row = view == 1 ? 1 : 0, c, r;

	table->title = titles[view - 1];
	table->legend = "DATA only";
	table->rows = view == 1 ? NTP_VERSION_MAX - 1 : 17;
	table->columns = view == 3 ? 5 : 6;
	table->headers[0] = view == 1 ? "Ver" : "Str";
	for (c = 1; c < table->columns; c++)
		table->headers[c] = headers[c - 1];
	for (r = 0; r < table->rows; r++) {
		snprintf(table->cells[r][0], 64, "%c%d", view == 1 ? 'v' : 's',
		    r + first_row);
		for (c = 1; c < table->columns; c++)
			ui_format_count(table->cells[r][c], 64,
			    protocol_cross_value(stats, view, r + first_row,
				c));
	}
	protocol_measure(ctx, table);
}

/* Each column's width: [0] is the row label, the rest its widest cell. */
static void
matrix_widths(struct ui_render_context *ctx, const struct phase4_stats *stats,
    int rows, int columns, int *widths)
{
	char field[64];
	int col, row;

	for (col = 0; col < columns; col++) {
		widths[col + 1] = 2;
		for (row = 0; row < rows; row++) {
			ui_format_count(field, sizeof(field),
			    protocol_matrix_value(ctx, stats, row, col));
			if ((int)strlen(field) > widths[col + 1])
				widths[col + 1] = (int)strlen(field);
		}
	}
}

/* The rows that fit from the scroll offset; CELLS points into FIELDS. */
static void
matrix_rows(struct ui_render_context *ctx, const struct phase4_stats *stats,
    int rows, int first, int end, char fields[9][64],
    const char *const *cells, const int *shown_widths)
{
	char line[1024];
	int col, row;
	int height = ctx->view->environment.height > 0 ?
	    ctx->view->environment.height :
	    24;
	int available = height - 2 - ui_rows(ctx, ctx->frame);
	int paged = rows > available;
	if (paged)
		/* Reserve an omission/range indicator before footer. */
		available--;
	if (available < 0)
		available = 0;
	int last_start = rows > available ? rows - available : 0;
	if (ctx->ui->ntp_row_offset > (size_t)last_start)
		ctx->ui->ntp_row_offset = (size_t)last_start;
	int row_first = (int)ctx->ui->ntp_row_offset;
	int row_end =
	    row_first + available < rows ? row_first + available : rows;
	for (row = row_first; row < row_end; row++) {
		snprintf(fields[0], 64, "%c%d",
		    ctx->ui->ntp_view == 1 ? 'v' : 's', row);
		for (col = first; col < end; col++)
			ui_format_count(fields[col - first + 1], 64,
			    protocol_matrix_value(ctx, stats, row, col));
		ui_table_row(ctx, line, sizeof(line), cells, shown_widths,
		    end - first + 1, 510);
		live_text(ctx, line);
	}
	if (paged)
		live_frame_printf(ctx, "Rows %c%d-%c%d/%d; arrows scroll\n",
		    ctx->ui->ntp_view == 1 ? 'v' : 's', row_first,
		    ctx->ui->ntp_view == 1 ? 'v' : 's',
		    row_end > row_first ? row_end - 1 : row_first, rows);
}

static void
protocol_matrix(struct ui_render_context *ctx, const struct phase4_stats *stats)
{
	int col;
	int rows;
	rows = ctx->ui->ntp_view == 1 ? NTP_VERSION_MAX : 17;
	int columns = ctx->ui->ntp_view == 3 ? NTP_VERSION_MAX : NTP_MODE_MAX;
	int width = ctx->view->environment.width > 0 ?
	    ctx->view->environment.width :
	    80,
	    widths[9] = {3};
	char fields[9][64], line[1024], title[128];
	const char *cells[9];
	matrix_widths(ctx, stats, rows, columns, widths);
	ctx->ui->ntp_col_offset %= (size_t)columns;
	int first = (int)ctx->ui->ntp_col_offset, end = first, used = 3;
	while (end < columns && used + widths[end + 1] + 1 <= width) {
		used += widths[end + 1] + 1;
		end++;
	}
	if (end == first) {
		live_text(ctx,
		    "Exact matrix cell does not fit; use a wider terminal.");
		return;
	}
	snprintf(title, sizeof(title), "DATA only: %s x %s",
	    ctx->ui->ntp_view == 1 ? "version" : "stratum",
	    ctx->ui->ntp_view == 3 ? "version" : "mode");
	live_page_begin(ctx, title);
	live_frame_printf(ctx, "DATA only; %c%d-%c%d; [/] columns\n",
	    ctx->ui->ntp_view == 3 ? 'v' : 'm', first,
	    ctx->ui->ntp_view == 3 ? 'v' : 'm', end - 1);
	int shown_widths[9] = {3};
	strlcpy(fields[0], ctx->ui->ntp_view == 1 ? "Ver" : "Str", 64);
	cells[0] = fields[0];
	for (col = first; col < end; col++) {
		int slot = col - first + 1;
		shown_widths[slot] = widths[col + 1];
		snprintf(fields[slot], 64, "%c%d",
		    ctx->ui->ntp_view == 3 ? 'v' : 'm', col);
		cells[slot] = fields[slot];
	}
	ui_table_row(ctx, line, sizeof(line), cells, shown_widths,
	    end - first + 1, 510);
	live_text(ctx, line);
	matrix_rows(ctx, stats, rows, first, end, fields, cells, shown_widths);
}

/*
 * Control and private packets from Spamhaus DROP netblocks (hijacked and
 * criminal networks), where abuse shows; with the address kinds loaded.
 */
static void
protocol_drop(struct ui_render_context *ctx, const struct phase4_stats *stats)
{
	const struct analysis_result *snapshot = ctx->view->analysis;
	char value[48], second[32], share[32];
	uint64_t nondata = stats->control + stats->private;
	int drop = cloud_table_find_kind(ctx->ui->clouds, "drop");

	if (drop == CLOUD_NONE || snapshot == NULL ||
	    ctx->ui->clouds->providers[drop] == 0 ||
	    snapshot->cloud_nondata == NULL ||
	    (size_t)drop >= snapshot->cloud_kinds)
		return;
	ui_format_count(value, sizeof(value), snapshot->cloud_nondata[drop]);
	ui_format_percent(share, sizeof(share),
	    nondata ? 100.0 * (double)snapshot->cloud_nondata[drop] /
		    (double)nondata :
		      0.0,
	    nondata != 0);
	strlcat(value, " (", sizeof(value));
	strlcat(value, share, sizeof(value));
	strlcat(value, ")", sizeof(value));
	ui_format_count(second, sizeof(second), snapshot->clouds[drop].packets);
	ui_pair(ctx, "DROP control+private", value, "DROP data", second);
}

/* The counts above the tables. */
static void
protocol_counts(struct ui_render_context *ctx,
    const struct phase4_stats *stats, int sources_complete)
{
	char value[32], second[32];
	uint64_t valid = stats->data + stats->control + stats->private;

	if (!sources_complete)
		live_text(ctx,
		    "N/A: address tracking incomplete; address counts by "
		    "version describe the addresses kept.");
	ui_format_count(value, sizeof(value), stats->seen);
	ui_format_count(second, sizeof(second), stats->recognized);
	ui_pair(ctx, "CAPTURE callbacks", value, "UDP 123 recognised", second);
	ui_format_count(value, sizeof(value), valid);
	ui_format_count(second, sizeof(second), stats->mode3);
	ui_pair(ctx, "STRUCTURAL valid", value, "Requests", second);
	ui_format_count(value, sizeof(value), stats->invalid);
	ui_format_count(second, sizeof(second), stats->truncated);
	ui_pair(ctx, "INVALID", value, "TRUNCATED", second);
	protocol_drop(ctx, stats);
	ui_format_count(value, sizeof(value), stats->accounted);
	ui_format_count(second, sizeof(second), stats->data);
	ui_pair(ctx, "PACKETS counted", value, "PACKETS admitted", second);
}

/* Three tables side by side, each in its panel's width. */
static void
protocol_panel_row(struct ui_render_context *ctx, struct live_frame *body,
    const struct protocol_table *const tables[3], const int *panel_widths)
{
	struct live_frame panels[3] = {{0}};
	char line[1024], field[512];
	int i;

	for (i = 0; i < 3; i++) {
		ctx->frame = &panels[i];
		protocol_table_render(ctx, tables[i], panel_widths[i], 0);
		if (panels[i].failed)
			body->failed = 1;
	}
	ctx->frame = body;
	char *cursor[3] = {panels[0].data, panels[1].data, panels[2].data};
	while ((cursor[0] != NULL && *cursor[0] != '\0') ||
	    (cursor[1] != NULL && *cursor[1] != '\0') ||
	    (cursor[2] != NULL && *cursor[2] != '\0')) {
		line[0] = '\0';
		for (i = 0; i < 3; i++) {
			char *end = cursor[i] != NULL ?
			    strchr(cursor[i], '\n') :
			    NULL;
			if (end != NULL)
				*end = '\0';
			ui_format_field(field, sizeof(field),
			    cursor[i] != NULL ? cursor[i] : "",
			    (size_t)panel_widths[i], 0);
			strlcat(line, i ? " | " : "", sizeof(line));
			strlcat(line, field, sizeof(line));
			cursor[i] = end != NULL ? end + 1 : NULL;
		}
		live_frame_printf(ctx, "%s\n", line);
	}
	for (i = 0; i < 3; i++) {
		ctx->frame->clipped += panels[i].clipped;
		free(panels[i].data);
	}
}

/* The three summary tables side by side, the spare width shared out. */
static void
protocol_panels(struct ui_render_context *ctx, struct live_frame *body,
    const struct protocol_table *tables, const int *minimum, int width)
{
	const struct protocol_table *const row[3] = {&tables[0], &tables[1],
	    &tables[2]};
	int panel_widths[3], extra;

	extra = width - minimum[0] - minimum[1] - minimum[2] - 6;
	panel_widths[0] = minimum[0] + extra * 42 / 100;
	panel_widths[1] = minimum[1] + (extra - extra * 42 / 100) / 2;
	panel_widths[2] = width - 6 - panel_widths[0] - panel_widths[1];
	protocol_panel_row(ctx, body, row, panel_widths);
}

/* The columns TABLE needs to show its title, legend and every column whole. */
static int
protocol_table_need(struct ui_render_context *ctx,
    const struct protocol_table *table)
{
	int need = ui_columns_width(ctx, table->widths, table->columns);

	if ((int)strlen(table->title) > need)
		need = (int)strlen(table->title);
	if ((int)strlen(table->legend) > need)
		need = (int)strlen(table->legend);
	return need;
}

/* The panels' widths, or 0 when the three tables do not all fit whole. */
static int
protocol_row_widths(struct ui_render_context *ctx,
    const struct protocol_table *const tables[3], int width, int *panel_widths)
{
	int extra = width - 6, i, share;

	for (i = 0; i < 3; i++) {
		panel_widths[i] = protocol_table_need(ctx, tables[i]);
		extra -= panel_widths[i];
	}
	if (extra < 0)
		return 0;
	share = extra / 3 < PROTOCOL_PANEL_SPARE ? extra / 3 :
						   PROTOCOL_PANEL_SPARE;
	for (i = 0; i < 3; i++)
		panel_widths[i] += share;
	return 1;
}

/*
 * Every table at once: versions and modes above, stratum below, so that one
 * stratum reads straight across. Only when each fits whole, so that this
 * never hides a column the smaller layouts show, and in a height that holds
 * the longest page: the note, 5 counts, 11 and 20 table rows, 3 notes and 3
 * blanks, in the 6 rows short of the terminal the page has. Returns 1 if drawn.
 */
static int
protocol_all_tables(struct ui_render_context *ctx, struct live_frame *body,
    const struct phase4_stats *stats, const struct protocol_table *tables,
    int width, int height)
{
	struct protocol_table cross[3] = {{0}};
	const struct protocol_table *const top[3] = {&tables[0], &tables[1],
	    &cross[0]};
	const struct protocol_table *const bottom[3] = {&tables[2], &cross[1],
	    &cross[2]};
	int top_widths[3], bottom_widths[3], view;

	if (ctx->ui->ntp_detail_visible || height < PROTOCOL_ALL_HEIGHT)
		return 0;
	for (view = 1; view <= 3; view++)
		protocol_cross_table(ctx, stats, view, &cross[view - 1]);
	if (!protocol_row_widths(ctx, top, width, top_widths) ||
	    !protocol_row_widths(ctx, bottom, width, bottom_widths))
		return 0;
	protocol_panel_row(ctx, body, top, top_widths);
	live_text(ctx, "");
	protocol_panel_row(ctx, body, bottom, bottom_widths);
	return 1;
}

/* d: outcomes, the version population and attribution. */
static void
protocol_detail(struct ui_render_context *ctx,
    const struct phase4_stats *stats)
{
	static const char *const labels[] = {"Country known", "No country",
	    "Network known", "No network"};
	const struct validation_stats *const rows[] =
	    {&stats->attributed[ATTR_COUNTRY],
		&stats->unattributable[ATTR_COUNTRY],
		&stats->attributed[ATTR_ASN],
		&stats->unattributable[ATTR_ASN]};
	char value[32], second[32], third[32], line[1024];
	int v;

	live_text(ctx, "");
	live_text(ctx, "EXCLUSIVE OUTCOMES / ACCOUNTING");
	ui_format_count(value, sizeof(value), stats->control);
	ui_format_count(second, sizeof(second), stats->private);
	ui_pair(ctx, "CONTROL headers", value, "PRIVATE headers", second);
	ui_format_count(value, sizeof(value), stats->ipv4);
	ui_format_count(second, sizeof(second), stats->ipv6);
	ui_pair(ctx, "Accounted IPv4", value, "IPv6", second);
	live_text(ctx,
	    "Invalid is an exclusive outcome; diagnostic reasons can "
	    "overlap.");
	live_text(ctx,
	    "Reason counters are not in this protocol snapshot; see "
	    "Page 6. No sums.");
	live_text(ctx, "");
	live_text(ctx,
	    "VERSION POPULATION (addresses in the last 24 hours, not devices)");
	for (v = 1; v < NTP_VERSION_MAX; v++) {
		snprintf(line, sizeof(line), "Only NTPv%d addresses", v);
		ui_format_count(value, sizeof(value),
		    stats->population.only[v]);
		ui_pair(ctx, line, value, NULL, NULL);
	}
	ui_format_count(third, sizeof(third), stats->population.mixed);
	ui_pair(ctx, "Addresses using several versions", third, NULL, NULL);
	live_text(ctx, "");
	live_text(ctx,
	    "ATTRIBUTION (UDP 123 packets by outcome; not another "
	    "packet total)");
	ui_validation_summary(ctx, labels, rows, 4);
}

static void
render_page3(struct ui_render_context *ctx, const struct phase4_stats *stats,
    uint64_t asof_ns, uint64_t start_ns, const uint64_t data[NTP_VERSION_MAX],
    uint64_t mode_total, uint64_t strata_total, int sources_complete)
{
	int i;
	struct live_frame *parent = ctx->frame, body = {0};
	struct protocol_table tables[3] = {{0}};
	int width = ctx->view->environment.width > 0 ?
	    ctx->view->environment.width :
	    80,
	    height = ctx->view->environment.height > 0 ?
	    ctx->view->environment.height :
	    24;
	(void)asof_ns;
	(void)start_ns;
	if (stats == NULL) {
		live_page_begin(ctx, "Protocol overview");
		live_text(ctx, "N/A: immutable protocol snapshot unavailable");
		return;
	}
	if (ctx->ui->ntp_view != 0 && !ctx->ui->ntp_detail_visible) {
		protocol_matrix(ctx, stats);
		return;
	}
	live_page_begin(ctx,
	    ctx->ui->ntp_detail_visible ? "Protocol detail" :
					  "Protocol overview");
	ctx->frame = &body;
	protocol_counts(ctx, stats, sources_complete);
	protocol_tables(ctx, stats, data, mode_total, strata_total, tables);
	int minimum[3];
	minimum[0] =
	    tables[0].widths[0] + tables[0].widths[1] + tables[0].widths[2] + 2;
	for (i = 1; i < 3; i++)
		minimum[i] = tables[i].widths[0] + tables[i].widths[1] + 1;
	int wide = !ctx->ui->ntp_detail_visible && width >= 160 &&
	    height >= 45 && minimum[0] + minimum[1] + minimum[2] + 6 <= width;
	live_text(ctx, "");
	int all = protocol_all_tables(ctx, &body, stats, tables, width, height);
	if (!all && wide)
		protocol_panels(ctx, &body, tables, minimum, width);
	else if (!all) {
		for (i = 0; i < 3; i++) {
			protocol_table_render(ctx, &tables[i], width,
			    ctx->ui->ntp_detail_visible);
			if (i < 2)
				live_text(ctx, "");
		}
	}
	live_text(ctx, "");
	live_text(ctx,
	    "s0: unspecified client / possible server KoD, not itself an "
	    "error.");
	live_text(ctx,
	    "s1: primary context; s16: unsynchronised. Modes 6/7 have no data "
	    "stratum.");
	live_text(ctx,
	    "Pkts/addr = packets / addresses using that version, both of the "
	    "last 24 hours; an address can use several.");
	if (ctx->ui->ntp_detail_visible)
		protocol_detail(ctx, stats);
	protocol_window(ctx, parent, &body);
}

void
render_live_ntp_page(struct ui_render_context *ctx,
    const struct phase4_stats *stats, uint64_t asof_ns, uint64_t start_ns,
    int sources_complete)
{
	uint64_t data[NTP_VERSION_MAX] = {0};
	uint64_t mode_total = 0, strata_total = 0;
	if (stats != NULL) {
		int v;
		int m;
		int s;
		for (v = 1; v < NTP_VERSION_MAX; v++)
			for (m = 1; m <= 5; m++)
				data[v] += stats->cross.version_mode[v][m];
		for (m = 1; m < NTP_MODE_MAX; m++)
			mode_total += stats->header_modes[m];
		for (s = 0; s < 17; s++)
			strata_total += stats->data_strata[s];
	}
	render_page3(ctx, stats, asof_ns, start_ns, data, mode_total,
	    strata_total, sources_complete);
}

int
ui_page_protocol_render(struct ui_render_context *ctx)
{
	render_live_ntp_page(ctx, ctx->view->phase4, ctx->view->asof_ns,
	    ctx->view->start_ns, ctx->view->sources_complete);
	return ctx->frame->failed ? -1 : 0;
}
