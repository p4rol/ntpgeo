#ifndef UI_PAGE3_H
#define UI_PAGE3_H

/* Bounded display projections of the immutable protocol counters, not new
 * statistics. Three tables have at most 17 rows and seven fields each.
 */
struct page3_table {
	const char *title, *legend;
	const char *headers[7];
	char cells[17][7][64];
	int widths[7], rows, columns;
};

static void
page3_measure(struct page3_table *table)
{
	for (int c = 0; c < table->columns; c++) {
		table->widths[c] = (int)strlen(table->headers[c]);
		for (int r = 0; r < table->rows; r++)
			if ((int)strlen(table->cells[r][c]) > table->widths[c])
				table->widths[c] = (int)strlen(table->cells[r][c]);
	}
}

static void
page3_tables(const struct phase4_stats *stats, const uint64_t data[NTP_VERSION_MAX],
    uint64_t mode_total, uint64_t strata_total, struct page3_table tables[3])
{
	static const int mode_order[] = {3, 4, 1, 2, 5, 6, 7, 0};
	static const char *const version_headers[] = {"V", "Hdr", "Data", "Tracked", "Src", "Pkt/src", "Data%"};
	tables[0].title = "VERSION";
	tables[0].legend = "Hdr includes ctl/private; Data% / admitted data";
	tables[0].columns = 7; tables[0].rows = NTP_VERSION_MAX - 1;
	for (int c = 0; c < 7; c++) tables[0].headers[c] = version_headers[c];
	for (int v = 1; v < NTP_VERSION_MAX; v++) {
		char (*cells)[64] = tables[0].cells[v - 1];
		snprintf(cells[0], 64, "v%d", v);
		ui_format_count(cells[1], 64, stats->header_versions[v]);
		ui_format_count(cells[2], 64, data[v]);
		ui_format_count(cells[3], 64, stats->population.tracked_packets[v]);
		ui_format_count(cells[4], 64, stats->population.distinct[v]);
		ui_format_ratio(cells[5], 64, stats->population.distinct[v] ?
		    (double)stats->population.tracked_packets[v] / (double)stats->population.distinct[v] : 0.0,
		    stats->population.distinct[v] != 0);
		ui_format_percent(cells[6], 64, stats->data ? 100.0 * (double)data[v] / (double)stats->data : 0.0,
		    stats->data != 0);
	}
	tables[1].title = "MODE"; tables[1].legend = "Hdr% / valid m1..7; m0 reserved";
	tables[2].title = "STRATUM"; tables[2].legend = "Data% / data strata s0..16";
	for (int i = 1; i < 3; i++) {
		tables[i].columns = 3; tables[i].rows = i == 1 ? NTP_MODE_MAX : 17;
		tables[i].headers[0] = i == 1 ? "Mode" : "Stratum";
		tables[i].headers[1] = i == 1 ? "Hdr" : "Data";
		tables[i].headers[2] = i == 1 ? "Hdr%" : "Data%";
		for (int row = 0; row < tables[i].rows; row++) {
			int index = i == 1 ? mode_order[row] : row;
			uint64_t value = i == 1 ? stats->header_modes[index] : stats->data_strata[index];
			uint64_t denominator = i == 1 ? mode_total : strata_total;
			snprintf(tables[i].cells[row][0], 64, "%c%d %s", i == 1 ? 'm' : 's', index,
			    i == 1 ? ntp_mode_labels[index] : ntp_stratum_label(index));
			ui_format_count(tables[i].cells[row][1], 64, value);
			ui_format_percent(tables[i].cells[row][2], 64,
			    denominator ? 100.0 * (double)value / (double)denominator : 0.0, denominator != 0);
		}
	}
	for (int i = 0; i < 3; i++) page3_measure(&tables[i]);
}

static void
page3_table_render(const struct page3_table *table, int width, int full)
{
	static const int version_drop[] = {5, 4, 3, 6};
	int widths[7], omitted = 0;
	char line[1024], text[128];
	memcpy(widths, table->widths, sizeof(widths));
	if (!full) {
		if (table->columns == 7) {
			for (size_t i = 0; i < sizeof(version_drop) / sizeof(version_drop[0]) && page1_columns_width(widths, 7) > width; i++) {
				widths[version_drop[i]] = 0; omitted = 1;
			}
		} else if (page1_columns_width(widths, 3) > width) { widths[2] = 0; omitted = 1; }
	}
	ui_format_layout(text, sizeof(text), table->title, (size_t)width, 0, 0); live_frame_printf("%s\n", text);
	ui_format_layout(text, sizeof(text), table->legend, (size_t)width, 0, 0); live_frame_printf("%s\n", text);
	if (omitted) {
		ui_format_layout(text, sizeof(text), "Columns omitted; d full detail", (size_t)width, 0, 0);
		live_frame_printf("%s\n", text);
	}
	if (page1_columns_width(widths, table->columns) <= width) {
		page1_table_row(line, sizeof(line), table->headers, widths, table->columns, 126);
		live_frame_printf("%s\n", line);
		for (int row = 0; row < table->rows; row++) {
			const char *cells[7];
			for (int c = 0; c < table->columns; c++) cells[c] = table->cells[row][c];
			page1_table_row(line, sizeof(line), cells, widths, table->columns, 126);
			live_frame_printf("%s\n", line);
		}
	} else {
		/* Full diagnostics fold fields instead of clipping exact numeric tails. */
		for (int row = 0; row < table->rows; row++) {
			live_frame_printf("%s\n", table->cells[row][0]);
			for (int c = 1; c < table->columns; c += 2)
				page1_pair(table->headers[c], table->cells[row][c],
				    c + 1 < table->columns ? table->headers[c + 1] : NULL,
				    c + 1 < table->columns ? table->cells[row][c + 1] : NULL);
		}
	}
}

static void
page3_window(struct live_frame *parent, struct live_frame *body)
{
	int height = terminal_height > 0 ? terminal_height : 24;
	int limit = height > 6 ? height - 6 : 0, count = page1_rows(body), shown = 0;
	size_t offset = ntp_row_offset;
	char *line = body->data, *end, first[32], last[32], all[32];
	active_live_frame = parent;
	if (body->failed) { parent->failed = 1; free(body->data); return; }
	if (offset > (size_t)(count > limit ? count - limit : 0)) offset = (size_t)(count > limit ? count - limit : 0);
	ntp_row_offset = offset;
	for (size_t i = 0; i < offset && line != NULL; i++) { end = strchr(line, '\n'); line = end != NULL ? end + 1 : NULL; }
	while (shown < limit && line != NULL && *line != '\0') {
		end = strchr(line, '\n'); if (end == NULL) break;
		*end = '\0'; live_frame_printf("%s\n", line); line = end + 1; shown++;
	}
	ui_format_count(first, sizeof(first), shown ? offset + 1 : 0);
	ui_format_count(last, sizeof(last), offset + (size_t)shown);
	ui_format_count(all, sizeof(all), (uint64_t)count);
	live_frame_printf("Protocol rows %s-%s of %s%s\n", first, last, all, count > limit ? "; [/] scroll; d detail" : "");
	free(body->data);
}

static uint64_t
page3_matrix_value(const struct phase4_stats *stats, int row, int col)
{
	return ntp_view == 1 ? stats->cross.version_mode[row][col] :
	    ntp_view == 2 ? stats->cross.stratum_mode[row][col] : stats->cross.stratum_version[row][col];
}

static void
page3_matrix(const struct phase4_stats *stats, const char *asof)
{
	int rows = ntp_view == 1 ? NTP_VERSION_MAX : 17;
	int columns = ntp_view == 3 ? NTP_VERSION_MAX : NTP_MODE_MAX;
	int width = terminal_width > 0 ? terminal_width : 80, widths[9] = {3};
	char fields[9][64], line[1024], title[128];
	const char *cells[9];
	for (int col = 0; col < columns; col++) {
		widths[col + 1] = 2;
		for (int row = 0; row < rows; row++) {
			ui_format_count(fields[0], 64, page3_matrix_value(stats, row, col));
			if ((int)strlen(fields[0]) > widths[col + 1]) widths[col + 1] = (int)strlen(fields[0]);
		}
	}
	ntp_col_offset %= (size_t)columns;
	int first = (int)ntp_col_offset, end = first, used = 3;
	while (end < columns && used + widths[end + 1] + 1 <= width) { used += widths[end + 1] + 1; end++; }
	if (end == first) { live_text("Exact matrix cell does not fit; use a wider terminal."); return; }
	snprintf(title, sizeof(title), "DATA only: %s x %s", ntp_view == 1 ? "version" : "stratum", ntp_view == 3 ? "version" : "mode");
	live_page_begin(title);
	live_frame_printf("As-of + %s | DATA only; %c%d-%c%d; [/] columns\n", asof,
	    ntp_view == 3 ? 'v' : 'm', first, ntp_view == 3 ? 'v' : 'm', end - 1);
	int shown_widths[9] = {3};
	strlcpy(fields[0], ntp_view == 1 ? "Ver" : "Str", 64); cells[0] = fields[0];
	for (int col = first; col < end; col++) {
		int slot = col - first + 1;
		shown_widths[slot] = widths[col + 1];
		snprintf(fields[slot], 64, "%c%d", ntp_view == 3 ? 'v' : 'm', col); cells[slot] = fields[slot];
	}
	page1_table_row(line, sizeof(line), cells, shown_widths, end - first + 1, 510); live_text(line);
	int height = terminal_height > 0 ? terminal_height : 24;
	int available = height - 2 - page1_rows(active_live_frame);
	int paged = rows > available;
	if (paged) available--; /* Reserve an omission/range indicator before footer. */
	if (available < 0) available = 0;
	int last_start = rows > available ? rows - available : 0;
	if (ntp_row_offset > (size_t)last_start) ntp_row_offset = (size_t)last_start;
	int row_first = (int)ntp_row_offset;
	int row_end = row_first + available < rows ? row_first + available : rows;
	for (int row = row_first; row < row_end; row++) {
		snprintf(fields[0], 64, "%c%d", ntp_view == 1 ? 'v' : 's', row);
		for (int col = first; col < end; col++) ui_format_count(fields[col - first + 1], 64, page3_matrix_value(stats, row, col));
		page1_table_row(line, sizeof(line), cells, shown_widths, end - first + 1, 510); live_text(line);
	}
	if (paged)
		live_frame_printf("Rows %c%d-%c%d/%d; {/} rows\n", ntp_view == 1 ? 'v' : 's', row_first,
		    ntp_view == 1 ? 'v' : 's', row_end > row_first ? row_end - 1 : row_first, rows);
}

static void
render_page3(const struct phase4_stats *stats, uint64_t asof_ns, uint64_t start_ns,
    const uint64_t data[NTP_VERSION_MAX], uint64_t mode_total, uint64_t strata_total)
{
	struct live_frame *parent = active_live_frame, body = {0}, panels[3] = {{0}};
	struct page3_table tables[3] = {{0}};
	char asof[64], value[32], second[32], third[32], line[1024], field[512];
	int width = terminal_width > 0 ? terminal_width : 80, height = terminal_height > 0 ? terminal_height : 24;
	ui_format_duration(asof, sizeof(asof), start_ns && asof_ns >= start_ns ?
	    (double)(asof_ns - start_ns) / 1000000000.0 : 0.0, UI_TIME_S, start_ns != 0 && asof_ns >= start_ns);
	if (stats == NULL) { live_page_begin("NTP PROTOCOL OVERVIEW"); live_text("N/A: immutable protocol snapshot unavailable"); return; }
	if (ntp_view != 0 && !ntp_detail_visible) { page3_matrix(stats, asof); return; }
	live_page_begin(ntp_detail_visible ? "NTP PROTOCOL DIAGNOSTICS" : "NTP PROTOCOL OVERVIEW");
	active_live_frame = &body;
	page1_pair("As-of +", asof, NULL, NULL);
	ui_format_count(value, sizeof(value), stats->seen); ui_format_count(second, sizeof(second), stats->recognized);
	page1_pair("CAPTURE callbacks", value, "UDP123 recognized", second);
	uint64_t valid = stats->data + stats->control + stats->private;
	ui_format_count(value, sizeof(value), valid); ui_format_count(second, sizeof(second), stats->mode3);
	page1_pair("STRUCTURAL valid", value, "MODE3 requests", second);
	ui_format_count(value, sizeof(value), stats->invalid); ui_format_count(second, sizeof(second), stats->truncated);
	page1_pair("INVALID", value, "TRUNCATED", second);
	ui_format_count(value, sizeof(value), stats->accounted); ui_format_count(second, sizeof(second), stats->data);
	page1_pair("DATA accounted", value, "DATA admitted", second);
	page3_tables(stats, data, mode_total, strata_total, tables);
	int panel_widths[3], minimum[3], extra;
	minimum[0] = tables[0].widths[0] + tables[0].widths[1] + tables[0].widths[2] + 2;
	for (int i = 1; i < 3; i++) minimum[i] = tables[i].widths[0] + tables[i].widths[1] + 1;
	int wide = !ntp_detail_visible && width >= 160 && height >= 45 &&
	    minimum[0] + minimum[1] + minimum[2] + 6 <= width;
	live_text("");
	if (wide) {
		extra = width - minimum[0] - minimum[1] - minimum[2] - 6;
		panel_widths[0] = minimum[0] + extra * 42 / 100;
		panel_widths[1] = minimum[1] + (extra - extra * 42 / 100) / 2;
		panel_widths[2] = width - 6 - panel_widths[0] - panel_widths[1];
		for (int i = 0; i < 3; i++) {
			active_live_frame = &panels[i]; page3_table_render(&tables[i], panel_widths[i], 0);
			if (panels[i].failed) body.failed = 1;
		}
		active_live_frame = &body;
		char *cursor[3] = {panels[0].data, panels[1].data, panels[2].data};
		while ((cursor[0] != NULL && *cursor[0] != '\0') || (cursor[1] != NULL && *cursor[1] != '\0') || (cursor[2] != NULL && *cursor[2] != '\0')) {
			line[0] = '\0';
			for (int i = 0; i < 3; i++) {
				char *end = cursor[i] != NULL ? strchr(cursor[i], '\n') : NULL;
				if (end != NULL) *end = '\0';
				ui_format_field(field, sizeof(field), cursor[i] != NULL ? cursor[i] : "", (size_t)panel_widths[i], 0);
				strlcat(line, i ? " | " : "", sizeof(line)); strlcat(line, field, sizeof(line));
				cursor[i] = end != NULL ? end + 1 : NULL;
			}
			live_frame_printf("%s\n", line);
		}
		for (int i = 0; i < 3; i++) free(panels[i].data);
	} else {
		for (int i = 0; i < 3; i++) {
			page3_table_render(&tables[i], width, ntp_detail_visible);
			if (i < 2) live_text("");
		}
	}
	live_text("");
	live_text("s0: unspecified client / possible server KoD, not itself an error.");
	live_text("s1: primary context; s16: unsynchronized. Modes 6/7 have no data stratum.");
	live_text("Pkt/src = tracked data / version sources; source/version masks overlap.");
	if (ntp_detail_visible) {
		live_text(""); live_text("EXCLUSIVE OUTCOMES / ACCOUNTING");
		ui_format_count(value, sizeof(value), stats->control); ui_format_count(second, sizeof(second), stats->private);
		page1_pair("CONTROL headers", value, "PRIVATE headers", second);
		ui_format_count(value, sizeof(value), stats->ipv4); ui_format_count(second, sizeof(second), stats->ipv6);
		page1_pair("Accounted IPv4", value, "IPv6", second);
		live_text("Invalid is an exclusive outcome; diagnostic reasons can overlap.");
		live_text("Reason counters are not in this protocol snapshot; see Page 4. No sums.");
		live_text(""); live_text("VERSION POPULATION (retained addresses, not devices)");
		for (int v = 1; v < NTP_VERSION_MAX; v++) {
			snprintf(line, sizeof(line), "Only v%d sources", v);
			ui_format_count(value, sizeof(value), stats->population.only[v]); page1_pair(line, value, NULL, NULL);
		}
		ui_format_count(third, sizeof(third), stats->population.mixed); page1_pair("Mixed version sources", third, NULL, NULL);
		live_text(""); live_text("ATTRIBUTION (recognized UDP123 outcomes; not another packet total)");
		page1_validation("Country attributed", &stats->attributed[ATTR_COUNTRY]);
		page1_validation("Country UNATTR", &stats->unattributable[ATTR_COUNTRY]);
		page1_validation("ASN attributed", &stats->attributed[ATTR_ASN]);
		page1_validation("ASN UNATTR", &stats->unattributable[ATTR_ASN]);
	}
	page3_window(parent, &body);
}

#endif
