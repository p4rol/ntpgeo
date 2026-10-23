#ifndef UI_PAGE1_H
#define UI_PAGE1_H

/* Internal Page 1 composition. Included after the existing frame/stat types and
 * UI primitives; all inputs are copied values or immutable snapshot records.
 */
#include "ui_catalog.h"

static int
page1_rows(const struct live_frame *frame)
{
	int rows = 0;
	for (size_t i = 0; i < frame->length; i++)
		if (frame->data[i] == '\n') rows++;
	return rows;
}

static void
page1_pair(const char *a, const char *value_a, const char *b, const char *value_b)
{
	int width = terminal_width > 0 ? terminal_width : 80;
	if (b != NULL && strlen(a) + strlen(value_a) + strlen(b) + strlen(value_b) + 7 <= (size_t)width)
		live_frame_printf("%s %s | %s %s\n", a, value_a, b, value_b);
	else {
		for (int i = 0; i < (b != NULL ? 2 : 1); i++) {
			const char *label = i == 0 ? a : b, *value = i == 0 ? value_a : value_b;
			if (strlen(label) + strlen(value) + 1 <= (size_t)width)
				live_frame_printf("%s %s\n", label, value);
			else { live_text(label); live_frame_printf("%s\n", value); }
		}
	}
}

static void
page1_table_row(char *line, size_t size, const char *const cells[],
    const int widths[], int columns, unsigned int numeric)
{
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

static int
page1_columns_width(const int widths[], int count)
{
	int total = -1;
	for (int i = 0; i < count; i++) if (widths[i] != 0) total += widths[i] + 1;
	return total < 0 ? 0 : total;
}

static void
page1_country_cells(const struct row *row, uint64_t total, int sources_complete, char cells[5][128])
{
	ui_format_sanitize(cells[0], 128, row->country);
	ui_format_count(cells[1], 128, row->count);
	ui_format_count(cells[2], 128, row->sources);
	ui_format_ratio(cells[3], 128, row->sources ?
	    (double)row->requests_mode3 / (double)row->sources : 0.0, sources_complete && row->sources != 0);
	ui_format_percent(cells[4], 128, row->pct, total != 0);
}

static void
page1_source_cells(const struct live_source *source, uint64_t total, char cells[6][128])
{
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

static uint64_t
page1_rate_coverage(const struct analysis_result *snapshot)
{
	if (snapshot == NULL || snapshot->start_ns == 0) return 0;
	return snapshot->asof_ns / 1000000000ULL >=
	    (snapshot->start_ns + 999999999ULL) / 1000000000ULL ?
	    snapshot->asof_ns / 1000000000ULL -
	    (snapshot->start_ns + 999999999ULL) / 1000000000ULL : 0;
}

/* Secondary views can scroll every formatted row; rows are never re-sampled.
 * Reserve a status row as well as Phase B's footer/final terminal safety row.
 */
static void
page1_window_at(struct live_frame *parent, struct live_frame *body, size_t *position,
    const char *keys)
{
	int height = terminal_height > 0 ? terminal_height : 24;
	int limit = height - 3 - page1_rows(parent);
	int count = page1_rows(body), shown = 0;
	size_t offset = *position;
	char *line = body->data, *end, first[32], last[32], all[32];
	active_live_frame = parent;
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
		*end = '\0'; live_frame_printf("%s\n", line);
		line = end + 1; shown++;
	}
	ui_format_count(first, sizeof(first), shown ? offset + 1 : 0);
	ui_format_count(last, sizeof(last), offset + (size_t)shown);
	ui_format_count(all, sizeof(all), (uint64_t)count);
	live_frame_printf("Rows %s-%s of %s%s\n", first, last, all,
	    count > limit ? keys : "");
	free(body->data);
}

static void
page1_window(struct live_frame *parent, struct live_frame *body)
{
	page1_window_at(parent, body, &traffic_detail_offset, "; [/] scroll");
}

static void
page1_validation(const char *label, const struct validation_stats *stats)
{
	uint64_t total = validation_total(stats);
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
	live_frame_printf("%s\n", label);
	if (page1_columns_width(widths, 7) <= terminal_width) {
		page1_table_row(line, sizeof(line), headers, widths, 7, 127); live_text(line);
		page1_table_row(line, sizeof(line), values, widths, 7, 127); live_text(line);
	} else {
		for (int i = 0; i < 6; i += 2) page1_pair(headers[i], values[i], headers[i + 1], values[i + 1]);
		strlcpy(pct, values[6], sizeof(pct)); page1_pair("Invalid%", pct, NULL, NULL);
	}
}

static void
page1_versions(const char *label, const struct version_stats *stats, int ratio_available)
{
	static const char *const headers[] = {"V", "DataPkts", "DistSrc", "Pkt/src"};
	char cells[4][4][128], line[512];
	int widths[] = {2, 8, 7, 7};
	for (int v = 1; v < NTP_VERSION_MAX; v++) {
		snprintf(cells[v - 1][0], 128, "v%d", v);
		ui_format_count(cells[v - 1][1], 128, stats->packets[v]);
		ui_format_count(cells[v - 1][2], 128, stats->sources[v]);
		ui_format_ratio(cells[v - 1][3], 128, stats->sources[v] ?
		    (double)stats->packets[v] / (double)stats->sources[v] : 0.0, ratio_available && stats->sources[v] != 0);
		for (int c = 1; c < 4; c++) if ((int)strlen(cells[v - 1][c]) > widths[c]) widths[c] = (int)strlen(cells[v - 1][c]);
	}
	live_frame_printf("%s\n", label);
	if (page1_columns_width(widths, 4) <= terminal_width) {
		page1_table_row(line, sizeof(line), headers, widths, 4, 14); live_text(line);
		for (int v = 1; v < NTP_VERSION_MAX; v++) {
			const char *values[] = {cells[v - 1][0], cells[v - 1][1], cells[v - 1][2], cells[v - 1][3]};
			page1_table_row(line, sizeof(line), values, widths, 4, 14); live_text(line);
		}
	} else {
		/* Keep complete fields, including UINT64_MAX, rather than clip a row. */
		for (int v = 1; v < NTP_VERSION_MAX; v++) {
			live_text(cells[v - 1][0]);
			page1_pair(headers[1], cells[v - 1][1], headers[2], cells[v - 1][2]);
			page1_pair(headers[3], cells[v - 1][3], NULL, NULL);
		}
	}
}

static void
page1_original(const char *label, const char *original)
{
	char escaped[ASN_ORG_LEN * 4 + 1], line[512];
	size_t pos = 0, used, token, width = terminal_width > 2 ? (size_t)terminal_width - 2 : 1;
	ui_format_original(escaped, sizeof(escaped), original);
	live_frame_printf("%s (escaped original):\n", label);
	while (escaped[pos] != '\0') {
		used = 0;
		while (escaped[pos] != '\0') {
			token = escaped[pos] == '\\' ? (escaped[pos + 1] == 'x' ? 4 : 2) : 1;
			if (used + token > width || used + token >= sizeof(line)) break;
			memcpy(line + used, escaped + pos, token); used += token; pos += token;
		}
		if (used == 0) break;
		line[used] = '\0'; live_frame_printf("  %s\n", line);
	}
}

static void
render_page1_detail(const struct analysis_result *snapshot, const struct row *rows, int nrows, const struct live_source *sources,
    int nsources, uint64_t total, const uint64_t diagnostics[10])
{
	struct live_frame *parent = active_live_frame, body = {0};
	static const char *const labels[] = {"IPv4 data packets", "IPv6 data packets",
	    "GeoIP unknown LOOKUP diagnostic", "Retained sources", "Source allocation failures",
	    "ASN unknown sources", "ASN allocation failures", "ASN malformed database rows", "ASN unrouted database rows", "Source limit rejections (attempts)"};
	char number[128], cells[6][128], index[32], count[32];
	live_page_begin(traffic_detail_view == 1 ? "Traffic diagnostics" :
	    traffic_detail_view == 2 ? "Source address detail" : "Country detail");
	active_live_frame = &body;
	int sources_complete = source_tracking_complete(diagnostics[4], diagnostics[9]);
	if (!sources_complete) live_text("N/A: source tracking incomplete; source counts are a retained subset.");
	if (traffic_detail_view == 1) {
		for (int i = 0; i < 10; i++) {
			ui_format_count(number, sizeof(number), diagnostics[i]); page1_pair(labels[i], number, NULL, NULL);
		}
		if (snapshot != NULL && snapshot->start_ns != 0) {
			ui_format_count(number, sizeof(number), snapshot->country_count);
			page1_pair("Snapshot countries", number, NULL, NULL);
			ui_format_percent(cells[0], 128, total ? 100.0 * (double)snapshot->country_top2 / (double)total : 0.0, total != 0);
			ui_format_percent(cells[1], 128, total ? 100.0 * (double)snapshot->country_top5 / (double)total : 0.0, total != 0);
			page1_pair("Country top2 data", cells[0], "top5 data", cells[1]);
		}
		ui_format_count(number, sizeof(number), (uint64_t)nsources);
		page1_pair("Snapshot source rows", number, NULL, NULL);
		live_text("GeoIP unknown is a lookup/accounting diagnostic, not source cardinality.");
		live_text("d: source detail, then country detail; [/] selects records");
	} else if (traffic_detail_view == 2) {
		if (nsources == 0 || sources == NULL) { live_text("Source rows unavailable or empty; d diagnostics distinguishes loss."); goto detail_done; }
		traffic_detail_offset %= (size_t)nsources;
		const struct live_source *source = &sources[traffic_detail_offset];
		ui_format_count(index, sizeof(index), traffic_detail_offset + 1);
		ui_format_count(count, sizeof(count), (uint64_t)nsources);
		live_frame_printf("Source row %s of %s; [/] select; d country detail\n", index, count);
		page1_source_cells(source, total, cells);
		page1_original("Address", source->text);
		page1_pair("ASN", cells[2], "Country", cells[5]);
		page1_pair("DataPkts", cells[3], "Share", cells[4]);
		live_text("Share denominator: all accounted data; ASN 0 means unknown.");
		if (source->asn_org[0] != '\0') page1_original("Organization", source->asn_org);
		else live_text("Organization unavailable: empty stored text.");
	} else {
		if (nrows == 0) { live_text("No accounted country rows."); goto detail_done; }
		traffic_detail_offset %= (size_t)nrows;
		const struct row *country = &rows[traffic_detail_offset];
		ui_format_count(index, sizeof(index), traffic_detail_offset + 1);
		ui_format_count(count, sizeof(count), (uint64_t)nrows);
		live_frame_printf("Country row %s of %s; [/] select; d overview\n", index, count);
		page1_country_cells(country, total, sources_complete, cells);
		page1_pair("Country", ui_country_name(country->country), "Code", cells[0]);
		static const char *const fields[] = {"DataPkts", "Sources", "M3/src", "Share"};
		for (int i = 1; i < 5; i++) page1_pair(fields[i - 1], cells[i], NULL, NULL);
		ui_format_count(number, sizeof(number), country->requests_mode3);
		page1_pair("Retained mode3", number, NULL, NULL);
		live_text("M3/src = retained mode3 / sources; Share = all accounted data.");
	}
detail_done:
	page1_window_at(parent, &body, &traffic_detail_scroll, "; {/} scroll");
}

static void
render_page1_primary(const struct analysis_result *snapshot, const struct row *rows,
    int nrows, const struct live_source *sources, int nsources, uint64_t total,
    uint64_t requests, double elapsed, double data_sample, int wide,
    const uint64_t diagnostics[10])
{
	static const char *const country_headers[] = {"Rank", "Country", "DataPkts", "Sources", "M3/src", "Share"};
	static const char *const source_headers[] = {"Source address", "Org", "ASN", "DataPkts", "Share", "CC"};
	char request[32], retained[32], current[32], average[32], data[32], sample[32], data_avg[32];
	char cells[6][128], left_line[512], right_line[512], count[32], other[32], rank[32];
	int width = terminal_width > 0 ? terminal_width : 80;
	int height = terminal_height > 0 ? terminal_height : 24;
	int left = wide ? (width - 3) * 38 / 100 : width, right = wide ? width - 3 - left : width;
	int cw[] = {4, 8, 8, 7, 6, 6}, sw[] = {16, 8, 7, 8, 6, 2};
	int source_columns_omitted = 0, country_columns_omitted = 0, numeric, space;
	int country_shown, source_shown, rows_left, org_width;
	uint64_t coverage = page1_rate_coverage(snapshot);
	int sources_complete = source_tracking_complete(diagnostics[4], diagnostics[9]);
	const struct obs_rate_view *rate = snapshot != NULL ? &snapshot->rates[0] : NULL;
	if (traffic_detail_view != 0) { render_page1_detail(snapshot, rows, nrows, sources, nsources, total, diagnostics); return; }
	traffic_row_count = nrows > nsources ? (size_t)nrows : (size_t)nsources;
	if (traffic_row_count != 0) traffic_row_offset %= traffic_row_count;
	else traffic_row_offset = 0;
	live_page_begin("Traffic/source summary");
	ui_format_count(request, sizeof(request), requests);
	ui_format_count(retained, sizeof(retained), diagnostics[3]);
	ui_format_rate(current, sizeof(current), rate != NULL ? (double)rate->current_count : 0.0, coverage >= 1);
	ui_format_rate(average, sizeof(average), rate != NULL && elapsed > 0.0 ? (double)rate->total / elapsed : 0.0,
	    rate != NULL && snapshot->start_ns != 0 && elapsed > 0.0);
	ui_format_count(data, sizeof(data), total);
	ui_format_rate(sample, sizeof(sample), data_sample, 1);
	ui_format_rate(data_avg, sizeof(data_avg), elapsed > 0.0 ? (double)total / elapsed : 0.0, elapsed > 0.0);
	page1_pair("REQUESTS (UDP123)", request, "SOURCES (retained)", retained);
	page1_pair("RATE (last 1s)", current, "RATE (session avg)", average);
	page1_pair("DATA packets", data, "DATA rate (last 1s)", sample);
	page1_pair("DATA rate (session avg)", data_avg, NULL, NULL);
	live_text("Requests = recognized UDP123 requests; sources = retained source records.");
	live_text("Data = accounted packets; rates are packets per second; M3/src = retained mode3 / sources.");
	if (snapshot == NULL) live_text("Source rows N/A: awaiting immutable snapshot; request rates N/A.");
	else if ((uint64_t)nsources < diagnostics[3]) {
		ui_format_count(count, sizeof(count), (uint64_t)nsources);
		page1_pair(nsources == LIVE_SOURCE_CACHE_MAX ? "Partial source cache" : "Partial source snapshot", count, "retained", retained);
	}
	if (diagnostics[4] != 0) live_text("Source allocation loss recorded; d diagnostics for exact failure counts.");
	if (!sources_complete) live_text("N/A: source tracking incomplete; M3/src unavailable; data totals remain accounted.");
	for (int i = 0; i < nrows; i++) {
		page1_country_cells(&rows[i], total, sources_complete, cells + 1);
		for (int c = 1; c < 6; c++) if ((int)strlen(cells[c]) > cw[c]) cw[c] = (int)strlen(cells[c]);
	}
	for (int i = 0; i < nsources; i++) {
		page1_source_cells(&sources[i], total, cells);
		for (int c = 0; c < 6; c++) if (c != 1 && (int)strlen(cells[c]) > sw[c]) sw[c] = (int)strlen(cells[c]);
	}
	static const int country_drop[] = {4, 5, 3, 2}, source_drop[] = {5, 4, 1, 2};
	for (size_t i = 0; i < sizeof(country_drop) / sizeof(country_drop[0]) && page1_columns_width(cw, 6) > left; i++) {
		cw[country_drop[i]] = 0; country_columns_omitted = 1;
	}
	numeric = page1_columns_width(cw, 6) - cw[1];
	cw[1] = left > numeric ? left - numeric : 1;
	for (size_t i = 0; i < sizeof(source_drop) / sizeof(source_drop[0]) && page1_columns_width(sw, 6) > right; i++) {
		sw[source_drop[i]] = 0; source_columns_omitted = 1;
	}
	if (page1_columns_width(sw, 6) > right) sw[0] -= page1_columns_width(sw, 6) - right;
	if (sw[0] < 1) sw[0] = 1;
	space = right - page1_columns_width(sw, 6);
	if (sw[1] != 0 && space > 0) { org_width = sw[1] + space; sw[1] = org_width > 32 ? 32 : org_width; }
	if (source_columns_omitted || country_columns_omitted)
		live_text("Lower-priority columns omitted for width; d shows complete row details.");
	rows_left = height - 2 - page1_rows(active_live_frame) - (wide ? 3 : 6);
	if (!wide) rows_left -= (nrows == 0) + (nsources == 0);
	if (rows_left < 0) rows_left = 0;
	active_live_frame->focus_row = (size_t)page1_rows(active_live_frame) + 2;
	active_live_frame->focus_row_set = traffic_row_count != 0;
	if (wide) {
		country_shown = nrows > (int)traffic_row_offset ? nrows - (int)traffic_row_offset : 0;
		country_shown = country_shown < rows_left ? country_shown : rows_left;
		source_shown = nsources > (int)traffic_row_offset ? nsources - (int)traffic_row_offset : 0;
		source_shown = source_shown < rows_left ? source_shown : rows_left;
	} else {
		country_shown = nrows > (int)traffic_row_offset ? nrows - (int)traffic_row_offset : 0;
		country_shown = country_shown < rows_left / 2 ? country_shown : rows_left / 2;
		source_shown = nsources > (int)traffic_row_offset ? nsources - (int)traffic_row_offset : 0;
		source_shown = source_shown < rows_left - country_shown ? source_shown : rows_left - country_shown;
	}
	for (int panel = 0; panel < (wide ? 1 : 2); panel++) {
		if (wide) live_frame_printf("%-*s | %s\n", left, "Country ranking", "Top source addresses");
		else live_text(panel == 0 ? "Country ranking" : "Top source addresses");
		const char *ch[] = {country_headers[0], cw[1] >= 7 ? country_headers[1] : "CC", country_headers[2], country_headers[3], country_headers[4], country_headers[5]};
		page1_table_row(left_line, sizeof(left_line), ch, cw, 6, 60);
		page1_table_row(right_line, sizeof(right_line), source_headers, sw, 6, 28);
		if (wide) live_frame_printf("%-*s | %s\n", left, left_line, right_line);
		else live_text(panel == 0 ? left_line : right_line);
		int limit = wide ? (country_shown > source_shown ? country_shown : source_shown) : panel == 0 ? country_shown : source_shown;
		if (limit == 0) {
			if (wide) live_text(nrows == 0 && nsources == 0 ? "No table rows available." : "No rows fit; d details.");
			else live_text(panel == 0 ? nrows == 0 ? "No accounted country rows." : "Country rows omitted; d details." :
			    snapshot == NULL ? "Source rows unavailable." : nsources == 0 ? "No source rows in snapshot." : "Source rows omitted; d details.");
		}
		for (int i = 0; i < limit; i++) {
			left_line[0] = right_line[0] = '\0';
			if (i < country_shown) {
				ui_format_count(rank, sizeof(rank), (uint64_t)traffic_row_offset + (uint64_t)i + 1);
				page1_country_cells(&rows[traffic_row_offset + (size_t)i], total, sources_complete, cells + 1);
				const char *name = ui_country_name(cells[1]);
				const char *values[] = {rank, strlen(name) <= (size_t)cw[1] ? name : cells[1], cells[2], cells[3], cells[4], cells[5]};
				page1_table_row(left_line, sizeof(left_line), values, cw, 6, 60);
			}
			if (i < source_shown) {
				page1_source_cells(&sources[traffic_row_offset + (size_t)i], total, cells);
				const char *values[] = {cells[0], cells[1], cells[2], cells[3], cells[4], cells[5]};
				page1_table_row(right_line, sizeof(right_line), values, sw, 6, 28);
			}
			if (wide) live_frame_printf("%-*s | %s\n", left, left_line, right_line);
			else live_text(panel == 0 ? left_line : right_line);
		}
		if (!wide && panel == 0) live_text("");
	}
	ui_format_count(count, sizeof(count), (uint64_t)(nrows - country_shown));
	ui_format_count(other, sizeof(other), (uint64_t)(nsources - source_shown));
	page1_pair("Countries omitted", count, "Source rows omitted", other);
}

#endif
