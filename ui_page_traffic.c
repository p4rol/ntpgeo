#include "ui_render.h"

static int
cmp_row_desc(const void *a, const void *b)
{
	const struct row *ra = a, *rb = b;
	if (ra->count < rb->count) return 1;
	if (ra->count > rb->count) return -1;
	return strcmp(ra->country, rb->country);
}

void
page1_country_cells(struct ui_render_context *ctx, const struct row *row, uint64_t total, int sources_complete, char cells[5][128])
{
	(void)ctx;
	ui_format_sanitize(cells[0], 128, row->country);
	ui_format_count(cells[1], 128, row->count);
	ui_format_count(cells[2], 128, row->sources);
	ui_format_ratio(cells[3], 128, row->sources ?
	    (double)row->requests_mode3 / (double)row->sources : 0.0, sources_complete && row->sources != 0);
	ui_format_percent(cells[4], 128, row->pct, total != 0);
}

void
page1_source_cells(struct ui_render_context *ctx, const struct live_source *source, uint64_t total, char cells[6][128])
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

static uint64_t
page1_rate_coverage(struct ui_render_context *ctx, const struct analysis_result *snapshot)
{
	(void)ctx;
	if (snapshot == NULL || snapshot->start_ns == 0) return 0;
	return snapshot->asof_ns / 1000000000ULL >=
	    (snapshot->start_ns + 999999999ULL) / 1000000000ULL ?
	    snapshot->asof_ns / 1000000000ULL -
	    (snapshot->start_ns + 999999999ULL) / 1000000000ULL : 0;
}

static void
page1_original(struct ui_render_context *ctx, const char *label, const char *original)
{
	(void)ctx;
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
render_page1_detail(struct ui_render_context *ctx, const struct analysis_result *snapshot, const struct row *rows, int nrows, const struct live_source *sources,
    int nsources, uint64_t total, const uint64_t diagnostics[10])
{
	(void)ctx;
	struct live_frame *parent = ctx->frame, body = {0};
	static const char *const labels[] = {"IPv4 data packets", "IPv6 data packets",
	    "GeoIP unknown LOOKUP diagnostic", "Retained sources", "Source allocation failures",
	    "ASN unknown sources", "ASN allocation failures", "ASN malformed database rows", "ASN unrouted database rows", "Source limit rejections (attempts)"};
	char number[128], cells[6][128], index[32], count[32];
	live_page_begin(ctx, ctx->ui->traffic_detail_view == 1 ? "Traffic diagnostics" :
	    ctx->ui->traffic_detail_view == 2 ? "Source address detail" : "Country detail");
	ctx->frame = &body;
	int sources_complete = source_tracking_complete(diagnostics[4], diagnostics[9]);
	if (!sources_complete) live_text(ctx, "N/A: source tracking incomplete; source counts are a retained subset.");
	if (ctx->ui->traffic_detail_view == 1) {
		for (int i = 0; i < 10; i++) {
			ui_format_count(number, sizeof(number), diagnostics[i]); page1_pair(ctx, labels[i], number, NULL, NULL);
		}
		if (snapshot != NULL && snapshot->start_ns != 0) {
			ui_format_count(number, sizeof(number), snapshot->country_count);
			page1_pair(ctx, "Snapshot countries", number, NULL, NULL);
			ui_format_percent(cells[0], 128, total ? 100.0 * (double)snapshot->country_top2 / (double)total : 0.0, total != 0);
			ui_format_percent(cells[1], 128, total ? 100.0 * (double)snapshot->country_top5 / (double)total : 0.0, total != 0);
			page1_pair(ctx, "Country top2 data", cells[0], "top5 data", cells[1]);
		}
		ui_format_count(number, sizeof(number), (uint64_t)nsources);
		page1_pair(ctx, "Snapshot source rows", number, NULL, NULL);
		live_text(ctx, "GeoIP unknown is a lookup/accounting diagnostic, not source cardinality.");
		live_text(ctx, "d: source detail, then country detail; [/] selects records");
	} else if (ctx->ui->traffic_detail_view == 2) {
		if (nsources == 0 || sources == NULL) { live_text(ctx, "Source rows unavailable or empty; d diagnostics distinguishes loss."); goto detail_done; }
		ctx->ui->traffic_detail_offset %= (size_t)nsources;
		const struct live_source *source = &sources[ctx->ui->traffic_detail_offset];
		ui_format_count(index, sizeof(index), ctx->ui->traffic_detail_offset + 1);
		ui_format_count(count, sizeof(count), (uint64_t)nsources);
		live_frame_printf(ctx, "Source row %s of %s; [/] select; d country detail\n", index, count);
		page1_source_cells(ctx, source, total, cells);
		page1_original(ctx, "Address", source->text);
		page1_pair(ctx, "ASN", cells[2], "Country", cells[5]);
		page1_pair(ctx, "DataPkts", cells[3], "Share", cells[4]);
		live_text(ctx, "Share denominator: all accounted data; ASN 0 means unknown.");
		if (source->asn_org[0] != '\0') page1_original(ctx, "Organization", source->asn_org);
		else live_text(ctx, "Organization unavailable: empty stored text.");
	} else {
		if (nrows == 0) { live_text(ctx, "No accounted country rows."); goto detail_done; }
		ctx->ui->traffic_detail_offset %= (size_t)nrows;
		const struct row *country = &rows[ctx->ui->traffic_detail_offset];
		ui_format_count(index, sizeof(index), ctx->ui->traffic_detail_offset + 1);
		ui_format_count(count, sizeof(count), (uint64_t)nrows);
		live_frame_printf(ctx, "Country row %s of %s; [/] select; d overview\n", index, count);
		page1_country_cells(ctx, country, total, sources_complete, cells);
		page1_pair(ctx, "Country", ui_country_name(country->country), "Code", cells[0]);
		static const char *const fields[] = {"DataPkts", "Sources", "M3/src", "Share"};
		for (int i = 1; i < 5; i++) page1_pair(ctx, fields[i - 1], cells[i], NULL, NULL);
		ui_format_count(number, sizeof(number), country->requests_mode3);
		page1_pair(ctx, "Retained mode3", number, NULL, NULL);
		live_text(ctx, "M3/src = retained mode3 / sources; Share = all accounted data.");
	}
detail_done:
	page1_window_at(ctx, parent, &body, &ctx->ui->traffic_detail_scroll, "; {/} scroll");
}

void
render_page1_primary(struct ui_render_context *ctx, const struct analysis_result *snapshot, const struct row *rows,
    int nrows, const struct live_source *sources, int nsources, uint64_t total,
    uint64_t requests, double elapsed, double data_sample, int wide,
    const uint64_t diagnostics[10])
{
	(void)ctx;
	static const char *const country_headers[] = {"Rank", "Country", "DataPkts", "Sources", "M3/src", "Share"};
	static const char *const source_headers[] = {"Source address", "Org", "ASN", "DataPkts", "Share", "CC"};
	char request[32], retained[32], current[32], average[32], data[32], sample[32], data_avg[32];
	char cells[6][128], left_line[512], right_line[512], count[32], other[32], rank[32];
	int width = ctx->view->environment.width > 0 ? ctx->view->environment.width : 80;
	int height = ctx->view->environment.height > 0 ? ctx->view->environment.height : 24;
	int left = wide ? (width - 3) * 38 / 100 : width, right = wide ? width - 3 - left : width;
	int cw[] = {4, 8, 8, 7, 6, 6}, sw[] = {16, 8, 7, 8, 6, 2};
	int source_columns_omitted = 0, country_columns_omitted = 0, numeric, space;
	int country_shown, source_shown, rows_left, org_width;
	uint64_t coverage = page1_rate_coverage(ctx, snapshot);
	int sources_complete = source_tracking_complete(diagnostics[4], diagnostics[9]);
	const struct obs_rate_view *rate = snapshot != NULL ? &snapshot->rates[0] : NULL;
	if (ctx->ui->traffic_detail_view != 0) { render_page1_detail(ctx, snapshot, rows, nrows, sources, nsources, total, diagnostics); return; }
	ctx->ui->traffic_row_count = nrows > nsources ? (size_t)nrows : (size_t)nsources;
	if (ctx->ui->traffic_row_count != 0) ctx->ui->traffic_row_offset %= ctx->ui->traffic_row_count;
	else ctx->ui->traffic_row_offset = 0;
	live_page_begin(ctx, "Traffic/source summary");
	if (ctx->ui->search_editing == 1 || ui_context_search(ctx->ui, 1) != NULL) {
		char shown_rows[32], all_rows[32], shown_sources[32], all_sources[32], summary[160];
		ui_format_count(shown_rows, sizeof(shown_rows), (uint64_t)nrows);
		ui_format_count(all_rows, sizeof(all_rows), (uint64_t)ctx->view->traffic.nrows);
		ui_format_count(shown_sources, sizeof(shown_sources), (uint64_t)nsources);
		ui_format_count(all_sources, sizeof(all_sources), (uint64_t)ctx->view->traffic.nsources);
		snprintf(summary, sizeof(summary), "%s of %s countries, %s of %s sources match",
		    shown_rows, all_rows, shown_sources, all_sources);
		ui_search_status(ctx, summary);
	}
	ui_format_count(request, sizeof(request), requests);
	ui_format_count(retained, sizeof(retained), diagnostics[3]);
	ui_format_rate(current, sizeof(current), rate != NULL ? (double)rate->current_count : 0.0, coverage >= 1);
	ui_format_rate(average, sizeof(average), rate != NULL && elapsed > 0.0 ? (double)rate->total / elapsed : 0.0,
	    rate != NULL && snapshot->start_ns != 0 && elapsed > 0.0);
	ui_format_count(data, sizeof(data), total);
	ui_format_rate(sample, sizeof(sample), data_sample, 1);
	ui_format_rate(data_avg, sizeof(data_avg), elapsed > 0.0 ? (double)total / elapsed : 0.0, elapsed > 0.0);
	page1_pair(ctx, "REQUESTS (UDP123)", request, "SOURCES (retained)", retained);
	page1_pair(ctx, "RATE (last 1s)", current, "RATE (session avg)", average);
	page1_pair(ctx, "DATA packets", data, "DATA rate (last 1s)", sample);
	page1_pair(ctx, "DATA rate (session avg)", data_avg, NULL, NULL);
	live_text(ctx, "Requests = recognized UDP123 requests; sources = retained source records.");
	live_text(ctx, "Data = accounted packets; rates are packets per second; M3/src = retained mode3 / sources.");
	if (snapshot == NULL) live_text(ctx, "Source rows N/A: awaiting immutable snapshot; request rates N/A.");
	else if ((uint64_t)nsources < diagnostics[3]) {
		ui_format_count(count, sizeof(count), (uint64_t)nsources);
		page1_pair(ctx, nsources == UI_SOURCE_CACHE_MAX ? "Partial source cache" : "Partial source snapshot", count, "retained", retained);
	}
	if (diagnostics[4] != 0) live_text(ctx, "Source allocation loss recorded; d diagnostics for exact failure counts.");
	if (!sources_complete) live_text(ctx, "N/A: source tracking incomplete; M3/src unavailable; data totals remain accounted.");
	for (int i = 0; i < nrows; i++) {
		page1_country_cells(ctx, &rows[i], total, sources_complete, cells + 1);
		for (int c = 1; c < 6; c++) if ((int)strlen(cells[c]) > cw[c]) cw[c] = (int)strlen(cells[c]);
	}
	for (int i = 0; i < nsources; i++) {
		page1_source_cells(ctx, &sources[i], total, cells);
		for (int c = 0; c < 6; c++) if (c != 1 && (int)strlen(cells[c]) > sw[c]) sw[c] = (int)strlen(cells[c]);
	}
	static const int country_drop[] = {4, 5, 3, 2}, source_drop[] = {5, 4, 1, 2};
	for (size_t i = 0; i < sizeof(country_drop) / sizeof(country_drop[0]) && page1_columns_width(ctx, cw, 6) > left; i++) {
		cw[country_drop[i]] = 0; country_columns_omitted = 1;
	}
	numeric = page1_columns_width(ctx, cw, 6) - cw[1];
	cw[1] = left > numeric ? left - numeric : 1;
	for (size_t i = 0; i < sizeof(source_drop) / sizeof(source_drop[0]) && page1_columns_width(ctx, sw, 6) > right; i++) {
		sw[source_drop[i]] = 0; source_columns_omitted = 1;
	}
	if (page1_columns_width(ctx, sw, 6) > right) sw[0] -= page1_columns_width(ctx, sw, 6) - right;
	if (sw[0] < 1) sw[0] = 1;
	space = right - page1_columns_width(ctx, sw, 6);
	if (sw[1] != 0 && space > 0) { org_width = sw[1] + space; sw[1] = org_width > 32 ? 32 : org_width; }
	if (source_columns_omitted || country_columns_omitted)
		live_text(ctx, "Lower-priority columns omitted for width; d shows complete row details.");
	rows_left = height - 2 - page1_rows(ctx, ctx->frame) - (wide ? 3 : 6);
	if (!wide) rows_left -= (nrows == 0) + (nsources == 0);
	if (rows_left < 0) rows_left = 0;
	ctx->frame->focus_row = (size_t)page1_rows(ctx, ctx->frame) + 2;
	ctx->frame->focus_row_set = ctx->ui->traffic_row_count != 0;
	if (wide) {
		country_shown = nrows > (int)ctx->ui->traffic_row_offset ? nrows - (int)ctx->ui->traffic_row_offset : 0;
		country_shown = country_shown < rows_left ? country_shown : rows_left;
		source_shown = nsources > (int)ctx->ui->traffic_row_offset ? nsources - (int)ctx->ui->traffic_row_offset : 0;
		source_shown = source_shown < rows_left ? source_shown : rows_left;
	} else {
		country_shown = nrows > (int)ctx->ui->traffic_row_offset ? nrows - (int)ctx->ui->traffic_row_offset : 0;
		country_shown = country_shown < rows_left / 2 ? country_shown : rows_left / 2;
		source_shown = nsources > (int)ctx->ui->traffic_row_offset ? nsources - (int)ctx->ui->traffic_row_offset : 0;
		source_shown = source_shown < rows_left - country_shown ? source_shown : rows_left - country_shown;
	}
	for (int panel = 0; panel < (wide ? 1 : 2); panel++) {
		if (wide) live_frame_printf(ctx, "%-*s | %s\n", left, "Country ranking", "Top source addresses");
		else live_text(ctx, panel == 0 ? "Country ranking" : "Top source addresses");
		const char *ch[] = {country_headers[0], cw[1] >= 7 ? country_headers[1] : "CC", country_headers[2], country_headers[3], country_headers[4], country_headers[5]};
		page1_table_row(ctx, left_line, sizeof(left_line), ch, cw, 6, 60);
		page1_table_row(ctx, right_line, sizeof(right_line), source_headers, sw, 6, 28);
		if (wide) live_frame_printf(ctx, "%-*s | %s\n", left, left_line, right_line);
		else live_text(ctx, panel == 0 ? left_line : right_line);
		int limit = wide ? (country_shown > source_shown ? country_shown : source_shown) : panel == 0 ? country_shown : source_shown;
		if (limit == 0) {
			if (wide) live_text(ctx, nrows == 0 && nsources == 0 ? "No table rows available." : "No rows fit; d details.");
			else live_text(ctx, panel == 0 ? nrows == 0 ? "No accounted country rows." : "Country rows omitted; d details." :
			    snapshot == NULL ? "Source rows unavailable." : nsources == 0 ? "No source rows in snapshot." : "Source rows omitted; d details.");
		}
		for (int i = 0; i < limit; i++) {
			left_line[0] = right_line[0] = '\0';
			if (i < country_shown) {
				ui_format_count(rank, sizeof(rank), (uint64_t)ctx->ui->traffic_row_offset + (uint64_t)i + 1);
				page1_country_cells(ctx, &rows[ctx->ui->traffic_row_offset + (size_t)i], total, sources_complete, cells + 1);
				const char *name = ui_country_name(cells[1]);
				const char *values[] = {rank, strlen(name) <= (size_t)cw[1] ? name : cells[1], cells[2], cells[3], cells[4], cells[5]};
				page1_table_row(ctx, left_line, sizeof(left_line), values, cw, 6, 60);
			}
			if (i < source_shown) {
				page1_source_cells(ctx, &sources[ctx->ui->traffic_row_offset + (size_t)i], total, cells);
				const char *values[] = {cells[0], cells[1], cells[2], cells[3], cells[4], cells[5]};
				page1_table_row(ctx, right_line, sizeof(right_line), values, sw, 6, 28);
			}
			if (wide) live_frame_printf(ctx, "%-*s | %s\n", left, left_line, right_line);
			else live_text(ctx, panel == 0 ? left_line : right_line);
		}
		if (!wide && panel == 0) live_text(ctx, "");
	}
	ui_format_count(count, sizeof(count), (uint64_t)(nrows - country_shown));
	ui_format_count(other, sizeof(other), (uint64_t)(nsources - source_shown));
	page1_pair(ctx, "Countries omitted", count, "Source rows omitted", other);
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
		page1_validation(ctx, "UNATTR", &snapshot->phase4.unattributable[ATTR_COUNTRY]);
	} else live_text(ctx, "DataPkts=accounted; distinct sources=first-country owner, overlap");
	int shown = 0;
	for (; shown < count; shown++) {
		const struct obs_country *country = &snapshot->country_stats[groups[shown].sources];
		char label[128];
		snprintf(label, sizeof(label), "%s [%s]", ui_country_name(groups[shown].country), groups[shown].country);
		if (ctx->ui->country_view == 1) page1_versions(ctx, label, &country->versions, analysis_sources_complete(snapshot));
		else page1_validation(ctx, label, &country->validation);
	}
	page1_window(ctx, parent, &body);
}

void
render_live_rates_page(struct ui_render_context *ctx, const struct analysis_result *snapshot)
{
	(void)ctx;
	struct live_frame *parent = ctx->frame, body = {0};
	char number[64], value[64], when[64], label[64];
	live_page_begin(ctx, "Traffic rates and source activity");
	if (snapshot == NULL || snapshot->start_ns == 0) {
		live_text(ctx, "N/A: awaiting capture snapshot");
		return;
	}
	ctx->frame = &body;
	live_text(ctx, "Mode3 request rates; completed 1s ticks; sources are not devices.");
	double elapsed = snapshot->asof_ns >= snapshot->start_ns ?
	    (double)(snapshot->asof_ns - snapshot->start_ns) / 1000000000.0 : 0.0;
	uint64_t coverage = snapshot->asof_ns / 1000000000ULL >=
	    (snapshot->start_ns + 999999999ULL) / 1000000000ULL ?
	    snapshot->asof_ns / 1000000000ULL -
	    (snapshot->start_ns + 999999999ULL) / 1000000000ULL : 0;
	const struct obs_rate_view *rate = &snapshot->rates[0];
	if (coverage >= 1) {
		ui_format_count(number, sizeof(number), rate->current_count);
		snprintf(value, sizeof(value), "%s/s", number);
		page1_pair(ctx, "Current (completed 1s)", value, NULL, NULL);
	} else live_text(ctx, "Current N/A (young session)");
	for (int i = 0; i < 3; i++) {
		ui_format_count(number, sizeof(number), obs_windows[i] / 60);
		snprintf(label, sizeof(label), "%sm average", number);
		if (coverage >= obs_windows[i]) {
			ui_format_rate(value, sizeof(value), (double)rate->counts[i] / obs_windows[i], 1);
			page1_pair(ctx, label, value, NULL, NULL);
		} else page1_pair(ctx, label, "N/A (young session)", NULL, NULL);
	}
	if (elapsed > 0.0) {
		ui_format_rate(value, sizeof(value), (double)rate->total / elapsed, 1);
		page1_pair(ctx, "Session average", value, NULL, NULL);
	} else live_text(ctx, "Session average N/A (young session)");
	if (coverage >= 60 && rate->peak_tick * 1000000000ULL >= snapshot->start_ns + 60000000000ULL) {
		ui_format_rate(value, sizeof(value), (double)rate->peak_minute / 60.0, 1);
		ui_format_duration(when, sizeof(when),
		    (double)rate->peak_tick - (double)snapshot->start_ns / 1000000000.0, UI_TIME_S, 1);
		page1_pair(ctx, "Peak 1m", value, "at +", when);
	} else live_text(ctx, "Peak 1m N/A (no full minute)");
	live_text(ctx, "");
	ui_format_count(number, sizeof(number), snapshot->source_total);
	page1_pair(ctx, "Session retained sources", number, NULL, NULL);
	if (!analysis_sources_complete(snapshot))
		live_text(ctx, "N/A: source tracking incomplete; activity describes only retained sources.");
	static const char *const headers[] = {"Window", "Active", "New", "Returning"};
	char activity[OBS_WINDOWS][8][64] = {{{0}}};
	for (int i = 0; i < OBS_WINDOWS; i++) {
		ui_format_count(number, sizeof(number), obs_windows[i] / 60);
		snprintf(label, sizeof(label), "%sm", number);
		strlcpy(activity[i][0], label, sizeof(activity[i][0]));
		if (elapsed < obs_windows[i]) {
			for (int c = 1; c < 4; c++) strlcpy(activity[i][c], "N/A", sizeof(activity[i][c]));
			continue;
		}
		uint64_t active = snapshot->active_windows[i], fresh = snapshot->new_windows[i];
		ui_format_count(activity[i][1], sizeof(activity[i][1]), active);
		ui_format_count(activity[i][2], sizeof(activity[i][2]), fresh);
		ui_format_count(activity[i][3], sizeof(activity[i][3]), active >= fresh ? active - fresh : 0);
	}
	page5_table(ctx, headers, activity, OBS_WINDOWS, 4, 14);
	if (elapsed >= 60) {
		ui_format_count(number, sizeof(number), snapshot->new_windows[0]);
		page1_pair(ctx, "New sources/minute (trailing 1m)", number, NULL, NULL);
	} else live_text(ctx, "New sources/minute: N/A (young session)");
	page1_window(ctx, parent, &body);
}

int
ui_page_traffic_render(struct ui_render_context *ctx)
{
	const struct ui_traffic_view *v = &ctx->view->traffic;
	struct row filtered[NCOUNTRY];
	const struct row *rows = v->rows;
	const struct live_source *sources = v->sources;
	int nrows = v->nrows, nsources = v->nsources;
	/* / search narrows both tables; totals and shares stay whole-capture. */
	if (ui_context_search(ctx->ui, 1) != NULL && nrows <= NCOUNTRY) {
		int kept = ui_context_filter_sources(ctx->ui, v->sources, v->nsources, &sources);
		nrows = ui_context_filter_rows(ctx->ui, v->rows, v->nrows, filtered);
		rows = filtered;
		nsources = kept < 0 ? v->nsources : kept;
	}
	if (ctx->ui->traffic_detail_view == 0 && ctx->ui->traffic_rates_view)
		render_live_rates_page(ctx, ctx->view->analysis);
	else if (ctx->ui->traffic_detail_view == 0 && ctx->ui->country_view != 0)
		render_country_alternate(ctx, ctx->view->analysis);
	else render_page1_primary(ctx, ctx->view->analysis, rows, nrows, sources,
	    nsources, v->total, v->requests, v->elapsed, v->data_sample, v->wide, v->diagnostics);
	return ctx->frame->failed ? -1 : 0;
}
