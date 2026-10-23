#ifndef UI_PAGE2_H
#define UI_PAGE2_H

/* Page 2 consumes only the original reader's private ASN cache and snapshot.
 * No discovery, source scans, re-attribution, or new aggregate calculations.
 */
static int
page2_sort_column(void)
{
	return asn_sort_mode == ASN_SORT_SOURCES ? 4 : asn_sort_mode == ASN_SORT_ACTIVE5 ? 5 :
	    asn_sort_mode == ASN_SORT_PACKET_SOURCE ? 7 : asn_sort_mode == ASN_SORT_SHARE ? 8 : 6;
}

static const char *
page2_sort_label(void)
{
	static const char *const labels[] = {"Rank", "ASN", "CC", "Network", "SOURCES", "ACTIVE5", "DATA", "PKT/SRC", "SHARE"};
	return labels[page2_sort_column()];
}

static void
page2_cells(const struct live_asn *asn, size_t rank, uint64_t total, char cells[9][128])
{
	ui_format_count(cells[0], 128, rank + 1);
	ui_format_integer(cells[1], 128, asn->asn, 0);
	ui_format_sanitize(cells[2], 128, asn->multi_country ? "MIXED" : asn->country[0] ? asn->country : "??");
	ui_format_sanitize(cells[3], 128, ui_asn_display_name(asn->asn, asn->org, asn_aliases));
	ui_format_count(cells[4], 128, asn->sources);
	ui_format_count(cells[5], 128, asn->active5);
	ui_format_count(cells[6], 128, asn->packets);
	ui_format_ratio(cells[7], 128, asn->sources != 0 ?
	    (double)asn->packets / (double)asn->sources : 0.0, asn->sources != 0);
	ui_format_percent(cells[8], 128, total != 0 ?
	    100.0 * (double)asn->packets / (double)total : 0.0, total != 0);
}

static void
page2_diagnostics(const struct analysis_result *snapshot, uint64_t unknown, uint64_t failures)
{
	char value[32];
	static const char *const labels[] = {"Unknown sources", "Allocation failures", "Malformed rows", "Unrouted rows"};
	const uint64_t values[] = {unknown, failures, snapshot != NULL ? snapshot->asn_malformed_rows : 0,
	    snapshot != NULL ? snapshot->asn_unrouted_rows : 0};
	for (int i = 0; i < 4; i++) {
		ui_format_count(value, sizeof(value), values[i]);
		page1_pair(labels[i], value, NULL, NULL);
	}
}

/* One organization field is at most 127 bytes. A fixed 1024-byte caller buffer
 * preserves all escaped tokens, and viewport paging never truncates that text.
 */
static void
page2_original(const char *original)
{
	char escaped[1024], line[512];
	size_t pos = 0, used, token, width = terminal_width > 2 ? (size_t)terminal_width - 2 : 1;
	live_text("Original organization (escaped bytes, not the cosmetic alias):");
	if (original[0] == '\0') { live_text("Unavailable: empty stored organization field."); return; }
	ui_format_original(escaped, sizeof(escaped), original);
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
page2_detail_window(struct live_frame *parent, struct live_frame *body)
{
	int height = terminal_height > 0 ? terminal_height : 24;
	int limit = height > 6 ? height - 6 : 0, count = page1_rows(body), shown = 0;
	size_t offset = asn_detail_scroll;
	char *line = body->data, *end, first[32], last[32], all[32];
	active_live_frame = parent;
	if (body->failed) { parent->failed = 1; free(body->data); return; }
	if (offset > (size_t)(count > limit ? count - limit : 0)) offset = (size_t)(count > limit ? count - limit : 0);
	asn_detail_scroll = offset;
	for (size_t i = 0; i < offset && line != NULL; i++) {
		end = strchr(line, '\n'); line = end != NULL ? end + 1 : NULL;
	}
	while (shown < limit && line != NULL && *line != '\0') {
		end = strchr(line, '\n'); if (end == NULL) break;
		*end = '\0'; live_frame_printf("%s\n", line); shown++; line = end + 1;
	}
	ui_format_count(first, sizeof(first), shown ? offset + 1 : 0);
	ui_format_count(last, sizeof(last), offset + (size_t)shown);
	ui_format_count(all, sizeof(all), (uint64_t)count);
	live_frame_printf("Detail lines %s-%s of %s%s\n", first, last, all, count > limit ? "; {/} scroll" : "");
	free(body->data);
}

static void
page2_detail(const struct analysis_result *snapshot, uint64_t total, uint64_t unknown, uint64_t failures)
{
	struct live_frame *parent = active_live_frame, body = {0};
	char cells[9][128], count[32];
	live_page_begin("ASN original detail");
	if (cached_asn_count == 0) { live_text("ASN rows unavailable/empty; no original organization is available."); return; }
	asn_row_offset %= (size_t)cached_asn_count;
	const struct live_asn *asn = &cached_asns[asn_row_offset];
	active_live_frame = &body;
	if (snapshot != NULL && !analysis_sources_complete(snapshot))
		live_text("N/A: source tracking incomplete; source-derived ASN totals are a retained subset.");
	page2_cells(asn, asn_row_offset, total, cells);
	page1_pair("ASN", cells[1], "Rank", cells[0]);
	ui_format_count(count, sizeof(count), (uint64_t)cached_asn_count);
	page1_pair("Cached ASN rows", count, NULL, NULL);
	page1_pair("Range CC", cells[2], "Name", ui_country_name(cells[2]));
	live_text("CC/MIXED is ASN range metadata, not physical geography.");
	if (asn_aliases) page1_pair("Cosmetic display name", cells[3], NULL, NULL);
	page1_pair("Sources", cells[4], "5m packets", cells[5]);
	page1_pair("Data", cells[6], "Share", cells[8]);
	page1_pair("Pkt/src", cells[7], NULL, NULL);
	live_text("Pkt/src = tracked data / sources; Share = all accounted data.");
	page2_original(asn->org);
	page2_diagnostics(snapshot, unknown, failures);
	page2_detail_window(parent, &body);
}

static void
page2_alternate(const struct analysis_result *snapshot)
{
	char id[32], label[64], count[32], first[32], shown_text[32], order[128];
	live_page_begin(asn_view == 1 ? "ASN data versions" : "ASN validation outcomes");
	snprintf(order, sizeof(order), "Sort: %s descending; same primary comparator", page2_sort_label());
	ui_format_layout(label, sizeof(label), order, (size_t)(terminal_width > 0 ? terminal_width : 80), 0, 0);
	live_text(label);
	if (snapshot == NULL) { live_text("N/A: waiting for immutable snapshot"); return; }
	if (!analysis_sources_complete(snapshot))
		live_text("N/A: source-derived ASN totals are a retained subset; validation outcomes are separate.");
	if (asn_view == 2) {
		live_text("Invalid% denominator: recognized UDP123, not only accounted data.");
		page1_validation("UNATTR", &snapshot->phase4.unattributable[ATTR_ASN]);
		live_text("ASN polling means/churn: N/A (not collected as ASN cohorts)");
	} else live_text("Data/version source counts overlap; Pkt/src uses tracked data.");
	int height = terminal_height > 0 ? terminal_height : 24, shown = 0;
	if (cached_asn_count != 0) asn_row_offset %= (size_t)cached_asn_count;
	else asn_row_offset = 0;
	for (size_t i = asn_row_offset; i < (size_t)cached_asn_count; i++) {
		struct live_frame group = {0}, *parent = active_live_frame;
		ui_format_integer(id, sizeof(id), cached_asns[i].asn, 0);
		snprintf(label, sizeof(label), "ASN %s", id);
		active_live_frame = &group;
		if (asn_view == 1) page1_versions(label, &cached_asns[i].versions, 1);
		else page1_validation(label, &cached_asns[i].validation);
		active_live_frame = parent;
		if (group.failed) { parent->failed = 1; free(group.data); break; }
		if (page1_rows(parent) + page1_rows(&group) > height - 3) {
			if (shown == 0) {
				page1_window_at(parent, &group, &asn_detail_scroll, "; {/} scroll; [/] ASN");
				return;
			}
			free(group.data); break;
		}
		live_frame_append(parent, group.data, group.length); free(group.data); shown++;
	}
	if (cached_asn_count == 0) live_text("No cached ASN rows.");
	ui_format_count(first, sizeof(first), shown ? asn_row_offset + 1 : 0);
	ui_format_count(shown_text, sizeof(shown_text), asn_row_offset + (size_t)shown);
	ui_format_count(count, sizeof(count), (uint64_t)cached_asn_count);
	live_frame_printf("ASN rows %s-%s of %s; [/] select; d original detail\n", first, shown_text, count);
}

static void
page2_primary(const struct analysis_result *snapshot, uint64_t total, uint64_t unknown, uint64_t failures)
{
	static const char *const labels[] = {"Rank", "ASN", "CC", "Network", "Sources", "5m packets", "Data", "Pkt/src", "Share"};
	static const int drop[] = {8, 7, 5, 2, 4, 6};
	int widths[] = {4, 3, 2, 8, 7, 7, 4, 7, 5};
	int sort = page2_sort_column(), omitted = 0, numeric = 0;
	int width = terminal_width > 0 ? terminal_width : 80, height = terminal_height > 0 ? terminal_height : 24;
	char cells[9][128], line[1024], headers[9][32], count[32], concentration[3][32];
	const char *header_values[9];
	live_page_begin("NETWORK TRAFFIC");
	ui_format_count(count, sizeof(count), snapshot != NULL ? snapshot->asn_total : 0);
	int complete = snapshot != NULL && analysis_sources_complete(snapshot) &&
	    snapshot->asn_tracking_alloc_failures == 0 && snapshot->asn_count == snapshot->asn_total && total != 0;
	for (int i = 0; i < 3; i++) ui_format_percent(concentration[i], sizeof(concentration[i]), complete ?
	    100.0 * (double)snapshot->asn_concentration[i] / (double)total : 0.0, complete);
	page1_pair("ASNs (retained aggregates)", snapshot != NULL ? count : "N/A", "Known top3 data share", concentration[0]);
	if (complete) page1_pair("Known top5 data share", concentration[1], "top10", concentration[2]);
	else live_text("ASN concentration N/A (no accounted data or complete ASN snapshot)");
	live_frame_printf("Sort: %s descending | %s\n", page2_sort_label(),
	    asn_aliases ? "n: cosmetic names ON" : "n: cosmetics OFF; stored text");
	live_text("Share: accounted data; Pkt/src: tracked data / sources.");
	live_text("5m packets: accounted packets in the last five minutes.");
	if (snapshot == NULL) live_text("N/A: waiting for immutable ASN snapshot");
	else if ((size_t)cached_asn_count < snapshot->asn_count)
		live_text("ASN display cache unavailable (allocation/capacity); snapshot unchanged.");
	else if (snapshot->asn_count < snapshot->asn_total) {
		ui_format_count(cells[0], 128, snapshot->asn_count);
		page1_pair("Partial ASN snapshot", cells[0], "retained", count);
	}
	if (failures != 0) live_text("ASN allocation failures recorded; d detail for exact counts.");
	if (snapshot != NULL && !analysis_sources_complete(snapshot))
		live_text("N/A: source tracking incomplete; source-derived ASN totals are a retained subset.");
	for (int c = 0; c < 9; c++) {
		snprintf(headers[c], sizeof(headers[c]), "%s%s", labels[c], c == sort ? "*" : "");
		header_values[c] = headers[c];
		if ((int)strlen(headers[c]) > widths[c]) widths[c] = (int)strlen(headers[c]);
	}
	for (int i = 0; i < cached_asn_count; i++) {
		page2_cells(&cached_asns[i], (size_t)i, total, cells);
		for (int c = 0; c < 9; c++) if (c != 3 && (int)strlen(cells[c]) > widths[c]) widths[c] = (int)strlen(cells[c]);
	}
	for (size_t i = 0; i < sizeof(drop) / sizeof(drop[0]) && page1_columns_width(widths, 9) > width; i++) {
		if (drop[i] == sort) continue;
		widths[drop[i]] = 0; omitted = 1;
	}
	if (page1_columns_width(widths, 9) > width) {
		widths[3] = 0; omitted = 1;
	}
	if (page1_columns_width(widths, 9) > width) {
		live_text("Exact numeric columns do not fit; d shows all values without rounding.");
		return;
	}
	int space = width - page1_columns_width(widths, 9);
	if (widths[3] != 0 && space > 0) { int network = widths[3] + space; widths[3] = network > 80 ? 80 : network; }
	space = width - page1_columns_width(widths, 9);
	if (widths[2] != 0 && space > 0) { int cc = widths[2] + space; widths[2] = cc > 20 ? 20 : cc; }
	if (widths[2] >= 7) {
		strlcpy(headers[2], "Country", sizeof(headers[2]));
		header_values[2] = headers[2];
	}
	if (omitted) live_text("Optional columns omitted for width; d complete values/original organization.");
	page1_table_row(line, sizeof(line), header_values, widths, 9, 499);
	active_live_frame->sort_row = (size_t)page1_rows(active_live_frame);
	for (int c = 0; c < sort; c++) if (widths[c] != 0) numeric += widths[c] + 1;
	active_live_frame->sort_start = (size_t)(numeric + widths[sort] - (int)strlen(headers[sort]));
	active_live_frame->sort_length = strlen(headers[sort]);
	live_text(line);
	if (cached_asn_count != 0) asn_row_offset %= (size_t)cached_asn_count;
	else asn_row_offset = 0;
	int available = height - 3 - page1_rows(active_live_frame), shown = 0;
	if (available < 0) available = 0;
	active_live_frame->focus_row = (size_t)page1_rows(active_live_frame);
	active_live_frame->focus_row_set = cached_asn_count != 0;
	for (size_t i = asn_row_offset; i < (size_t)cached_asn_count && shown < available; i++, shown++) {
		page2_cells(&cached_asns[i], i, total, cells);
		const char *name = ui_country_name(cells[2]);
		const char *values[] = {cells[0], cells[1], widths[2] >= 7 && strlen(name) <= (size_t)widths[2] ? name : cells[2],
		    cells[3], cells[4], cells[5], cells[6], cells[7], cells[8]};
		page1_table_row(line, sizeof(line), values, widths, 9, 499); live_text(line);
	}
	if (cached_asn_count == 0) live_text(snapshot == NULL ? "ASN rows unavailable." : "No cached ASN rows.");
	ui_format_count(cells[0], 128, shown ? asn_row_offset + 1 : 0);
	ui_format_count(cells[1], 128, asn_row_offset + (size_t)shown);
	ui_format_count(cells[2], 128, (uint64_t)cached_asn_count);
	live_frame_printf("ASN rows %s-%s of %s; [/] select; d detail\n", cells[0], cells[1], cells[2]);
	if (height - 2 - page1_rows(active_live_frame) >= 4) page2_diagnostics(snapshot, unknown, failures);
}

static void
render_page2(const struct analysis_result *snapshot, uint64_t total, uint64_t unknown, uint64_t failures)
{
	if (asn_detail_visible) page2_detail(snapshot, total, unknown, failures);
	else if (asn_view != 0) page2_alternate(snapshot);
	else page2_primary(snapshot, total, unknown, failures);
}

#endif
