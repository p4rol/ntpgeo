#include "ui_render.h"

static int
networks_sort_column(struct ui_render_context *ctx)
{
	(void)ctx;
	return ctx->ui->sort_mode == ASN_SORT_SOURCES ? 4 : ctx->ui->sort_mode == ASN_SORT_ACTIVE5 ? 5 :
	    ctx->ui->sort_mode == ASN_SORT_PACKET_SOURCE ? 11 : ctx->ui->sort_mode == ASN_SORT_SHARE ? 12 : 6;
}

static const char *
networks_sort_label(struct ui_render_context *ctx)
{
	(void)ctx;
	static const char *const labels[] = {"Rank", "ASN", "CC", "Network", "SOURCES", "ACTIVE5", "DATA",
	    "NTPv1", "NTPv2", "NTPv3", "NTPv4", "PKT/SRC", "SHARE"};
	return labels[networks_sort_column(ctx)];
}

void
networks_cells(struct ui_render_context *ctx, const struct live_asn *asn, size_t rank, uint64_t total, char cells[NETWORKS_CELLS][128])
{
	(void)ctx;
	ui_format_count(cells[0], 128, rank + 1);
	ui_format_integer(cells[1], 128, asn->asn, 0);
	ui_format_sanitize(cells[2], 128, asn->multi_country ? "MIXED" : asn->country[0] ? asn->country : "??");
	ui_format_sanitize(cells[3], 128, ui_asn_display_name(asn->asn, asn->org, ctx->ui->aliases_enabled));
	ui_format_count(cells[4], 128, asn->sources);
	ui_format_count(cells[5], 128, asn->active5);
	ui_format_count(cells[6], 128, asn->packets);
	ui_format_ratio(cells[7], 128, asn->sources != 0 ?
	    (double)asn->packets / (double)asn->sources : 0.0, asn->sources != 0);
	ui_format_percent(cells[8], 128, total != 0 ?
	    100.0 * (double)asn->packets / (double)total : 0.0, total != 0);
	for (int v = 1; v <= 4; v++) ui_format_count(cells[8 + v], 128, asn->versions.packets[v]);
}

static void
networks_diagnostics(struct ui_render_context *ctx, const struct analysis_result *snapshot, uint64_t unknown, uint64_t failures)
{
	(void)ctx;
	char value[32];
	static const char *const labels[] = {"Unknown sources", "Allocation failures", "Malformed rows", "Unrouted rows"};
	const uint64_t values[] = {unknown, failures, snapshot != NULL ? snapshot->asn_malformed_rows : 0,
	    snapshot != NULL ? snapshot->asn_unrouted_rows : 0};
	for (int i = 0; i < 4; i++) {
		ui_format_count(value, sizeof(value), values[i]);
		ui_pair(ctx, labels[i], value, NULL, NULL);
	}
}

void
networks_original(struct ui_render_context *ctx, const char *original)
{
	(void)ctx;
	char escaped[1024], line[512];
	size_t pos = 0, used, token, width = ctx->view->environment.width > 2 ? (size_t)ctx->view->environment.width - 2 : 1;
	live_text(ctx, "Original organization (escaped bytes, not the cosmetic alias):");
	if (original[0] == '\0') { live_text(ctx, "Unavailable: empty stored organization field."); return; }
	ui_format_original(escaped, sizeof(escaped), original);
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
networks_detail_window(struct ui_render_context *ctx, struct live_frame *parent, struct live_frame *body)
{
	(void)ctx;
	int height = ctx->view->environment.height > 0 ? ctx->view->environment.height : 24;
	int limit = height > 6 ? height - 6 : 0, count = ui_rows(ctx, body), shown = 0;
	size_t offset = ctx->ui->asn_detail_scroll;
	char *line = body->data, *end, first[32], last[32], all[32];
	ctx->frame = parent;
	if (body->failed) { parent->failed = 1; free(body->data); return; }
	if (offset > (size_t)(count > limit ? count - limit : 0)) offset = (size_t)(count > limit ? count - limit : 0);
	ctx->ui->asn_detail_scroll = offset;
	for (size_t i = 0; i < offset && line != NULL; i++) {
		end = strchr(line, '\n'); line = end != NULL ? end + 1 : NULL;
	}
	while (shown < limit && line != NULL && *line != '\0') {
		end = strchr(line, '\n'); if (end == NULL) break;
		*end = '\0'; live_frame_printf(ctx, "%s\n", line); shown++; line = end + 1;
	}
	ui_format_count(first, sizeof(first), shown ? offset + 1 : 0);
	ui_format_count(last, sizeof(last), offset + (size_t)shown);
	ui_format_count(all, sizeof(all), (uint64_t)count);
	live_frame_printf(ctx, "Detail lines %s-%s of %s%s\n", first, last, all, count > limit ? "; {/} scroll" : "");
	free(body->data);
}

static void
networks_detail(struct ui_render_context *ctx, const struct analysis_result *snapshot, uint64_t total, uint64_t unknown, uint64_t failures)
{
	(void)ctx;
	struct live_frame *parent = ctx->frame, body = {0};
	char cells[NETWORKS_CELLS][128], count[32];
	live_page_begin(ctx, "ASN original detail");
	if (ctx->view->networks.count == 0) { live_text(ctx, "ASN rows unavailable/empty; no original organization is available."); return; }
	ctx->ui->asn_row_offset %= (size_t)ctx->view->networks.count;
	const struct live_asn *asn = &ctx->view->networks.rows[ctx->ui->asn_row_offset];
	ctx->frame = &body;
	if (snapshot != NULL && !analysis_sources_complete(snapshot))
		live_text(ctx, "N/A: source tracking incomplete; source-derived ASN totals are a retained subset.");
	networks_cells(ctx, asn, ctx->ui->asn_row_offset, total, cells);
	ui_pair(ctx, "ASN", cells[1], "Rank", cells[0]);
	ui_format_count(count, sizeof(count), (uint64_t)ctx->view->networks.count);
	ui_pair(ctx, "Cached ASN rows", count, NULL, NULL);
	ui_pair(ctx, "Range CC", cells[2], "Name", ui_country_name(cells[2]));
	live_text(ctx, "CC/MIXED is ASN range metadata, not physical geography.");
	if (ctx->ui->aliases_enabled) ui_pair(ctx, "Cosmetic display name", cells[3], NULL, NULL);
	ui_pair(ctx, "Sources", cells[4], "5m packets", cells[5]);
	ui_pair(ctx, "Data", cells[6], "Share", cells[8]);
	ui_pair(ctx, "Pkt/src", cells[7], NULL, NULL);
	live_text(ctx, "Pkt/src = tracked data / sources; Share = all accounted data.");
	ui_version_rows(ctx, "By NTP version:", &asn->versions, 1);
	networks_original(ctx, asn->org);
	networks_diagnostics(ctx, snapshot, unknown, failures);
	networks_detail_window(ctx, parent, &body);
}

/* The search status line shared by the network table and the version table. */
static void
networks_search_status(struct ui_render_context *ctx, const struct analysis_result *snapshot)
{
	char shown_rows[32], all_rows[32], summary[128];
	if (ctx->ui->search_editing != UI_PAGE_NETWORKS && ui_context_search(ctx->ui, UI_PAGE_NETWORKS) == NULL) return;
	ui_format_count(shown_rows, sizeof(shown_rows), (uint64_t)ctx->view->networks.count);
	ui_format_count(all_rows, sizeof(all_rows), snapshot != NULL ? snapshot->asn_count : 0);
	snprintf(summary, sizeof(summary), "%s of %s networks match", shown_rows, all_rows);
	ui_search_status(ctx, summary);
}

static void
networks_version_identity(struct ui_render_context *ctx, const void *data, size_t index,
    char cells[UI_VERSION_IDS][128], const struct version_stats **stats, uint64_t *total)
{
	const struct live_asn *asn = (const struct live_asn *)data + index;
	ui_format_count(cells[0], 128, (uint64_t)index + 1);
	ui_format_integer(cells[1], 128, asn->asn, 0);
	ui_format_sanitize(cells[2], 128, asn->multi_country ? "MIXED" : asn->country[0] ? asn->country : "??");
	ui_format_sanitize(cells[3], 128, ui_asn_display_name(asn->asn, asn->org, ctx->ui->aliases_enabled));
	*stats = &asn->versions;
	*total = asn->packets;
}

/* One row per network, in the selected sort order: addresses using each NTP
 * version and the share of packets from versions 1 to 3. */
static void
networks_versions(struct ui_render_context *ctx, const struct analysis_result *snapshot)
{
	static const char *const headers[] = {"Rank", "ASN", "CC", "Network"};
	int complete = snapshot != NULL && analysis_sources_complete(snapshot);
	const struct ui_version_layout layout = {.headers = headers, .ids = 4, .numeric_ids = 3,
	    .name = 3, .fallback = -1, .optional = 2, .sources_complete = 1, /* Pkt/src as in the main table */
	    .empty = ui_context_search(ctx->ui, UI_PAGE_NETWORKS) != NULL ? "No networks match the search." : "No cached ASN rows.",
	    .not_shown = "Networks not shown", .data = ctx->view->networks.rows, .identity = networks_version_identity};
	live_page_begin(ctx, "ASN NTP versions");
	networks_search_status(ctx, snapshot);
	live_frame_printf(ctx, "Sort: %s descending | Addresses seen using each NTP version\n", networks_sort_label(ctx));
	live_text(ctx, "Old ver% = share of a network's data packets sent as NTPv1 to NTPv3.");
	if (snapshot == NULL) { live_text(ctx, "N/A: waiting for immutable snapshot"); return; }
	if (!complete) live_text(ctx, "N/A: source tracking incomplete; address counts are a retained subset.");
	ui_version_table(ctx, &layout, (size_t)ctx->view->networks.count, &ctx->ui->asn_row_offset);
}

void
networks_alternate(struct ui_render_context *ctx, const struct analysis_result *snapshot)
{
	(void)ctx;
	char id[32], label[64], count[32], first[32], shown_text[32], order[128];
	if (ctx->ui->asn_view == 1) { networks_versions(ctx, snapshot); return; }
	live_page_begin(ctx, "ASN validation outcomes");
	snprintf(order, sizeof(order), "Sort: %s descending; same primary comparator", networks_sort_label(ctx));
	ui_format_layout(label, sizeof(label), order, (size_t)(ctx->view->environment.width > 0 ? ctx->view->environment.width : 80), 0, 0);
	live_text(ctx, label);
	if (snapshot == NULL) { live_text(ctx, "N/A: waiting for immutable snapshot"); return; }
	if (!analysis_sources_complete(snapshot))
		live_text(ctx, "N/A: source-derived ASN totals are a retained subset; validation outcomes are separate.");
	live_text(ctx, "Invalid% denominator: recognized UDP123, not only accounted data.");
	ui_validation_rows(ctx, "UNATTR", &snapshot->phase4.unattributable[ATTR_ASN]);
	live_text(ctx, "ASN polling means/churn: N/A (not collected as ASN cohorts)");
	int height = ctx->view->environment.height > 0 ? ctx->view->environment.height : 24, shown = 0;
	if (ctx->view->networks.count != 0) ctx->ui->asn_row_offset %= (size_t)ctx->view->networks.count;
	else ctx->ui->asn_row_offset = 0;
	for (size_t i = ctx->ui->asn_row_offset; i < (size_t)ctx->view->networks.count; i++) {
		struct live_frame group = {0}, *parent = ctx->frame;
		ui_format_integer(id, sizeof(id), ctx->view->networks.rows[i].asn, 0);
		snprintf(label, sizeof(label), "ASN %s", id);
		ctx->frame = &group;
		ui_validation_rows(ctx, label, &ctx->view->networks.rows[i].validation);
		ctx->frame = parent;
		if (group.failed) { parent->failed = 1; free(group.data); break; }
		if (ui_rows(ctx, parent) + ui_rows(ctx, &group) > height - 3) {
			if (shown == 0) {
				ui_window_at(ctx, parent, &group, &ctx->ui->asn_detail_scroll, "; {/} scroll; [/] ASN");
				return;
			}
			free(group.data); break;
		}
		live_frame_append(ctx, parent, group.data, group.length); free(group.data); shown++;
	}
	if (ctx->view->networks.count == 0) live_text(ctx, "No cached ASN rows.");
	ui_format_count(first, sizeof(first), shown ? ctx->ui->asn_row_offset + 1 : 0);
	ui_format_count(shown_text, sizeof(shown_text), ctx->ui->asn_row_offset + (size_t)shown);
	ui_format_count(count, sizeof(count), (uint64_t)ctx->view->networks.count);
	live_frame_printf(ctx, "ASN rows %s-%s of %s; [/] select; d original detail\n", first, shown_text, count);
}

static void
networks_primary(struct ui_render_context *ctx, const struct analysis_result *snapshot, uint64_t total, uint64_t unknown, uint64_t failures)
{
	(void)ctx;
	static const char *const labels[] = {"Rank", "ASN", "CC", "Network", "Sources", "5m packets", "Data",
	    "NTPv1", "NTPv2", "NTPv3", "NTPv4", "Pkt/src", "Share"};
	/* Table column -> networks_cells index: the version counts sit beside Data. */
	static const int cell[] = {0, 1, 2, 3, 4, 5, 6, 9, 10, 11, 12, 7, 8};
	static const int drop[] = {12, 11, 5, 2, 7, 8, 9, 10, 4, 6};
	int widths[] = {4, 3, 2, 8, 7, 7, 4, 5, 5, 5, 5, 7, 5};
	int sort = networks_sort_column(ctx), omitted = 0, numeric = 0;
	int width = ctx->view->environment.width > 0 ? ctx->view->environment.width : 80, height = ctx->view->environment.height > 0 ? ctx->view->environment.height : 24;
	char cells[NETWORKS_CELLS][128], line[1024], headers[13][32], count[32], concentration[3][32];
	const char *header_values[13];
	live_page_begin(ctx, "NETWORK TRAFFIC");
	networks_search_status(ctx, snapshot);
	ui_format_count(count, sizeof(count), snapshot != NULL ? snapshot->asn_total : 0);
	int complete = snapshot != NULL && analysis_sources_complete(snapshot) &&
	    snapshot->asn_tracking_alloc_failures == 0 && snapshot->asn_count == snapshot->asn_total && total != 0;
	for (int i = 0; i < 3; i++) ui_format_percent(concentration[i], sizeof(concentration[i]), complete ?
	    100.0 * (double)snapshot->asn_concentration[i] / (double)total : 0.0, complete);
	ui_pair(ctx, "ASNs (retained aggregates)", snapshot != NULL ? count : "N/A", "Known top3 data share", concentration[0]);
	if (complete) ui_pair(ctx, "Known top5 data share", concentration[1], "top10", concentration[2]);
	else live_text(ctx, "ASN concentration N/A (no accounted data or complete ASN snapshot)");
	live_frame_printf(ctx, "Sort: %s descending | %s\n", networks_sort_label(ctx),
	    ctx->ui->aliases_enabled ? "n: cosmetic names ON" : "n: cosmetics OFF; stored text");
	live_text(ctx, "Share: accounted data; Pkt/src: tracked data / sources.");
	live_text(ctx, "5m packets: accounted packets in the last five minutes.");
	if (snapshot == NULL) live_text(ctx, "N/A: waiting for immutable ASN snapshot");
	else if (ui_context_search(ctx->ui, UI_PAGE_NETWORKS) == NULL && (size_t)ctx->view->networks.count < snapshot->asn_count)
		live_text(ctx, "ASN display cache unavailable (allocation/capacity); snapshot unchanged.");
	else if (snapshot->asn_count < snapshot->asn_total) {
		ui_format_count(cells[0], 128, snapshot->asn_count);
		ui_pair(ctx, "Partial ASN snapshot", cells[0], "retained", count);
	}
	if (failures != 0) live_text(ctx, "ASN allocation failures recorded; d detail for exact counts.");
	if (snapshot != NULL && !analysis_sources_complete(snapshot))
		live_text(ctx, "N/A: source tracking incomplete; source-derived ASN totals are a retained subset.");
	for (int c = 0; c < 13; c++) {
		snprintf(headers[c], sizeof(headers[c]), "%s%s", labels[c], c == sort ? "*" : "");
		header_values[c] = headers[c];
		if ((int)strlen(headers[c]) > widths[c]) widths[c] = (int)strlen(headers[c]);
	}
	for (int i = 0; i < ctx->view->networks.count; i++) {
		networks_cells(ctx, &ctx->view->networks.rows[i], (size_t)i, total, cells);
		for (int c = 0; c < 13; c++) if (c != 3 && (int)strlen(cells[cell[c]]) > widths[c]) widths[c] = (int)strlen(cells[cell[c]]);
	}
	for (size_t i = 0; i < sizeof(drop) / sizeof(drop[0]) && ui_columns_width(ctx, widths, 13) > width; i++) {
		if (drop[i] == sort) continue;
		widths[drop[i]] = 0; omitted = 1;
	}
	if (ui_columns_width(ctx, widths, 13) > width) {
		widths[3] = 0; omitted = 1;
	}
	if (ui_columns_width(ctx, widths, 13) > width) {
		live_text(ctx, "Exact numeric columns do not fit; d shows all values without rounding.");
		return;
	}
	int space = width - ui_columns_width(ctx, widths, 13);
	if (widths[3] != 0 && space > 0) { int network = widths[3] + space; widths[3] = network > 80 ? 80 : network; }
	space = width - ui_columns_width(ctx, widths, 13);
	if (widths[2] != 0 && space > 0) { int cc = widths[2] + space; widths[2] = cc > 20 ? 20 : cc; }
	if (widths[2] >= 7) {
		strlcpy(headers[2], "Country", sizeof(headers[2]));
		header_values[2] = headers[2];
	}
	if (omitted) live_text(ctx, "Optional columns omitted for width; d complete values/original organization.");
	ui_table_row(ctx, line, sizeof(line), header_values, widths, 13, 8179);
	ctx->frame->sort_row = (size_t)ui_rows(ctx, ctx->frame);
	for (int c = 0; c < sort; c++) if (widths[c] != 0) numeric += widths[c] + 1;
	ctx->frame->sort_start = (size_t)(numeric + widths[sort] - (int)strlen(headers[sort]));
	ctx->frame->sort_length = strlen(headers[sort]);
	live_text(ctx, line);
	if (ctx->view->networks.count != 0) ctx->ui->asn_row_offset %= (size_t)ctx->view->networks.count;
	else ctx->ui->asn_row_offset = 0;
	int available = height - 3 - ui_rows(ctx, ctx->frame), shown = 0;
	if (available < 0) available = 0;
	ctx->frame->focus_row = (size_t)ui_rows(ctx, ctx->frame);
	ctx->frame->focus_row_set = ctx->view->networks.count != 0;
	for (size_t i = ctx->ui->asn_row_offset; i < (size_t)ctx->view->networks.count && shown < available; i++, shown++) {
		networks_cells(ctx, &ctx->view->networks.rows[i], i, total, cells);
		const char *name = ui_country_name(cells[2]);
		const char *values[] = {cells[0], cells[1], widths[2] >= 7 && strlen(name) <= (size_t)widths[2] ? name : cells[2],
		    cells[3], cells[4], cells[5], cells[6], cells[9], cells[10], cells[11], cells[12], cells[7], cells[8]};
		ui_table_row(ctx, line, sizeof(line), values, widths, 13, 8179); live_text(ctx, line);
	}
	if (ctx->view->networks.count == 0) live_text(ctx, snapshot == NULL ? "ASN rows unavailable." : ui_context_search(ctx->ui, UI_PAGE_NETWORKS) != NULL ? "No networks match the search." : "No cached ASN rows.");
	ui_format_count(cells[0], 128, shown ? ctx->ui->asn_row_offset + 1 : 0);
	ui_format_count(cells[1], 128, ctx->ui->asn_row_offset + (size_t)shown);
	ui_format_count(cells[2], 128, (uint64_t)ctx->view->networks.count);
	live_frame_printf(ctx, "ASN rows %s-%s of %s; [/] select; d detail\n", cells[0], cells[1], cells[2]);
	if (height - 2 - ui_rows(ctx, ctx->frame) >= 4) networks_diagnostics(ctx, snapshot, unknown, failures);
}

void
render_page2(struct ui_render_context *ctx, const struct analysis_result *snapshot, uint64_t total, uint64_t unknown, uint64_t failures)
{
	(void)ctx;
	if (ctx->ui->asn_detail_visible) networks_detail(ctx, snapshot, total, unknown, failures);
	else if (ctx->ui->asn_view != 0) networks_alternate(ctx, snapshot);
	else networks_primary(ctx, snapshot, total, unknown, failures);
}

int
ui_page_networks_render(struct ui_render_context *ctx)
{
	const struct ui_networks_view *v = &ctx->view->networks;
	render_page2(ctx, ctx->view->analysis, v->total, v->unknown, v->allocation_failures);
	return ctx->frame->failed ? -1 : 0;
}
