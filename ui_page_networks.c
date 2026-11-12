#include <limits.h>

#include "ui_render.h"
#include "peeringdb.h"

/* The Networks table's columns, in order; s, S and r sort on them. */
enum {
	NETWORKS_NAME_MAX = 60,
	NETWORKS_COUNTRY_MAX = 20,
	NETWORKS_COLUMNS = 14,
	/* Rank and ASN, then everything after Registry name, right-aligned. */
	NETWORKS_ROW_NUMERIC = 0x1 | 0x8 | (0x1ffU << 6),
	/* The same, for the sorted header: there is no Registry name. */
	NETWORKS_SORT_NUMERIC = 0x1 | 0x8 | (0x1ffU << 5)
};
static const char *const network_labels[] = {"Rank", "CC", "Country", "ASN",
    "Network", "Addresses", "Active 5m", "Packets", "NTPv1", "NTPv2",
    "NTPv3", "NTPv4", "Pkts/addr", "Share"};

/* The name column says whose name it is showing: n, the registry's. */
static const char *
networks_column(const struct ui_render_context *ctx)
{
	return ctx->ui->aliases_enabled || ctx->ui->asn_groups_shown ?
	    "Network" :
	    "Registry name";
}

/* A row's name; an organization's says how many networks it holds. */
static void
networks_name(struct ui_render_context *ctx, const struct live_asn *asn,
    size_t row, char *out, size_t size)
{
	char name[128];
	uint32_t networks = ui_context_group_size(ctx->ui, row);

	ui_format_sanitize(name, sizeof(name),
	    ui_context_row_name(ctx->ui, asn));
	if (networks < 2)
		strlcpy(out, name, size);
	else
		snprintf(out, size, "%s (%u networks)", name,
		    (unsigned int)networks);
}

/* The identity columns of every view: Rank, CC, Country, ASN and name. */
static void
networks_ids(struct ui_render_context *ctx, const struct live_asn *asn,
    size_t index, char cells[UI_VERSION_IDS][128])
{
	ui_format_count(cells[0], 128, ui_context_network_rank(ctx->ui, index));
	ui_format_sanitize(cells[1], 128,
	    asn->multi_country  ? "MIXED" :
		asn->country[0] ? asn->country :
				  "??");
	strlcpy(cells[2], ui_country_name(cells[1]), 128);
	ui_format_integer(cells[3], 128, asn->asn, 0);
	networks_name(ctx, asn, index, cells[4], 128);
}

void
networks_cells(struct ui_render_context *ctx, const struct live_asn *asn,
    size_t rank, uint64_t total, char cells[NETWORKS_CELLS][128])
{
	int v;
	ui_format_count(cells[0], 128, ui_context_network_rank(ctx->ui, rank));
	ui_format_integer(cells[1], 128, asn->asn, 0);
	ui_format_sanitize(cells[2], 128,
	    asn->multi_country  ? "MIXED" :
		asn->country[0] ? asn->country :
				  "??");
	networks_name(ctx, asn, rank, cells[3], 128);
	ui_format_count(cells[4], 128, asn->sources);
	ui_format_count(cells[5], 128, asn->active5);
	ui_format_count(cells[6], 128, asn->packets);
	/* The last 24 hours' packets over the last 24 hours' addresses. */
	ui_format_ratio(cells[7], 128,
	    asn->sources != 0 ?
		(double)day_ring_packets(asn->day) / (double)asn->sources :
		0.0,
	    asn->sources != 0);
	ui_format_percent(cells[8], 128,
	    total != 0 ? 100.0 * (double)asn->packets / (double)total : 0.0,
	    total != 0);
	for (v = 1; v <= 4; v++)
		ui_format_count(cells[8 + v], 128, asn->versions.packets[v]);
}

static void
networks_diagnostics(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, uint64_t unknown, uint64_t failures)
{
	int i;
	char value[32];
	static const char *const labels[] = {"Addresses with no network",
	    "Allocation failures", "Malformed rows", "Unrouted rows"};
	const uint64_t values[] = {unknown, failures,
	    snapshot != NULL ? snapshot->asn_malformed_rows : 0,
	    snapshot != NULL ? snapshot->asn_unrouted_rows : 0};
	for (i = 0; i < 4; i++) {
		ui_format_count(value, sizeof(value), values[i]);
		ui_pair(ctx, labels[i], value, NULL, NULL);
	}
}

void
networks_original(struct ui_render_context *ctx, const char *original)
{
	char escaped[1024], line[512];
	size_t pos = 0, used, token,
	       width = ctx->view->environment.width > 2 ?
	    (size_t)ctx->view->environment.width - 2 :
	    1;
	live_text(ctx,
	    "Original organisation (escaped bytes, not the cosmetic alias):");
	if (original[0] == '\0') {
		live_text(ctx, "Unavailable: empty stored organisation field.");
		return;
	}
	ui_format_original(escaped, sizeof(escaped), original);
	while (escaped[pos] != '\0') {
		used = 0;
		while (escaped[pos] != '\0') {
			token = escaped[pos] == '\\' ?
			    (escaped[pos + 1] == 'x' ? 4 : 2) :
			    1;
			if (used + token > width ||
			    used + token >= sizeof(line))
				break;
			memcpy(line + used, escaped + pos, token);
			used += token;
			pos += token;
		}
		if (used == 0)
			break;
		line[used] = '\0';
		live_frame_printf(ctx, "  %s\n", line);
	}
}

static void
networks_detail_window(struct ui_render_context *ctx, struct live_frame *parent,
    struct live_frame *body)
{
	int height;
	size_t i;
	height = ctx->view->environment.height > 0 ?
	    ctx->view->environment.height :
	    24;
	int limit = height > 6 ? height - 6 : 0, count = ui_rows(ctx, body),
	    shown = 0;
	size_t offset = ctx->ui->asn_detail_scroll;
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
	ctx->ui->asn_detail_scroll = offset;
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
		shown++;
		line = end + 1;
	}
	ui_format_count(first, sizeof(first), shown ? offset + 1 : 0);
	ui_format_count(last, sizeof(last), offset + (size_t)shown);
	ui_format_count(all, sizeof(all), (uint64_t)count);
	live_frame_printf(ctx, "Detail lines %s-%s of %s%s\n", first, last, all,
	    count > limit ? "; arrows scroll" : "");
	free(body->data);
}

static void networks_kinds(struct ui_render_context *, const struct live_asn *);
static void networks_registry_share(struct ui_render_context *,
    const struct live_asn *);

static int
member_order(const void *a, const void *b)
{
	const struct live_asn *x = *(const struct live_asn *const *)a;
	const struct live_asn *y = *(const struct live_asn *const *)b;

	if (x->packets != y->packets)
		return x->packets > y->packets ? -1 : 1;
	return x->asn < y->asn ? -1 : x->asn > y->asn;
}

/* An organization's networks, busiest first, each with its figures. */
static void
networks_members(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, const struct live_asn *group,
    uint64_t total)
{
	const struct live_asn **members;
	uint32_t org = ui_context_network_org(ctx->ui, group->asn);
	char name[128], packets[32], share[32];
	size_t i, n = 0;

	if (snapshot == NULL || org == 0)
		return;
	members = calloc(snapshot->asn_count, sizeof(*members));
	if (members == NULL) {
		live_text(ctx, "The organisation's networks: out of memory.");
		return;
	}
	for (i = 0; i < snapshot->asn_count; i++)
		if (ui_context_network_org(ctx->ui, snapshot->asns[i].asn) ==
			org &&
		    ui_context_network_shown(ctx->ui, &snapshot->asns[i]))
			members[n++] = &snapshot->asns[i];
	qsort(members, n, sizeof(*members), member_order);
	live_text(ctx, "Networks in this organisation:");
	for (i = 0; i < n; i++) {
		ui_format_sanitize(name, sizeof(name),
		    ui_context_network_name(ctx->ui, members[i]->asn,
			members[i]->org));
		ui_format_count(packets, sizeof(packets), members[i]->packets);
		ui_format_percent(share, sizeof(share),
		    total != 0 ?
			100.0 * (double)members[i]->packets / (double)total :
			0.0,
		    total != 0);
		live_frame_printf(ctx, "  AS%-10u %-40.40s %14s %8s\n",
		    (unsigned int)members[i]->asn, name, packets, share);
	}
	free(members);
}

static void
networks_detail(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, uint64_t total, uint64_t unknown,
    uint64_t failures)
{
	struct live_frame *parent = ctx->frame, body = {0};
	char cells[NETWORKS_CELLS][128], count[32];
	live_page_begin(ctx, "Network detail");
	if (ctx->view->networks.count == 0) {
		live_text(ctx, "No networks to show.");
		return;
	}
	ctx->ui->asn_row_offset %= (size_t)ctx->view->networks.count;
	const struct live_asn *asn =
	    &ctx->view->networks.rows[ctx->ui->asn_row_offset];
	ctx->frame = &body;
	if (snapshot != NULL && !analysis_sources_complete(snapshot))
		live_text(ctx,
		    "N/A: address tracking incomplete; address-based network "
		    "totals are a retained subset.");
	networks_cells(ctx, asn, ctx->ui->asn_row_offset, total, cells);
	uint32_t networks =
	    ui_context_group_size(ctx->ui, ctx->ui->asn_row_offset);
	if (networks > 1) {
		ui_pair(ctx, "Organisation", cells[3], "Rank", cells[0]);
		ui_pair(ctx, "Busiest ASN", cells[1], NULL, NULL);
	} else
		ui_pair(ctx, "ASN", cells[1], "Rank", cells[0]);
	ui_format_count(count, sizeof(count),
	    (uint64_t)ctx->view->networks.count);
	ui_pair(ctx, ctx->ui->asn_groups_shown ? "Rows listed" :
						 "Networks listed",
	    count, NULL, NULL);
	ui_pair(ctx, "Range CC", cells[2], "Name", ui_country_name(cells[2]));
	live_text(ctx,
	    "CC is where the network is registered (MIXED: several), not where "
	    "its users are.");
	if (ctx->ui->aliases_enabled)
		ui_pair(ctx, "Shown as", cells[3], NULL, NULL);
	ui_peeringdb_rows(ctx, asn->asn);
	ui_pair(ctx, "Addresses", cells[4], "Active 5m", cells[5]);
	ui_pair(ctx, "Packets", cells[6], "Share", cells[8]);
	ui_pair(ctx, "Pkts/addr", cells[7], NULL, NULL);
	networks_kinds(ctx, asn);
	networks_registry_share(ctx, asn);
	live_text(ctx,
	    "Pkts/addr = packets / addresses, both of the last 24 hours; Share "
	    "= part of all counted packets.");
	if (networks > 1)
		networks_members(ctx, snapshot, asn, total);
	ui_version_rows(ctx, "By NTP version:", &asn->versions, asn->day, 1);
	if (networks < 2)
		networks_original(ctx, asn->org);
	ui_outcome_rows(ctx,
	    "By validation outcome (UDP 123 packets):", &asn->validation);
	networks_diagnostics(ctx, snapshot, unknown, failures);
	networks_detail_window(ctx, parent, &body);
}

/* The search status line shared by the network table and the version table. */
static void
networks_search_status(struct ui_render_context *ctx,
    const struct analysis_result *snapshot)
{
	char shown_rows[32], all_rows[32], summary[128];
	if (ctx->ui->search_editing != UI_PAGE_NETWORKS &&
	    ui_context_search(ctx->ui, UI_PAGE_NETWORKS) == NULL)
		return;
	ui_format_count(shown_rows, sizeof(shown_rows),
	    (uint64_t)ctx->view->networks.count);
	ui_format_count(all_rows, sizeof(all_rows),
	    snapshot != NULL ? snapshot->asn_count : 0);
	snprintf(summary, sizeof(summary), "%s of %s networks match",
	    shown_rows, all_rows);
	ui_search_status(ctx, summary);
}

static void
networks_version_identity(struct ui_render_context *ctx, const void *data,
    size_t index, char cells[UI_VERSION_IDS][128], const uint64_t **day,
    const struct version_stats **stats, uint64_t *total)
{
	const struct live_asn *asn = (const struct live_asn *)data + index;
	networks_ids(ctx, asn, index, cells);
	*day = asn->day;
	*stats = &asn->versions;
	*total = asn->packets;
}

/*
 * One row per network, in the selected sort order: addresses using each NTP
 * version and the share of packets from versions 1 to 3.
 */
static void
networks_versions(struct ui_render_context *ctx,
    const struct analysis_result *snapshot)
{
	const char *const headers[] = {"Rank", "CC", "Country", "ASN",
	    networks_column(ctx)};
	const char *const all_headers[] = {"Rank", "CC", "Country", "ASN",
	    networks_column(ctx), "NTPv1", "NTPv2", "NTPv3", "NTPv4",
	    "Old ver%", "v1 Pkts/addr", "v2 Pkts/addr", "v3 Pkts/addr",
	    "v4 Pkts/addr"};
	int complete = snapshot != NULL && analysis_sources_complete(snapshot);
	const struct ui_version_layout layout = {.table =
						     UI_TABLE_NETWORK_VERSIONS,
	    .headers = headers,
	    .ids = 5,
	    .numeric_ids = 9,
	    .name = 4,
	    .fallback = -1,
	    .optional = 2,
	    .sources_complete = 1, /* Pkts/addr as in the main table */
	    .empty = ui_context_search(ctx->ui, UI_PAGE_NETWORKS) != NULL ?
		"No networks match the search." :
		"No networks yet.",
	    .not_shown = "Networks not shown",
	    .data = ctx->view->networks.rows,
	    .identity = networks_version_identity};
	live_page_begin(ctx, "Network NTP versions");
	networks_search_status(ctx, snapshot);
	live_text(ctx,
	    "Addresses seen using each NTP version; one address can use "
	    "several.");
	live_text(ctx,
	    "Old ver% = share of a network's packets sent as NTPv1 to NTPv3.");
	ui_sort_status(ctx, UI_TABLE_NETWORK_VERSIONS, all_headers);
	if (snapshot == NULL) {
		live_text(ctx, "N/A: waiting for immutable snapshot");
		return;
	}
	if (!complete)
		live_text(ctx,
		    "N/A: address tracking incomplete; address counts are a "
		    "retained subset.");
	ui_version_table(ctx, &layout, (size_t)ctx->view->networks.count,
	    &ctx->ui->asn_row_offset);
}

static void
networks_validation_identity(struct ui_render_context *ctx, const void *data,
    size_t index, char cells[UI_VERSION_IDS][128],
    const struct validation_stats **stats)
{
	const struct live_asn *asn = (const struct live_asn *)data + index;
	networks_ids(ctx, asn, index, cells);
	*stats = &asn->validation;
}

/* One row per network: its UDP 123 packets by validation outcome. */
void
networks_alternate(struct ui_render_context *ctx,
    const struct analysis_result *snapshot)
{
	const char *const headers[] = {"Rank", "CC", "Country", "ASN",
	    networks_column(ctx)};
	const char *const all_headers[] = {"Rank", "CC", "Country", "ASN",
	    networks_column(ctx), "UDP 123", "Data", "Control", "Private",
	    "Invalid", "Truncated", "Invalid%", "Valid%"};
	char line[256], total_text[32], invalid_text[32], percent[32],
	    truncated_text[32], unattributed[32];
	if (ctx->ui->asn_view == 1) {
		networks_versions(ctx, snapshot);
		return;
	}
	live_page_begin(ctx, "Network validation outcomes");
	networks_search_status(ctx, snapshot);
	if (snapshot == NULL) {
		live_text(ctx, "N/A: waiting for the first analysis.");
		return;
	}
	const struct validation_stats
	    *all = &snapshot->phase4.attributed[ATTR_ASN],
	    *none = &snapshot->phase4.unattributable[ATTR_ASN];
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
	snprintf(line, sizeof(line), "Not attributed to a network: %s packets",
	    unattributed);
	live_text(ctx, line);
	ui_sort_status(ctx, UI_TABLE_NETWORK_VALIDATION, all_headers);
	const struct ui_validation_layout layout =
	    {.table = UI_TABLE_NETWORK_VALIDATION,
		.headers = headers,
		.ids = 5,
		.numeric_ids = 9,
		.name = 4,
		.fallback = -1,
		.optional = 2,
		.empty = ui_context_search(ctx->ui, UI_PAGE_NETWORKS) != NULL ?
		    "No networks match the search." :
		    "No networks yet.",
		.not_shown = "Networks not shown",
		.data = ctx->view->networks.rows,
		.identity = networks_validation_identity};
	ui_validation_table(ctx, &layout, (size_t)ctx->view->networks.count,
	    &ctx->ui->asn_row_offset);
}

/* How much of the network's tracked packets come from address kinds. */
static void
networks_kinds(struct ui_render_context *ctx, const struct live_asn *asn)
{
	char share[32];

	if (ctx->ui->clouds == NULL)
		return;
	ui_format_percent(share, sizeof(share),
	    asn->packets ? 100.0 * (double)asn->cloud_packets /
		    (double)asn->packets :
			   0.0,
	    asn->packets != 0);
	ui_pair(ctx, "From address kinds", share, NULL, NULL);
}

/* The network's located packets registered in another country. */
static void
networks_registry_share(struct ui_render_context *ctx,
    const struct live_asn *asn)
{
	const struct analysis_result *snapshot = ctx->view->analysis;
	char share[32];

	if (snapshot == NULL || !snapshot->registry_loaded)
		return;
	ui_format_percent(share, sizeof(share),
	    asn->registry_known ? 100.0 * (double)asn->registry_elsewhere /
		    (double)asn->registry_known :
				  0.0,
	    asn->registry_known != 0);
	ui_pair(ctx, "Registered elsewhere", share, NULL, NULL);
}

/* The registry (IPtoASN) text of a row, or "" when it is the name shown. */
static void
networks_registry(struct ui_render_context *ctx, const struct live_asn *asn,
    char *out, size_t size)
{
	char registry[128];
	/* A group's registry text would be one network's. */
	if (ctx->ui->asn_groups_shown) {
		out[0] = '\0';
		return;
	}
	ui_format_sanitize(registry, sizeof(registry),
	    asn->org[0] ? asn->org : "unknown");
	ui_format_sanitize(out, size,
	    ui_context_network_name(ctx->ui, asn->asn, asn->org));
	if (strcmp(out, registry) == 0)
		out[0] = '\0';
	else
		strlcpy(out, registry, size);
}

/* What g did: grouped, or why not. */
static void
networks_grouping_status(struct ui_render_context *ctx)
{
	const struct peeringdb_table *names = ctx->ui->peeringdb;

	if (!ctx->ui->asn_grouped)
		return;
	if (names == NULL)
		live_text(ctx, "g: grouping needs the PeeringDB names (-p).");
	else if (names->columns < 8)
		live_text(ctx,
		    "g: this PeeringDB file has no organisations; its next "
		    "daily refresh adds them.");
	else
		live_text(ctx,
		    "g: one row per PeeringDB organisation (networks not in "
		    "PeeringDB alone); g again for networks.");
}

/* The networks table as it is laid out for this frame. */
struct networks_layout {
	int widths[NETWORKS_COLUMNS], row_widths[NETWORKS_COLUMNS + 1];
	int name_natural, registry_natural, registry, omitted;
	char headers[NETWORKS_COLUMNS][32];
	const char *header_values[NETWORKS_COLUMNS],
	    *row_headers[NETWORKS_COLUMNS + 1];
};

/* The page's title, and what the table above all needs saying. */
static void
networks_summary(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, uint64_t failures)
{
	char count[32], listed[128];

	live_page_begin(ctx, ctx->ui->asn_groups_shown ?
		"Network ranking by organisation" :
		"Network ranking");
	networks_search_status(ctx, snapshot);
	networks_grouping_status(ctx);
	ui_format_count(count, sizeof(count),
	    snapshot != NULL ? snapshot->asn_total : 0);
	if (snapshot == NULL)
		live_text(ctx, "N/A: waiting for the first analysis");
	else if (ui_context_search(ctx->ui, UI_PAGE_NETWORKS) == NULL &&
	    (size_t)ctx->view->networks.count < snapshot->asn_count)
		live_text(ctx,
		    "Network list unavailable (out of memory); counts are "
		    "unaffected.");
	else if (snapshot->asn_count < snapshot->asn_total) {
		ui_format_count(listed, sizeof(listed), snapshot->asn_count);
		ui_pair(ctx, "Listed (partial)", listed, "kept", count);
	}
	if (failures != 0)
		live_text(ctx,
		    "Network tracking ran out of memory; d shows the exact "
		    "counts.");
	if (snapshot != NULL && !analysis_sources_complete(snapshot))
		live_text(ctx,
		    "N/A: address tracking incomplete; address-based network "
		    "totals are a retained subset.");
}

/*
 * The headers, and the width each column would like. Rank is as wide as the
 * last rank HEIGHT rows can show, so it lines up with the other pages'.
 */
static void
networks_measure(struct ui_render_context *ctx, uint64_t total,
    struct networks_layout *l, int height)
{
	/*
	 * Table column -> networks_cells index: the version counts sit beside
	 * Data; Country is the name of CC's code.
	 */
	static const int cell[] = {0, 2, 2, 1, 3, 4, 5, 6, 9, 10, 11, 12, 7,
	    8};
	static const int widths[] = {4, 2, 7, 3, 8, 7, 7, 4, 5, 5, 5, 5, 7, 5};
	char cells[NETWORKS_CELLS][128], registry_cell[128];
	const char *text;
	int c, i, count = ctx->view->networks.count;
	size_t first, last;

	memcpy(l->widths, widths, sizeof(l->widths));
	l->name_natural = l->registry_natural = 0;
	l->registry = l->omitted = 0;
	for (c = 0; c < NETWORKS_COLUMNS; c++) {
		ui_sort_header(ctx, UI_TABLE_NETWORKS, c,
		    c == 4 ? networks_column(ctx) : network_labels[c],
		    l->headers[c], sizeof(l->headers[c]));
		l->header_values[c] = l->headers[c];
		if ((int)strlen(l->headers[c]) > l->widths[c])
			l->widths[c] = (int)strlen(l->headers[c]);
	}
	for (i = 0; i < ctx->view->networks.count; i++) {
		networks_cells(ctx, &ctx->view->networks.rows[i], (size_t)i,
		    total, cells);
		for (c = 0; c < NETWORKS_COLUMNS; c++) {
			text = c == 2 ? ui_country_name(cells[2]) :
					cells[cell[c]];
			if (c != 0 && c != 4 &&
			    (int)strlen(text) > l->widths[c])
				l->widths[c] = (int)strlen(text);
		}
		if ((int)strlen(cells[3]) > l->name_natural)
			l->name_natural = (int)strlen(cells[3]);
		networks_registry(ctx, &ctx->view->networks.rows[i],
		    registry_cell, sizeof(registry_cell));
		if ((int)strlen(registry_cell) > l->registry_natural)
			l->registry_natural = (int)strlen(registry_cell);
	}
	if (l->widths[2] > NETWORKS_COUNTRY_MAX)
		l->widths[2] = NETWORKS_COUNTRY_MAX;
	/* Rank as wide as the ranks a screen from the offset can show. */
	first = count == 0 ? 0 : ctx->ui->asn_row_offset % (size_t)count;
	last = first + (size_t)(height > 0 ? height : 0);
	if (last > (size_t)count)
		last = (size_t)count;
	for (; first < last; first++) {
		ui_format_count(cells[0], sizeof(cells[0]),
		    ui_context_network_rank(ctx->ui, first));
		if ((int)strlen(cells[0]) > l->widths[0])
			l->widths[0] = (int)strlen(cells[0]);
	}
}

/* What is left goes to the names still cut, Network first, up to CAP. */
static void
networks_share_space(struct networks_layout *l, int space, int cap)
{
	int name = l->name_natural < cap ? l->name_natural : cap;
	int registry = l->registry_natural < cap ? l->registry_natural : cap;
	int more = name - l->widths[4];

	if (l->widths[4] != 0 && more > 0 && space > 0) {
		more = more < space ? more : space;
		l->widths[4] += more;
		space -= more;
	}
	more = registry - l->registry;
	if (l->registry != 0 && more > 0 && space > 0)
		l->registry += more < space ? more : space;
}

/*
 * Columns dropped until the table fits, then the room left shared out.
 * -1, with a note, when the exact numbers do not fit at all.
 */
static int
networks_fit(struct ui_render_context *ctx, struct networks_layout *l,
    int width)
{
	static const int drop[] = {13, 12, 6, 1, 8, 9, 10, 11, 5, 7};
	int sort = ctx->ui->sort_column[UI_TABLE_NETWORKS], space;
	int *widths = l->widths, country = widths[2];
	size_t d;

	/* Country, the name of CC's code, has only the room names leave. */
	if (sort != 2)
		widths[2] = 0;
	for (d = 0; d < sizeof(drop) / sizeof(drop[0]) &&
	    ui_columns_width(ctx, widths, NETWORKS_COLUMNS) > width;
	    d++) {
		if (drop[d] == sort)
			continue;
		widths[drop[d]] = 0;
		l->omitted = 1;
	}
	if (ui_columns_width(ctx, widths, NETWORKS_COLUMNS) > width) {
		widths[4] = 0;
		l->omitted = 1;
	}
	if (ui_columns_width(ctx, widths, NETWORKS_COLUMNS) > width) {
		live_text(ctx,
		    "Exact numeric columns do not fit; d shows all values "
		    "without rounding.");
		return -1;
	}
	/* The name to NETWORKS_NAME_MAX, then Country. */
	networks_share_space(l,
	    width - ui_columns_width(ctx, widths, NETWORKS_COLUMNS),
	    NETWORKS_NAME_MAX);
	space = width - ui_columns_width(ctx, widths, NETWORKS_COLUMNS);
	if (widths[2] == 0 && space > country) {
		widths[2] = country;
		space -= country + 1;
	}
	/*
	 * Then, with every column and the name shown in full, the registry
	 * text in a column of its own after it (tidy names only), as wide as
	 * it is up to NETWORKS_NAME_MAX; the rest to the names.
	 */
	if (!l->omitted && widths[4] != 0 && ctx->ui->aliases_enabled &&
	    l->registry_natural != 0) {
		int name = l->name_natural > NETWORKS_NAME_MAX ?
		    NETWORKS_NAME_MAX :
		    l->name_natural;
		/* At least the width of "Registry name". */
		int column = l->registry_natural > NETWORKS_NAME_MAX ?
		    NETWORKS_NAME_MAX :
		    l->registry_natural;

		if (column < 13)
			column = 13;
		if (widths[4] >= name && space >= 1 + column) {
			space -= 1 + column;
			l->registry = column;
		}
	}
	networks_share_space(l, space, INT_MAX);
	if (l->omitted)
		live_text(ctx,
		    "Optional columns omitted for width; d complete "
		    "values/original organisation.");
	return 0;
}

/*
 * The header row. Sorting knows 14 columns; the registry column is display
 * only, so the marker sees it as part of Network. Rows have 15 cells when
 * it is shown.
 */
static void
networks_header(struct ui_render_context *ctx, struct networks_layout *l)
{
	int sort_widths[NETWORKS_COLUMNS], c, r;
	char line[1024];

	memcpy(sort_widths, l->widths, sizeof(sort_widths));
	if (l->registry)
		sort_widths[4] += l->registry + 1;
	for (c = 0, r = 0; c < NETWORKS_COLUMNS; c++) {
		l->row_widths[r] = l->widths[c];
		l->row_headers[r++] = l->header_values[c];
		if (c == 4) {
			l->row_widths[r] = l->registry;
			l->row_headers[r++] = "Registry name";
		}
	}
	ui_sort_mark(ctx, UI_TABLE_NETWORKS, l->header_values, sort_widths,
	    NETWORKS_COLUMNS, NETWORKS_SORT_NUMERIC);
	ui_table_row(ctx, line, sizeof(line), l->row_headers, l->row_widths,
	    NETWORKS_COLUMNS + 1, NETWORKS_ROW_NUMERIC);
	live_text(ctx, line);
}

/* The rows that fit from the scroll offset, and the range shown. */
static void
networks_rows(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, const struct networks_layout *l,
    uint64_t total, int height)
{
	char cells[NETWORKS_CELLS][128], registry_cell[128], line[1024];
	size_t row;

	if (ctx->view->networks.count != 0)
		ctx->ui->asn_row_offset %= (size_t)ctx->view->networks.count;
	else
		ctx->ui->asn_row_offset = 0;
	int available = height - 3 - ui_rows(ctx, ctx->frame), shown = 0;
	if (available < 0)
		available = 0;
	ctx->frame->focus_row = (size_t)ui_rows(ctx, ctx->frame);
	ctx->frame->focus_row_set = ctx->view->networks.count != 0;
	for (row = ctx->ui->asn_row_offset;
	    row < (size_t)ctx->view->networks.count && shown < available;
	    row++, shown++) {
		const char *name;
		networks_cells(ctx, &ctx->view->networks.rows[row], row, total,
		    cells);
		name = ui_country_name(cells[2]);
		if (strlen(name) > (size_t)l->widths[2])
			name = cells[2];
		if (l->registry)
			networks_registry(ctx, &ctx->view->networks.rows[row],
			    registry_cell, sizeof(registry_cell));
		else
			registry_cell[0] = '\0';
		const char *values[] = {cells[0], cells[2], name, cells[1],
		    cells[3], registry_cell, cells[4], cells[5], cells[6],
		    cells[9], cells[10], cells[11], cells[12], cells[7],
		    cells[8]};
		ui_table_row(ctx, line, sizeof(line), values, l->row_widths,
		    NETWORKS_COLUMNS + 1, NETWORKS_ROW_NUMERIC);
		live_text(ctx, line);
	}
	if (ctx->view->networks.count == 0)
		live_text(ctx,
		    snapshot == NULL ? "Networks unavailable." :
			ui_context_search(ctx->ui, UI_PAGE_NETWORKS) != NULL ?
				       "No networks match the search." :
				       "No networks yet.");
	ui_format_count(cells[0], 128, shown ? ctx->ui->asn_row_offset + 1 : 0);
	ui_format_count(cells[1], 128, ctx->ui->asn_row_offset + (size_t)shown);
	ui_format_count(cells[2], 128, (uint64_t)ctx->view->networks.count);
	live_frame_printf(ctx, "%s %s-%s of %s; arrows scroll; d detail\n",
	    ctx->ui->asn_groups_shown ? "Rows" : "Networks", cells[0],
	    cells[1], cells[2]);
}

static void
networks_primary(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, uint64_t total, uint64_t unknown,
    uint64_t failures)
{
	struct networks_layout layout;
	int width = ctx->view->environment.width > 0 ?
	    ctx->view->environment.width :
	    80,
	    height = ctx->view->environment.height > 0 ?
	    ctx->view->environment.height :
	    24;

	networks_summary(ctx, snapshot, failures);
	networks_measure(ctx, total, &layout, height);
	if (networks_fit(ctx, &layout, width) == -1)
		return;
	networks_header(ctx, &layout);
	networks_rows(ctx, snapshot, &layout, total, height);
	if (height - 2 - ui_rows(ctx, ctx->frame) >= 4)
		networks_diagnostics(ctx, snapshot, unknown, failures);
}

void
render_page2(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, uint64_t total, uint64_t unknown,
    uint64_t failures)
{
	if (ctx->ui->asn_detail_visible)
		networks_detail(ctx, snapshot, total, unknown, failures);
	else if (ctx->ui->asn_view != 0)
		networks_alternate(ctx, snapshot);
	else
		networks_primary(ctx, snapshot, total, unknown, failures);
}

int
ui_page_networks_render(struct ui_render_context *ctx)
{
	const struct ui_networks_view *v = &ctx->view->networks;
	render_page2(ctx, ctx->view->analysis, v->total, v->unknown,
	    v->allocation_failures);
	return ctx->frame->failed ? -1 : 0;
}
