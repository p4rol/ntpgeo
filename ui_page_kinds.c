#include "peeringdb.h"
#include "ui_render.h"

/*
 * Page 6, Kinds: traffic from addresses of known kinds (the ranges clouds,
 * CDNs, relays, Starlink and crawlers publish), one row per provider, and
 * one provider's regions and countries in detail (d).
 */

enum {
	KINDS_COLUMNS = 8,
	KINDS_DETAIL_ROWS = 20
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
		ui_sort_ratio(e, row->stats->requests, row->stats->sources);
	else
		e->count = row->stats->packets;
}

/* Every provider the ranges hold, in the table's sort order. */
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
	ui_format_count(cells[5], 128, s->sources);
	ui_format_ratio(cells[6], 128,
	    s->sources ? (double)s->requests / (double)s->sources : 0.0,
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
		ui_format_count(cells[i][3], 64, by[order[i]].sources);
	}
	live_text(ctx, "Countries the addresses are located in:");
	if (n == 0)
		live_text(ctx, "  none with packets yet");
	else
		ui_table(ctx, headers, cells, n, 4, 0x0c);
}

static void
kinds_detail(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, const struct kinds_table *t)
{
	struct live_frame *parent = ctx->frame, body = {0};
	char cells[UI_RANKED_MAX][128], index[32], count[32];
	const struct kinds_row *row;

	live_page_begin(ctx, "Kind detail");
	ctx->frame = &body;
	if (t->count == 0) {
		live_text(ctx, "No kinds to show.");
		goto done;
	}
	ctx->ui->kinds_detail_offset %= t->count;
	row = &t->rows[ctx->ui->kinds_detail_offset];
	ui_format_count(index, sizeof(index), ctx->ui->kinds_detail_offset + 1);
	ui_format_count(count, sizeof(count), (uint64_t)t->count);
	live_frame_printf(ctx,
	    "Kind %s of %s; [/] previous/next; d back to the table\n", index,
	    count);
	kinds_cells(ctx->ui, row, t->total, cells);
	ui_pair(ctx, "Provider", cells[2], "Kind", cells[1]);
	ui_pair(ctx, "Packets", cells[3], "Share", cells[7]);
	ui_pair(ctx, "Requests", cells[4], "Addresses", cells[5]);
	kinds_regions(ctx, snapshot, row->provider, t->total);
	kinds_countries(ctx, snapshot, row->provider);
done:
	ui_window_at(ctx, parent, &body, &ctx->ui->kinds_detail_scroll,
	    "; arrows scroll");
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
	    .empty = "No address ranges loaded.",
	    .not_shown = "Kinds not shown",
	    .omitted = "Some columns omitted for width; d shows them all.",
	    .data = &t,
	    .row = kinds_row_cells};
	ui_ranked_table(ctx, &layout, t.count, &ctx->ui->kinds_row_offset);
	return ctx->frame->failed ? -1 : 0;
}
