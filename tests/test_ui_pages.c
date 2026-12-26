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
#include <assert.h>

#include <strings.h>

#include "../src/peeringdb.h"
#include "../src/ui_help.h"
#include "../src/ui_render.h"
#include "check.h"

static void
render(struct ui_context *ui, const struct ui_view_input *view,
    struct live_frame *frame)
{
	struct ui_render_context ctx = {frame, ui, view};
	struct ui_view_input before = *view;
	CHECK(ui_page_dispatch(&ctx) == 0 && ctx.frame == frame);
	live_frame_finish(&ctx, frame);
	CHECK(!frame->failed && frame->data != NULL);
	CHECK(memcmp(view, &before, sizeof(before)) == 0);
}

static void
test_isolation(void)
{
	uint64_t total;
	int page;
	int detail;
	struct ui_context a, b;
	struct ui_view_input va = {0}, vb;
	struct analysis_result snapshot = {0}, snapshot_before;
	struct live_asn asns[2] = {{.asn = 1, .sources = 2, .packets = 1},
	    {.asn = 2, .sources = 1, .packets = 2}};
	struct live_asn before[2];
	ui_context_init(&a);
	ui_context_init(&b);
	CHECK(a.sort_column[UI_TABLE_NETWORKS] == 7 &&
	    b.sort_column[UI_TABLE_NETWORKS] == 7);
	va.environment = (struct ui_environment){.width = 80,
	    .height = 24,
	    .version = "first",
	    .wall_now = 0,
	    .monotonic_now = 1000000000};
	va.health = (struct ui_health_view){.health = "WAITING/UNKNOWN",
	    .ipv6 = "enabled",
	    .filter = "udp dst 123",
	    .wait_mode = "timer",
	    .block_bytes = 24592};
	vb = va;
	vb.environment.width = 237;
	vb.environment.height = 62;
	vb.environment.version = "second";
	snapshot.asns = asns;
	snapshot.asn_count = snapshot.asn_total = 2;
	snapshot.start_ns = 1000000000;
	snapshot.asof_ns = 2000000000;
	snapshot.requests = 3;
	va.analysis = vb.analysis = &snapshot;
	va.phase4 = vb.phase4 = &snapshot.phase4;
	va.sources_complete = vb.sources_complete = 1;
	snapshot_before = snapshot;
	memcpy(before, asns, sizeof(before));
	a.sort_column[UI_TABLE_NETWORKS] = 5; /* Addresses */
	ui_context_prepare_networks(&a, &snapshot, &total);
	ui_context_prepare_networks(&b, &snapshot, &total);
	CHECK(a.sort_cache != b.sort_cache && a.sort_cache[0].asn == 1 &&
	    b.sort_cache[0].asn == 2);
	va.networks = (struct ui_networks_view){a.sort_cache, 2, 3, 0, 0};
	vb.networks = (struct ui_networks_view){b.sort_cache, 2, 3, 0, 0};
	for (page = 1; page <= UI_PAGE_COUNT; page++)
		for (detail = 0; detail < 2; detail++) {
			struct ui_context saved;
			struct live_frame fa = {0}, fb = {0}, repeated = {0};
			a.page = b.page = page;
			a.traffic_detail_view = b.traffic_detail_view = detail;
			a.asn_detail_visible = b.asn_detail_visible = detail;
			a.source_detail_visible = b.source_detail_visible =
			    detail;
			a.ntp_detail_visible = b.ntp_detail_visible = detail;
			a.health_detail_visible = b.health_detail_visible =
			    detail;
			a.traffic_detail_scroll = a.asn_detail_scroll =
			    a.ntp_row_offset = a.health_row_offset = SIZE_MAX;
			b.traffic_detail_scroll = b.asn_detail_scroll =
			    b.ntp_row_offset = b.health_row_offset = SIZE_MAX;
			render(&a, &va, &fa);
			saved = a;
			render(&b, &vb, &fb);
			CHECK(memcmp(&a, &saved, sizeof(a)) == 0);
			render(&a, &va, &repeated);
			CHECK(fa.length == repeated.length &&
			    memcmp(fa.data, repeated.data, fa.length) == 0);
			CHECK(strstr(fa.data, "ntpgeo first | runtime ") ==
			    fa.data);
			CHECK(strstr(fb.data, "ntpgeo second | runtime ") ==
			    fb.data);
			free(fa.data);
			free(fb.data);
			free(repeated.data);
		}
	CHECK(memcmp(&snapshot, &snapshot_before, sizeof(snapshot)) == 0);
	CHECK(memcmp(asns, before, sizeof(before)) == 0);
	ui_context_destroy(&a);
	ui_context_destroy(&b);
}

/*
 * The Networks column of addresses active in the last five minutes says
 * so, in the table and in detail; it was headed "Packets 5m".
 */
static void
test_network_active_label(void)
{
	uint64_t total;
	struct ui_context ui;
	struct ui_view_input view = {0};
	struct analysis_result snapshot = {0};
	struct live_asn asns[1] = {{.asn = 64500, .country = "US",
	    .org = "Example", .sources = 3, .packets = 900, .active5 = 2}};
	struct live_frame frame = {0};

	ui_context_init(&ui);
	ui.page = UI_PAGE_NETWORKS;
	view.environment = (struct ui_environment){.width = 237,
	    .height = 40,
	    .version = "test",
	    .monotonic_now = 1000000000};
	view.health = (struct ui_health_view){.health = "OK",
	    .ipv6 = "enabled",
	    .filter = "udp dst 123",
	    .wait_mode = "timer"};
	snapshot.asns = asns;
	snapshot.asn_count = snapshot.asn_total = 1;
	snapshot.requests = 900;
	view.analysis = &snapshot;
	view.phase4 = &snapshot.phase4;
	ui_context_prepare_networks(&ui, &snapshot, &total);
	view.networks = (struct ui_networks_view){ui.sort_cache, 1, total, 0,
	    0};
	render(&ui, &view, &frame);
	CHECK_STR(frame.data, "Active 5m");
	CHECK(strstr(frame.data, "Packets 5m") == NULL);
	free(frame.data);
	frame = (struct live_frame){0};
	ui.asn_detail_visible = 1;
	render(&ui, &view, &frame);
	CHECK_STR(frame.data, "Active 5m 2");
	CHECK(strstr(frame.data, "Packets 5m") == NULL);
	free(frame.data);
	ui_context_destroy(&ui);
}

/* test_day_ratios_shown's network detail and Protocol's version table. */
static void
day_ratios_elsewhere(struct ui_context *ui, const struct ui_view_input *view)
{
	struct live_frame frame = {0};
	const char *v4, *end, *ratio;

	ui->asn_detail_visible = 1;
	render(ui, view, &frame);
	CHECK_STR(frame.data, "Pkts/addr 24.00\n");
	CHECK(strstr(frame.data, "720") == NULL);
	free(frame.data);
	frame = (struct live_frame){0};
	ui->asn_detail_visible = 0;
	ui->page = UI_PAGE_PROTOCOL;
	render(ui, view, &frame);
	v4 = strstr(frame.data, "\nv4 ");
	end = v4 != NULL ? strchr(v4 + 1, '\n') : NULL;
	ratio = v4 != NULL ? strstr(v4, " 24.00") : NULL;
	CHECK(end != NULL && ratio != NULL && ratio < end);
	free(frame.data);
}

/*
 * Thirty days of ten addresses each asking once an hour: the ratios show 24
 * a day, from the last 24 hours' counts, never the 720 that whole-run
 * totals over a day's addresses gave before 3.86.0.
 */
static void
test_day_ratios_shown(void)
{
	uint64_t total;
	struct ui_context ui;
	struct ui_view_input view = {0};
	struct analysis_result snapshot = {0};
	struct row rows[1] = {{.country = "US", .count = 7200, .sources = 10,
	    .requests_mode3 = 7200, .pct = 100.0,
	    .versions = {.packets = {0, 0, 0, 0, 7200},
		.sources = {0, 0, 0, 0, 10}},
	    .day = {240, 0, 0, 0, 240}}};
	struct live_asn asns[1] = {{.asn = 64500, .country = "US",
	    .org = "Example", .sources = 10, .packets = 7200,
	    .versions = {.packets = {0, 0, 0, 0, 7200},
		.sources = {0, 0, 0, 0, 10}},
	    .day = {240, 0, 0, 0, 240}}};
	struct live_frame frame = {0};

	ui_context_init(&ui);
	view.environment = (struct ui_environment){.width = 120,
	    .height = 50,
	    .version = "test",
	    .monotonic_now = 1000000000};
	view.health = (struct ui_health_view){.health = "OK",
	    .ipv6 = "enabled",
	    .filter = "udp dst 123",
	    .wait_mode = "timer"};
	snapshot.asns = asns;
	snapshot.asn_count = snapshot.asn_total = 1;
	snapshot.requests = 7200;
	snapshot.phase4.population.distinct[4] = 10;
	snapshot.phase4.population.tracked_packets[4] = 7200;
	snapshot.phase4.data = 7200;
	snapshot.phase4.day[4] = 240;
	view.analysis = &snapshot;
	view.phase4 = &snapshot.phase4;
	view.sources_complete = 1;
	view.traffic = (struct ui_traffic_view){.rows = rows,
	    .nrows = 1,
	    .total = 7200};
	/* Country detail: Reqs/addr, and Pkts/addr by version. */
	ui.page = UI_PAGE_COUNTRY;
	ui.traffic_detail_view = 1;
	render(&ui, &view, &frame);
	CHECK_STR(frame.data, "Reqs/addr 24.00\n");
	CHECK_STR(frame.data, "Requests, last 24 hours 240");
	CHECK(strstr(frame.data, "720") == NULL);
	free(frame.data);
	frame = (struct live_frame){0};
	/* The versions table, wide enough for Pkts/addr. */
	ui.traffic_detail_view = 0;
	ui.country_view = 1;
	view.environment.width = 160;
	render(&ui, &view, &frame);
	CHECK(strstr(frame.data, " 24.00") != NULL &&
	    strstr(frame.data, "720") == NULL);
	free(frame.data);
	ui.country_view = 0;
	ui.page = UI_PAGE_NETWORKS;
	ui_context_prepare_networks(&ui, &snapshot, &total);
	view.networks = (struct ui_networks_view){ui.sort_cache, 1, total, 0,
	    0};
	day_ratios_elsewhere(&ui, &view);
	ui_context_destroy(&ui);
}

static void
test_precedence_and_failure(void)
{
	int page;
	struct ui_context ui;
	struct ui_view_input view = {0};
	struct live_frame frame = {0};
	ui_context_init(&ui);
	view.environment = (struct ui_environment){.width = 80,
	    .height = 24,
	    .version = "test"};
	view.health = (struct ui_health_view){.health = "WAITING/UNKNOWN",
	    .ipv6 = "enabled",
	    .filter = "none",
	    .wait_mode = "timer"};
	ui.traffic_detail_view = ui.country_view = 1;
	render(&ui, &view, &frame);
	CHECK_STR(frame.data, "Country detail");
	free(frame.data);
	frame = (struct live_frame){0};
	ui.traffic_detail_view = 0;
	render(&ui, &view, &frame);
	CHECK_STR(frame.data, "Country NTP versions");
	free(frame.data);
	frame = (struct live_frame){0};
	ui.page = UI_PAGE_HEALTH;
	ui.rates_view = ui.health_detail_visible = 1;
	render(&ui, &view, &frame);
	CHECK(
	    strstr(frame.data, "Traffic rates and address activity") != NULL);
	free(frame.data);
	frame = (struct live_frame){0};
	ui.rates_view = ui.health_detail_visible = 0;
	ui.page = UI_PAGE_SOURCES;
	ui.source_detail_visible = 1;
	render(&ui, &view, &frame);
	CHECK_STR(frame.data, "Source address detail");
	free(frame.data);
	frame = (struct live_frame){0};
	ui.source_detail_visible = 0;
	ui.page = UI_PAGE_NETWORKS;
	ui.asn_detail_visible = ui.asn_view = 1;
	render(&ui, &view, &frame);
	CHECK_STR(frame.data, "Network detail");
	free(frame.data);
	frame = (struct live_frame){0};
	for (page = 1; page <= UI_PAGE_COUNT; page++) {
		ui.page = page;
		frame = (struct live_frame){.failed = 1};
		struct ui_render_context ctx = {&frame, &ui, &view};
		CHECK(ui_page_dispatch(&ctx) == -1 && ctx.frame == &frame &&
		    frame.failed);
	}
	frame = (struct live_frame){0};
	ui.page = 0;
	struct ui_render_context ctx = {&frame, &ui, &view};
	CHECK(ui_page_dispatch(&ctx) == -1 && ui_page_dispatch(NULL) == -1);
}

static void
type(struct ui_context *ui, const char *text)
{
	const char *c;
	for (c = text; *c != '\0'; c++)
		CHECK(
		    ui_context_key(ui, (unsigned char)*c) & UI_ACTION_REDRAW);
}

static void
test_search(void)
{
	int i;
	int view_index;
	struct ui_context ui;
	struct ui_view_input view = {0};
	struct analysis_result snapshot = {0};
	static struct live_source sources[3];
	struct live_asn asns[3] =
	    {{.asn = 4134, .packets = 9, .sources = 3, .country = "CN"},
		{.asn = 15169, .packets = 7, .sources = 2, .country = "US"},
		{.asn = 9808, .packets = 5, .sources = 1, .country = "CN"}};
	struct row rows[2] = {{.country = "CN",
				  .count = 30,
				  .sources = 3,
				  .requests_mode3 = 9,
				  .pct = 75.0},
	    {.country = "US",
		.count = 10,
		.sources = 2,
		.requests_mode3 = 4,
		.pct = 25.0}},
		   kept[2];
	const struct live_source *const *filtered;
	struct live_frame frame = {0};
	uint64_t total;
	strlcpy(asns[0].org, "CHINANET-BACKBONE", sizeof(asns[0].org));
	strlcpy(asns[1].org, "GOOGLE", sizeof(asns[1].org));
	strlcpy(asns[2].org, "China Mobile", sizeof(asns[2].org));
	sources[0].family = sources[1].family = AF_INET;
	CHECK(inet_pton(AF_INET, "192.0.2.1", &sources[0].addr4) == 1);
	strlcpy(sources[0].country, "CN", 3);
	CHECK(inet_pton(AF_INET, "198.51.100.7", &sources[1].addr4) == 1);
	strlcpy(sources[1].country, "US", 3);
	sources[1].asn_org = "Example Cloud";
	sources[1].asn = 64500;
	sources[2].family = AF_INET6;
	CHECK(inet_pton(AF_INET6, "2001:db8::9", &sources[2].addr6) == 1);
	strlcpy(sources[2].country, "CN", 3);
	for (i = 0; i < 3; i++)
		sources[i].packets = (uint64_t)(10 - i);

	CHECK(ui_search_match("china", "CHINANET") &&
	    ui_search_match("", "x") && !ui_search_match("x", NULL));
	CHECK(!ui_search_match("chinax", "china"));
	ui_context_init(&ui);
	CHECK(ui_context_key(&ui, '/') == UI_ACTION_REDRAW &&
	    ui.search_editing == 1);
	/* q and digits are text while typing, never quit or page changes. */
	type(&ui, "iraq1");
	CHECK(ui.page == 1 && strcmp(ui.search[1], "iraq1") == 0);
	type(&ui, "\x7f\x7f\x7f\x7f\x7f");
	CHECK(ui.search[1][0] == '\0');
	type(&ui, "China\r");
	CHECK(!ui.search_editing &&
	    strcmp(ui_context_search(&ui, UI_PAGE_COUNTRY), "China") == 0);
	CHECK(ui_context_filter_rows(&ui, rows, 2, kept) == 1 &&
	    strcmp(kept[0].country, "CN") == 0);

	/* Page 1 renders the filtered ranking and the filter status. */
	view.environment = (struct ui_environment){.width = 120,
	    .height = 40,
	    .version = "test",
	    .monotonic_now = 1};
	view.analysis = &snapshot;
	view.phase4 = &snapshot.phase4;
	view.sources_complete = 1;
	view.traffic = (struct ui_traffic_view){.rows = rows,
	    .nrows = 2,
	    .sources = sources,
	    .nsources = 3,
	    .total = 40,
	    .wide = 1};
	struct ui_render_context ctx = {&frame, &ui, &view};
	CHECK(ui_page_dispatch(&ctx) == 0);
	live_frame_finish(&ctx, &frame);
	CHECK(strstr(frame.data, "Filter \"China\": 1 of 2 countries match") !=
	    NULL);
	CHECK_STR(frame.data, "/ Search");
	free(frame.data);
	frame = (struct live_frame){0};
	/*
	 * A search hides rows without renumbering the rest: the United States
	 * is second, alone or not, in every country table.
	 */
	strlcpy(ui.search[UI_PAGE_COUNTRY], "united", sizeof(ui.search[1]));
	for (view_index = 0; view_index <= 2; view_index++) {
		static const char *const second[] = {"   2 US ", "   2 US ",
		    "   1 US "};

		ui.country_view = view_index;
		if (view_index == 2) {
			/* The validation table ranks by Invalid: US first. */
			snapshot.countries[0] = (struct mem_country){
			    .code = "CN", .v4 = 30, .total = 30};
			snapshot.countries[1] = (struct mem_country){
			    .code = "US", .v4 = 10, .total = 10};
			snapshot.country_stats[1].validation.outcomes[3] = 50;
			snapshot.requests = 40;
		}
		CHECK(ui_page_dispatch(&ctx) == 0);
		live_frame_finish(&ctx, &frame);
		CHECK_STR(frame.data, second[view_index]);
		CHECK(strstr(frame.data, "   1 US ") == NULL ||
		    view_index == 2);
		free(frame.data);
		frame = (struct live_frame){0};
	}
	ui.country_view = 0;
	memset(snapshot.countries, 0, sizeof(snapshot.countries));
	memset(snapshot.country_stats, 0, sizeof(snapshot.country_stats));
	snapshot.requests = 0;
	strlcpy(ui.search[UI_PAGE_COUNTRY], "China", sizeof(ui.search[1]));

	/* Each searchable page keeps its own text: Sources starts empty. */
	ui.page = UI_PAGE_SOURCES;
	CHECK(ui_context_search(&ui, UI_PAGE_SOURCES) == NULL);
	type(&ui, "/china\r");
	CHECK(strcmp(ui_context_search(&ui, UI_PAGE_COUNTRY), "China") == 0);
	CHECK(ui_context_order_sources(&ui, 1, sources, 3, &filtered) == 2);
	char shown[INET6_ADDRSTRLEN];
	CHECK(strcmp(live_source_text(filtered[0], shown, sizeof(shown)),
		   "192.0.2.1") == 0);
	CHECK(strcmp(live_source_text(filtered[1], shown, sizeof(shown)),
		   "2001:db8::9") == 0);
	/* The second address kept is the third busiest. */
	CHECK(ui_context_source_rank(&ui, 0) == 1 &&
	    ui_context_source_rank(&ui, 1) == 3);
	CHECK(ui_page_dispatch(&ctx) == 0);
	live_frame_finish(&ctx, &frame);
	CHECK(strstr(frame.data, "Filter \"china\": 2 of 3 addresses match") !=
	    NULL);
	CHECK(strstr(frame.data, "198.51.100.7") == NULL &&
	    strstr(frame.data, "2001:db8::9") != NULL);
	free(frame.data);
	frame = (struct live_frame){0};
	CHECK(ui_context_key(&ui, 0x1b) & UI_ACTION_INVALIDATE);
	CHECK(ui_context_search(&ui, UI_PAGE_SOURCES) == NULL);
	ui.page = UI_PAGE_COUNTRY;

	/*
	 * An Esc that begins an arrow sequence restores the text being typed.
	 */
	ui.search_editing = 1;
	ui_context_escape_begin(&ui);
	CHECK(ui_context_key(&ui, 0x1b) & UI_ACTION_REDRAW);
	CHECK(!ui.search_editing && ui.search[1][0] == '\0');
	CHECK(ui_context_escape_sequence(&ui) && ui.search_editing == 1 &&
	    strcmp(ui.search[1], "China") == 0);
	CHECK(!ui_context_escape_sequence(&ui));
	type(&ui, "\r");
	/*
	 * Arrow keys while a filter is applied keep the filter and scroll
	 * position.
	 */
	ui.traffic_row_offset = 1;
	ui_context_escape_begin(&ui);
	CHECK(ui_context_key(&ui, 0x1b) & UI_ACTION_INVALIDATE);
	CHECK(ui_context_search(&ui, 1) == NULL && ui.traffic_row_offset == 0);
	CHECK(!ui_context_escape_sequence(&ui) && !ui.search_editing);
	CHECK(strcmp(ui_context_search(&ui, 1), "China") == 0 &&
	    ui.traffic_row_offset == 1);
	/* Esc clears an applied filter */
	CHECK(ui_context_key(&ui, 0x1b) & UI_ACTION_INVALIDATE);
	CHECK(ui_context_search(&ui, 1) == NULL);

	/* Networks match by name, ASN number, code or country name. */
	ui.page = UI_PAGE_NETWORKS;
	snapshot.asns = asns;
	snapshot.asn_count = snapshot.asn_total = 3;
	snapshot.requests = 21;
	type(&ui, "/china\r");
	ui_context_prepare_networks(&ui, &snapshot, &total);
	CHECK(ui.sort_cache_count == 2 && total == 21);
	strlcpy(ui.search[2], "15169", sizeof(ui.search[2]));
	ui_context_prepare_networks(&ui, &snapshot, &total);
	CHECK(ui.sort_cache_count == 1 && ui.sort_cache[0].asn == 15169);
	/* Still the second busiest network, and drawn as such. */
	CHECK(ui_context_network_rank(&ui, 0) == 2);
	view.networks = (struct ui_networks_view){ui.sort_cache,
	    (int)ui.sort_cache_count, total, 0, 0};
	CHECK(ui_page_dispatch(&ctx) == 0);
	live_frame_finish(&ctx, &frame);
	CHECK(strstr(frame.data, "\n   2 ") != NULL &&
	    strstr(frame.data, "\n   1 ") == NULL);
	free(frame.data);
	frame = (struct live_frame){0};
	strlcpy(ui.search[2], "united states", sizeof(ui.search[2]));
	ui_context_prepare_networks(&ui, &snapshot, &total);
	CHECK(ui.sort_cache_count == 1);
	view.networks = (struct ui_networks_view){ui.sort_cache,
	    (int)ui.sort_cache_count, total, 0, 0};
	CHECK(ui_page_dispatch(&ctx) == 0);
	live_frame_finish(&ctx, &frame);
	CHECK(strstr(frame.data,
		   "Filter \"united states\": 1 of 3 networks match") != NULL);
	CHECK(strstr(frame.data, "unavailable") == NULL);
	free(frame.data);
	frame = (struct live_frame){0};
	/* / is only a search key on Country, Networks and Sources. */
	ui.page = UI_PAGE_PROTOCOL;
	CHECK(ui_context_key(&ui, '/') == 0 && !ui.search_editing);
	/* / keeps the versions and validation tables; a detail view closes. */
	ui.page = UI_PAGE_COUNTRY;
	for (view_index = 1; view_index <= 2; view_index++) {
		ui.country_view = view_index;
		ui.traffic_detail_view = 0;
		CHECK(ui_context_key(&ui, '/') == UI_ACTION_REDRAW &&
		    ui.search_editing == UI_PAGE_COUNTRY);
		CHECK(ui.country_view == view_index);
		type(&ui, "\x1b");
	}
	ui.country_view = 0;
	ui.traffic_detail_view = 1;
	CHECK(ui_context_key(&ui, '/') == UI_ACTION_REDRAW &&
	    ui.traffic_detail_view == 0);
	type(&ui, "\x1b");
	ui.page = UI_PAGE_NETWORKS;
	ui.asn_view = 2;
	ui.asn_detail_visible = 0;
	CHECK(
	    ui_context_key(&ui, '/') == UI_ACTION_REDRAW && ui.asn_view == 2);
	type(&ui, "\x1b");
	ui.asn_view = 0;
	ui_context_destroy(&ui);
}

/*
 * Up/Down and Page Up/Down reach every view: tables clamp to their rows,
 * text views move a line offset that drawing clamps.
 */
static void
test_scroll_every_view(void)
{
	size_t i;
	struct ui_context ui;
	ui_context_init(&ui);
	ui.traffic_row_count = 3;
	CHECK(ui_context_scroll(&ui, 2, 10) == UI_ACTION_REDRAW &&
	    ui.traffic_row_offset == 2);
	CHECK(
	    ui_context_scroll(&ui, 1, 10) == 0 && ui.traffic_row_offset == 2);
	CHECK(ui_context_scroll(&ui, -2, 10) == UI_ACTION_REDRAW &&
	    ui.traffic_row_offset == 0);
	CHECK(ui_context_scroll(&ui, -1, 10) == 0);
	ui.traffic_row_count = 0;
	CHECK(ui_context_scroll(&ui, 1, 10) == 0);
	struct {
		int page;
		int setup;
		size_t *offset;
	} views[] = {
	    {UI_PAGE_COUNTRY, 1, &ui.traffic_detail_scroll},
	    {UI_PAGE_NETWORKS, 3, &ui.asn_detail_scroll},
	    {UI_PAGE_SOURCES, 4, &ui.source_detail_scroll},
	    {UI_PAGE_PROTOCOL, 0, &ui.ntp_row_offset},
	    {UI_PAGE_HEALTH, 0, &ui.health_row_offset},
	    {UI_PAGE_HEALTH, 5, &ui.rates_offset},
	};
	for (i = 0; i < sizeof(views) / sizeof(views[0]); i++) {
		ui.page = views[i].page;
		ui.traffic_detail_view = views[i].setup == 1;
		ui.country_view = views[i].setup == 2 ? 2 : 0;
		ui.asn_detail_visible = views[i].setup == 3;
		ui.source_detail_visible = views[i].setup == 4;
		ui.rates_view = views[i].setup == 5;
		*views[i].offset = 0;
		CHECK(ui_context_scroll(&ui, 1, 10) == UI_ACTION_REDRAW &&
		    *views[i].offset == 1);
		CHECK(ui_context_scroll(&ui, 2, 10) == UI_ACTION_REDRAW &&
		    *views[i].offset == 11);
		CHECK(ui_context_scroll(&ui, -2, 10) == UI_ACTION_REDRAW &&
		    *views[i].offset == 1);
		*views[i].offset = 0;
	}
	ui_context_destroy(&ui);
}

/* i asks before tracking goes off; M takes a size and asks before lowering. */
static void
test_live_controls(void)
{
	struct ui_context ui;

	ui_context_init(&ui);
	/* i: off asks first and only y asks for it; on asks for it at once. */
	CHECK(ui_context_key(&ui, 'i') == UI_ACTION_REDRAW &&
	    ui.tracking_confirm && ui.request_tracking == 0);
	CHECK(ui_context_key(&ui, 'n') == UI_ACTION_REDRAW &&
	    !ui.tracking_confirm && ui.request_tracking == 0);
	CHECK(ui_context_key(&ui, 'i') == UI_ACTION_REDRAW &&
	    ui_context_key(&ui, 'y') == UI_ACTION_REDRAW &&
	    ui.request_tracking == 1);
	ui.request_tracking = 0;
	ui.tracking_off = 1;
	CHECK(ui_context_key(&ui, 'i') == UI_ACTION_REDRAW &&
	    !ui.tracking_confirm && ui.request_tracking == 2);
	ui.request_tracking = ui.tracking_off = 0;
	/* Attached (ntpgeoctl live), q detaches at once; help still first. */
	ui.attached = 1;
	ui.help_visible = 1;
	CHECK(ui_context_key(&ui, 'q') == UI_ACTION_REDRAW &&
	    !ui.help_visible && !ui.quit_confirm);
	CHECK(ui_context_key(&ui, 'q') == UI_ACTION_STOP && !ui.quit_confirm);
	ui.attached = 0;
	/* M: a size, raised at once; lowered after y; checked against max. */
	ui.budget_now = 8ULL << 30;
	ui.budget_max = 24ULL << 30;
	CHECK(
	    ui_context_key(&ui, 'M') == UI_ACTION_REDRAW && ui.budget_editing);
	(void)ui_context_key(&ui, '1');
	(void)ui_context_key(&ui, '6');
	(void)ui_context_key(&ui, 'G');
	CHECK(strcmp(ui.budget_text, "16G") == 0);
	(void)ui_context_key(&ui, '\r');
	CHECK(!ui.budget_editing && ui.request_budget == 16ULL << 30);
	ui.request_budget = 0;
	(void)ui_context_key(&ui, 'M');
	(void)ui_context_key(&ui, '4');
	(void)ui_context_key(&ui, 'G');
	(void)ui_context_key(&ui, '\r');
	CHECK(ui.budget_confirm && ui.request_budget == 0);
	(void)ui_context_key(&ui, 'y');
	CHECK(ui.request_budget == 4ULL << 30);
	ui.request_budget = 0;
	(void)ui_context_key(&ui, 'M');
	(void)ui_context_key(&ui, '9');
	(void)ui_context_key(&ui, '9');
	(void)ui_context_key(&ui, 'G');
	(void)ui_context_key(&ui, '\r');
	CHECK(
	    ui.budget_editing && ui.budget_invalid && ui.request_budget == 0);
	(void)ui_context_key(&ui, 0x7f);
	CHECK(strcmp(ui.budget_text, "99") == 0);
	(void)ui_context_key(&ui, 0x1b);
	CHECK(!ui.budget_editing && ui.request_budget == 0);
	ui_context_destroy(&ui);
}

static void
test_help_scroll(void)
{
	char *line;
	struct ui_context ui;
	struct ui_view_input view = {0};
	struct live_frame frame = {0};
	ui_context_init(&ui);
	view.environment = (struct ui_environment){.width = 60,
	    .height = 20,
	    .version = "test"};
	ui.help_visible = 1;
	ui.page = UI_PAGE_HEALTH;
	ui_context_scroll_help(&ui, 2, 14);
	ui_context_scroll_help(&ui, -1, 14);
	CHECK(ui.help_scroll == 12);
	/* clamped to the last screenful when drawn */
	ui.help_scroll = SIZE_MAX / 2;
	struct ui_render_context ctx = {&frame, &ui, &view};
	CHECK(ui_page_dispatch(&ctx) == 0);
	live_frame_finish(&ctx, &frame);
	const char *place = strstr(frame.data, "-- lines ");
	size_t first, last, total;
	REQUIRE(place != NULL && sscanf(place, "-- lines %zu-%zu of %zu",
				      &first, &last, &total) == 3);
	CHECK(first == ui.help_scroll + 1 && last == total &&
	    strstr(frame.data, "q: quit ntpgeo (y confirms)") != NULL);
	for (line = frame.data; (line = strchr(line, '\n')) != NULL; line++) {
		char *next = strchr(line + 1, '\n');
		CHECK(next == NULL || next - line - 1 <= 60);
	}
	free(frame.data);
	CHECK(ui_context_key(&ui, '?') && !ui.help_visible &&
	    ui.help_scroll == 0);
	/* q on help closes help; q elsewhere asks, and only y quits. */
	ui.help_visible = 1;
	CHECK(ui_context_key(&ui, 'q') == UI_ACTION_REDRAW &&
	    !ui.help_visible && !ui.quit_confirm);
	CHECK(ui_context_key(&ui, 'q') == UI_ACTION_REDRAW && ui.quit_confirm);
	CHECK(
	    ui_context_key(&ui, 'n') == UI_ACTION_REDRAW && !ui.quit_confirm);
	CHECK(ui_context_key(&ui, 'q') == UI_ACTION_REDRAW &&
	    ui_context_key(&ui, '2') == UI_ACTION_REDRAW &&
	    ui.page == UI_PAGE_HEALTH); /* the answer is not a page key */
	CHECK(ui_context_key(&ui, 'q') == UI_ACTION_REDRAW &&
	    ui_context_key(&ui, 'y') == UI_ACTION_STOP);
	ui.quit_confirm = 0;
	CHECK(ui_context_key(&ui, 'q') == UI_ACTION_REDRAW &&
	    ui_context_key(&ui, 3) == UI_ACTION_STOP); /* ^C at once */
	ui.quit_confirm = 0;
	CHECK(ui_context_key(&ui, 3) == UI_ACTION_STOP);
	ui_context_destroy(&ui);
}

/*
 * Health's help names each table under a heading of its own: in capitals as
 * on the page, indented, after a blank row, styled as a heading and found by
 * search.
 */
static void
test_help_tables(void)
{
	struct live_frame frame = {0};
	struct ui_help_search search = {.word = "", .current = HELP_NO_MATCH};
	const char *at, *p;
	size_t row = 0, i;
	int styled = 0;

	ui_help_render(&frame, UI_PAGE_HEALTH, 80, 1000, NULL, &search);
	at = strstr(frame.data, "\n\n  PACKETS\n");
	CHECK(at != NULL && strstr(frame.data, "\n\n  VALIDATION REASONS\n") &&
	    strstr(frame.data, "\n\n  TRAFFIC RATES\n") &&
	    strstr(frame.data, "##") == NULL);
	for (p = frame.data; p <= at + 1; p++)
		row += *p == '\n';
	for (i = 0; i < frame.span_count; i++)
		styled |= frame.spans[i].row == row &&
		    frame.spans[i].style == UI_STYLE_HEADING;
	CHECK(styled);
	free(frame.data);
	CHECK(ui_help_matches(UI_PAGE_HEALTH, "Covers") >= 1 &&
	    ui_help_matches(UI_PAGE_HEALTH, "parser stages") >= 1);
}

/* With tracking off, country addresses are estimates and marked so. */
static void
test_estimated_addresses(void)
{
	struct ui_context ui;
	struct ui_view_input view = {0};
	struct live_frame frame = {0};
	struct row rows[1] = {{.country = "DE", .count = 5000,
	    .sources = 1234, .pct = 100.0}};

	ui_context_init(&ui);
	ui.page = UI_PAGE_COUNTRY;
	view.environment = (struct ui_environment){.width = 100,
	    .height = 30,
	    .version = "test",
	    .monotonic_now = 1000000000};
	view.health = (struct ui_health_view){.health = "OK",
	    .ipv6 = "enabled",
	    .filter = "udp dst 123",
	    .wait_mode = "timer"};
	view.traffic = (struct ui_traffic_view){.rows = rows,
	    .nrows = 1,
	    .total = 5000};
	ui.tracking_off = 1;
	render(&ui, &view, &frame);
	CHECK(strstr(frame.data, "~1,234") != NULL &&
	    strstr(frame.data, "~ Addresses: tracking is off") != NULL);
	free(frame.data);
	memset(&frame, 0, sizeof(frame));
	ui.tracking_off = 0;
	ui.attached = 1;
	render(&ui, &view, &frame);
	CHECK(strstr(frame.data, "~1,234") == NULL &&
	    strstr(frame.data, "1,234") != NULL);
	/* Attached: q detaches rather than quits. */
	CHECK(strstr(frame.data, "q Detach") != NULL &&
	    strstr(frame.data, "q Quit") == NULL);
	free(frame.data);
	ui_context_destroy(&ui);
}

/* Network types: ISP 60%, Content 25%, a network not listed 10%. */
static void
kinds_networks(struct analysis_result *snapshot,
    struct peeringdb_table *peeringdb)
{
	static const char networks[] = PEERINGDB_HEADER "\n"
	    "100\tHome ISP\t\tCable/DSL/ISP\tEurope\t1\n"
	    "200\tHoster\t\tContent\tGlobal\t2\n";
	static struct live_asn asns[3];
	char error[128];
	FILE *f;

	CHECK((f = fmemopen((void *)(uintptr_t)networks, strlen(networks),
		    "r")) != NULL);
	CHECK(peeringdb_parse(peeringdb, f, error, sizeof(error)) == 0);
	fclose(f);
	asns[0].asn = 100;
	asns[0].packets = 6000;
	asns[1].asn = 200;
	asns[1].packets = 2500;
	asns[2].asn = 300;
	asns[2].packets = 1000;
	snapshot->asns = asns;
	snapshot->asn_count = 3;
}

/*
 * A snapshot's per-kind arrays for a version 1 table's 23 kinds (shared
 * by the fixtures, so zeroed each time).
 */
static void
kinds_arrays(struct analysis_result *snapshot)
{
	static struct cloud_stats clouds[CLOUD_BUILTIN_KINDS];
	static uint64_t nondata[CLOUD_BUILTIN_KINDS];
	static struct cloud_country_stats
	    countries[CLOUD_BUILTIN_KINDS][NCOUNTRY];
	static struct cloud_region_row regions[8];

	memset(clouds, 0, sizeof(clouds));
	memset(nondata, 0, sizeof(nondata));
	memset(countries, 0, sizeof(countries));
	memset(regions, 0, sizeof(regions));
	snapshot->cloud_kinds = CLOUD_BUILTIN_KINDS;
	snapshot->clouds = clouds;
	snapshot->cloud_nondata = nondata;
	snapshot->cloud_countries = countries;
	snapshot->cloud_regions = regions;
	snapshot->cloud_region_rows = 0;
}

/* Protocol: control and private packets from DROP netblocks. */
static void
test_protocol_drop(struct ui_context *ui, struct ui_view_input *view,
    struct analysis_result *snapshot)
{
	struct live_frame frame = {0};

	ui->page = UI_PAGE_PROTOCOL;
	snapshot->phase4.control = 6;
	snapshot->phase4.private = 4;
	snapshot->cloud_nondata[CLOUD_DROP] = 5;
	snapshot->clouds[CLOUD_DROP].packets = 7;
	view->phase4 = &snapshot->phase4;
	render(ui, view, &frame);
	CHECK(strstr(frame.data, "DROP control+private") != NULL &&
	    strstr(frame.data, "5 (50") != NULL &&
	    strstr(frame.data, "DROP data") != NULL);
	free(frame.data);
	ui->page = UI_PAGE_KINDS;
}

/* AWS, Google Cloud and one Spamhaus DROP netblock. */
static void
kinds_ranges(struct cloud_table *clouds)
{
	static const char ranges[] = CLOUD_HEADER
	    "\n3.0.0.0/8\taws\teu-west-1\n34.0.0.0/8\tgoogle\teurope-west1\n"
	    "1.10.16.0/20\tdrop\tSBL256894\n";
	char error[128];
	FILE *f;

	CHECK((f = fmemopen((void *)(uintptr_t)ranges, strlen(ranges),
		    "r")) != NULL);
	CHECK(cloud_table_parse(clouds, f, error, sizeof(error)) == 0);
	fclose(f);
}

/* Page 4: the providers ranked, one in detail, and no ranges loaded. */
/* Coloured as the other pages: a bold summary, the row underlined. */
static void
kinds_colours(struct ui_context *ui, struct ui_view_input *view)
{
	struct live_frame frame = {0};

	view->environment.colors = 1;
	render(ui, view, &frame);
	view->environment.colors = 0;
	CHECK_STR(frame.data, "\033[1mRank");
	CHECK_STR(frame.data, "\033[4;36m");
	free(frame.data);
}

/* The table comes straight after the header, with one sort marker. */
static void
test_kinds_table_first(struct ui_context *ui, struct ui_view_input *view)
{
	int step;

	for (step = 0; step < 16; step++) {
		struct live_frame frame = {0};
		const char *row, *c;
		int i, marks = 0;

		render(ui, view, &frame);
		row = frame.data;
		for (i = 0; i < 3; i++)
			row = strchr(row, '\n') + 1;
		c = strstr(row, "omitted");
		if (c != NULL && c < strchr(row, '\n'))
			row = strchr(row, '\n') + 1;
		while (*row == ' ')
			row++;
		CHECK(strncmp(row, "Rank", 4) == 0);
		for (c = row; *c != '\n'; c++)
			marks += *c == '*' || *c == '^';
		CHECK(marks == 1);
		free(frame.data);
		ui_context_key(ui, step % 2 == 0 ? 'r' : 's');
	}
}

/* Only kinds with traffic have a row; with none, the page says so. */
static void
test_kinds_quiet(struct ui_context *ui, struct ui_view_input *view,
    struct analysis_result *snapshot)
{
	struct cloud_stats aws = snapshot->clouds[CLOUD_AWS],
			   google = snapshot->clouds[CLOUD_GOOGLE];
	struct live_frame frame = {0};

	render(ui, view, &frame);
	CHECK(ui->kinds_row_count == 2 &&
	    strstr(frame.data, "Spamhaus DROP") == NULL);
	free(frame.data);
	memset(&snapshot->clouds[CLOUD_GOOGLE], 0, sizeof(aws));
	memset(&frame, 0, sizeof(frame));
	render(ui, view, &frame);
	CHECK(ui->kinds_row_count == 1 &&
	    strstr(frame.data, "Google Cloud") == NULL);
	free(frame.data);
	memset(&snapshot->clouds[CLOUD_AWS], 0, sizeof(aws));
	memset(&frame, 0, sizeof(frame));
	view->environment.width = 200;
	render(ui, view, &frame);
	CHECK(ui->kinds_row_count == 0 &&
	    strstr(frame.data, "No traffic from known kinds yet.") != NULL &&
	    strstr(frame.data, "Kind detail") == NULL);
	free(frame.data);
	view->environment.width = 100;
	snapshot->clouds[CLOUD_AWS] = aws;
	snapshot->clouds[CLOUD_GOOGLE] = google;
}

/* Coloured part by part: the selected row stops where the table does. */
static void
test_kinds_beside_colours(struct ui_context *ui, struct ui_view_input *view)
{
	struct live_frame frame = {0};
	const char *row, *end;
	char sorted[32];

	view->environment.colors = 1;
	render(ui, view, &frame);
	view->environment.colors = 0;
	CHECK(strstr(frame.data, "\033[1mRank") != NULL &&
	    strstr(frame.data, "\033[1mKind detail") != NULL);
	row = strstr(frame.data, "\033[4;36m");
	CHECK(row != NULL);
	end = strstr(row, "\033[0m");
	CHECK(strstr(row, "AWS") < end && strstr(row, "Provider") > end);
	free(frame.data);
	/* The sorted column's header is marked here as anywhere. */
	ui->sort_column[UI_TABLE_KINDS] = 4;
	view->environment.colors = 1;
	memset(&frame, 0, sizeof(frame));
	render(ui, view, &frame);
	view->environment.colors = 0;
	snprintf(sorted, sizeof(sorted), "%sRequests*",
	    ui_presentation_style(UI_STYLE_SELECTED));
	CHECK(strstr(frame.data, sorted) != NULL);
	free(frame.data);
	ui->sort_column[UI_TABLE_KINDS] = -1;
}

/* Whether the region and country headers share a row of the frame. */
static int
kinds_places_beside(struct ui_context *ui, struct ui_view_input *view,
    int width)
{
	struct live_frame frame = {0};
	const char *row, *end, *country;
	int beside;

	view->environment.width = width;
	render(ui, view, &frame);
	row = strstr(frame.data, "Region ");
	REQUIRE(row != NULL && (end = strchr(row, '\n')) != NULL);
	country = strstr(row, "Country ");
	CHECK(country != NULL && strstr(frame.data, "eu-west-1") != NULL &&
	    strstr(frame.data, "Germany") != NULL);
	beside = country < end;
	for (row = frame.data; (end = strchr(row, '\n')) != NULL; row = end + 1)
		CHECK(end - row <= width);
	free(frame.data);
	return beside;
}

/* Regions and countries side by side where both fit, in either view. */
static void
test_kinds_places(struct ui_context *ui, struct ui_view_input *view)
{
	CHECK(kinds_places_beside(ui, view, 180));
	CHECK(!kinds_places_beside(ui, view, 140));
	ui->kinds_detail_visible = 1;
	CHECK(kinds_places_beside(ui, view, 110));
	CHECK(!kinds_places_beside(ui, view, 80));
	ui->kinds_detail_visible = 0;
}

/* On a wide terminal the top row's detail is beside the table. */
static void
test_kinds_beside(struct ui_context *ui, struct ui_view_input *view)
{
	struct ui_environment environment = view->environment;
	struct live_frame frame = {0};
	const char *row, *end, *c;

	CHECK(ui->kinds_row_offset == 0);
	view->environment.width = 160;
	render(ui, view, &frame);
	row = strstr(frame.data, "Rank");
	end = strchr(row, '\n');
	CHECK(strstr(row, "Kind detail") != NULL &&
	    strstr(row, "Kind detail") < end);
	/* A small table: its header beside AWS's row, its values below. */
	row = end + 1;
	end = strchr(row, '\n');
	c = strstr(row, "Provider ");
	CHECK(c != NULL && c < end && strstr(row, " AWS ") < c &&
	    strstr(c, "Kind") < end && strstr(c, "Share") < end);
	row = end + 1;
	end = strchr(row, '\n');
	c = strstr(row, "Google Cloud");
	CHECK(c != NULL && c < end && strstr(c, "AWS") < end &&
	    strstr(c, "cloud") < end && strstr(c, "300") < end);
	/* Then a blank row before the regions. */
	row = end + 1;
	end = strchr(row, '\n');
	c = strstr(row, "Kinds not shown 0");
	CHECK(c != NULL && c < end);
	for (c += 17; c < end; c++)
		CHECK(*c == ' ');
	CHECK(strstr(frame.data, "eu-west-1") != NULL &&
	    strstr(frame.data, "europe-west1") == NULL &&
	    strstr(frame.data, "Germany") != NULL);
	CHECK_STR(frame.data, "d Detail");
	for (row = frame.data; (end = strchr(row, '\n')) != NULL; row = end + 1)
		CHECK(end - row <= 160);
	free(frame.data);
	/* It follows the table. */
	CHECK(ui_context_scroll(ui, 1, 1));
	memset(&frame, 0, sizeof(frame));
	render(ui, view, &frame);
	CHECK(strstr(frame.data, "europe-west1") != NULL &&
	    strstr(frame.data, "eu-west-1") == NULL);
	free(frame.data);
	ui->kinds_row_offset = 0;
	test_kinds_beside_colours(ui, view);
	test_kinds_places(ui, view);
	view->environment.width = 160;
	/* Too few rows: the panel says there is more. */
	view->environment.height = 14;
	memset(&frame, 0, sizeof(frame));
	render(ui, view, &frame);
	CHECK_STR(frame.data, "More: d shows it all.");
	free(frame.data);
	/* Too narrow: the table alone. */
	view->environment = environment;
	memset(&frame, 0, sizeof(frame));
	render(ui, view, &frame);
	CHECK(strstr(frame.data, "Kind detail") == NULL);
	free(frame.data);
}

/*
 * A credit a file declares is in Health's Lookups section; DROP, which
 * declares none, has no line there.
 */
static void
test_kinds_credit(struct ui_context *ui, struct ui_view_input *view)
{
	static const char ranges[] =
	    "# ntpgeo-kinds 2\n"
	    "# kind aws\tAWS\tcloud\tAn invented credit\n"
	    "# kind drop\tSpamhaus DROP\tabuse\n"
	    "3.0.0.0/8\taws\t-\n1.10.16.0/20\tdrop\t-\n";
	struct ui_environment environment = view->environment;
	const struct cloud_table *clouds = ui->clouds;
	struct cloud_table declared;
	int page = ui->page;
	struct live_frame frame = {0};
	char error[128];
	FILE *f;

	memset(&declared, 0, sizeof(declared));
	CHECK((f = fmemopen((void *)(uintptr_t)ranges, strlen(ranges),
		    "r")) != NULL);
	CHECK(cloud_table_parse(&declared, f, error, sizeof(error)) == 0);
	fclose(f);
	ui->clouds = &declared;
	ui->page = UI_PAGE_HEALTH;
	ui->health_view_auto = 0;
	ui->health_detail_visible = 1;
	view->environment.width = 237;
	view->environment.height = 120;
	render(ui, view, &frame);
	CHECK(strstr(frame.data, "An invented credit") != NULL &&
	    strstr(frame.data, "Spamhaus") == NULL);
	free(frame.data);
	ui->clouds = clouds;
	cloud_table_clear(&declared);
	ui->health_detail_visible = 0;
	ui->page = page;
	view->environment = environment;
}

/* Every match of WORD, on every page, from the one help opened on. */
static size_t
help_total(const char *word)
{
	size_t total = ui_help_matches(0, word);
	int page;

	for (page = 1; page <= UI_PAGE_COUNT; page++)
		total += ui_help_matches(page, word);
	return total;
}

static void
help_no_spaces(char *text)
{
	char *to = text;

	for (; *text != '\0'; text++)
		if (*text != ' ')
			*to++ = *text;
	*to = '\0';
}

/* The focused match, read back from what is drawn: it is the word. */
static void
help_check_focus(const struct live_frame *frame, const char *word)
{
	static const char focus[] = "\033[4;36m";
	char got[UI_SEARCH_MAX * 2] = "", want[UI_SEARCH_MAX];
	const char *p = frame->data;

	while ((p = strstr(p, focus)) != NULL) {
		const char *end = strstr(p, "\033[0m");

		p += sizeof(focus) - 1;
		strncat(got, p, (size_t)(end - p));
	}
	/* Spaces apart: a wrap drops the one at a row's end. */
	strlcpy(want, word, sizeof(want));
	help_no_spaces(got);
	help_no_spaces(want);
	CHECK(strcasecmp(got, want) == 0);
}

static void
help_render_status(struct ui_context *ui, const struct ui_view_input *view,
    const char *word, const char *status)
{
	struct live_frame frame = {0};

	render(ui, view, &frame);
	if (word != NULL)
		help_check_focus(&frame, word);
	if (status != NULL)
		CHECK(strstr(frame.data, status) != NULL);
	free(frame.data);
}

/* n visits every match once, and comes back, at any width. */
static void
test_help_search_visits(struct ui_context *ui, struct ui_view_input *view)
{
	static const int widths[] = {40, 60, 80, 120, 237};
	static const char *const words[] = {"stratum", "time server", "SHARE"};
	char status[64];
	size_t w, i, total;
	int width;

	for (w = 0; w < 3; w++) {
		total = help_total(words[w]);
		CHECK(total > 1);
		for (width = 0; width < 5; width++) {
			view->environment.width = widths[width];
			ui->page = UI_PAGE_COUNTRY;
			ui->help_visible = 1;
			type(ui, "/");
			type(ui, words[w]);
			type(ui, "\r");
			CHECK(ui->help_match < total);
			for (i = 0; i < total; i++) {
				snprintf(status, sizeof(status), "%zu of %zu",
				    (ui->help_match % total) + 1, total);
				/* Long status lines are clipped at 40. */
				help_render_status(ui, view, words[w],
				    widths[width] >= 60 ? status : NULL);
				CHECK(ui_context_key(ui, 'n'));
			}
			help_render_status(ui, view, words[w], NULL);
			/* N undoes n, and goes round the other way. */
			i = ui->help_match;
			CHECK(ui_context_key(ui, 'n'));
			CHECK(ui_context_key(ui, 'N') &&
			    ui->help_match == i);
			for (ui->help_match = 0, i = 0; i < 2; i++)
				CHECK(ui_context_key(ui, 'N'));
			CHECK(ui->help_match == total - 2);
			help_render_status(ui, view, words[w], NULL);
			CHECK(ui_context_key(ui, 0x1b) && ui->help_visible &&
			    ui->help_word[0] == '\0');
			CHECK(ui_context_key(ui, 0x1b) && !ui->help_visible);
		}
	}
	view->environment.width = 80;
}

/*
 * The page a help match is on is named as its tab names it: 4 Kinds,
 * 5 Protocol and 6 Health were each given another page's number.
 */
static void
test_help_search_place(struct ui_context *ui, struct ui_view_input *view)
{
	char tab[32], status[64];
	const char *open, *close;
	struct live_frame frame;
	int page, i, colors = view->environment.colors;

	/* Plain, so that the first [ is the selected tab's. */
	view->environment.colors = 0;
	view->environment.width = 120;
	for (page = 1; page <= UI_PAGE_COUNT; page++) {
		ui->page = page;
		ui->help_visible = 1;
		type(ui, "/");
		type(ui, "share");
		type(ui, "\r");
		for (i = 0; i < 12; i++) {
			frame = (struct live_frame){0};
			render(ui, view, &frame);
			CHECK((open = strchr(frame.data, '[')) != NULL &&
			    (close = strchr(open, ']')) != NULL &&
			    (size_t)(close - open) < sizeof(tab));
			memcpy(tab, open + 1, (size_t)(close - open - 1));
			tab[close - open - 1] = '\0';
			snprintf(status, sizeof(status), " of %zu, %s ",
			    help_total("share"), tab);
			CHECK(strstr(frame.data, status) != NULL);
			free(frame.data);
			CHECK(ui_context_key(ui, 'n'));
		}
		CHECK(ui_context_key(ui, 0x1b) && ui_context_key(ui, 0x1b) &&
		    !ui->help_visible);
	}
	view->environment.width = 80;
	view->environment.colors = colors;
}

/* Typing is text, and a search leaves tables and pages alone. */
static void
test_help_search_keys(struct ui_context *ui, struct ui_view_input *view)
{
	char search[sizeof(ui->search)];
	size_t i;

	strlcpy(ui->search[UI_PAGE_COUNTRY], "us",
	    sizeof(ui->search[UI_PAGE_COUNTRY]));
	memcpy(search, ui->search, sizeof(search));
	ui->page = UI_PAGE_COUNTRY;
	ui->help_visible = 1;
	ui->help_scroll = 0;
	help_render_status(ui, view, NULL, "lines 1-");
	type(ui, "/");
	type(ui, "qiM1Cvd?");
	CHECK(strcmp(ui->help_word, "qiM1Cvd?") == 0 && !ui->quit_confirm &&
	    ui->help_visible && ui->page == UI_PAGE_COUNTRY && !ui->monochrome);
	help_render_status(ui, view, NULL, "Search help: qiM1Cvd?_");
	CHECK(memcmp(ui->search, search, sizeof(search)) == 0);
	type(ui, "\r");
	help_render_status(ui, view, NULL, "No match for \"qiM1Cvd?\"");
	ui_context_key(ui, 0x1b);
	/* A word that is nowhere leaves the reader's place alone. */
	ui->help_scroll = 7;
	type(ui, "/`\r");
	help_render_status(ui, view, NULL, "No match for \"`\"");
	CHECK(ui->help_scroll == 7);
	ui_context_key(ui, 0x1b);
	ui->help_scroll = 0;
	type(ui, "/qiM1Cvd?\r");
	/* An arrow while typing keeps the word; a lone Esc clears it. */
	type(ui, "/");
	ui_context_escape_begin(ui);
	CHECK(ui_context_key(ui, 0x1b) && ui->help_word[0] == '\0');
	CHECK(ui_context_escape_sequence(ui) == 1 &&
	    strcmp(ui->help_word, "qiM1Cvd?") == 0 &&
	    ui->help_search_editing);
	CHECK(ui_context_key(ui, 0x1b) && ui->help_word[0] == '\0' &&
	    !ui->help_search_editing && ui->help_visible);
	/* The longest word, and % and \ taken as they are. */
	type(ui, "/");
	for (i = 0; i < UI_SEARCH_MAX + 4; i++)
		ui_context_key(ui, i % 2 ? '%' : '\\');
	CHECK(strlen(ui->help_word) == UI_SEARCH_MAX - 1);
	type(ui, "\r");
	help_render_status(ui, view, NULL, "No match for \"");
	ui_context_key(ui, 0x1b);
	/* The word stays over a page change, and closing help clears it. */
	type(ui, "/");
	type(ui, "stratum");
	type(ui, "\r");
	CHECK(ui->page == UI_PAGE_PROTOCOL);
	ui_context_key(ui, '2');
	help_render_status(ui, view, "stratum", "\"stratum\": ");
	CHECK(ui_context_key(ui, '?') && !ui->help_visible &&
	    ui->help_word[0] == '\0' && ui->page != UI_PAGE_COUNTRY);
	ui->search[UI_PAGE_COUNTRY][0] = '\0';
}

/* Nothing typed in help reaches the page behind it. */
static void
test_help_keys_stay(struct ui_context *ui)
{
	static const int pages[] = {UI_PAGE_COUNTRY, UI_PAGE_NETWORKS,
	    UI_PAGE_SOURCES, UI_PAGE_PROTOCOL, UI_PAGE_HEALTH, UI_PAGE_KINDS};
	const char *key;
	size_t i;

	for (i = 0; i < 6; i++) {
		struct ui_context before;

		ui->page = pages[i];
		ui->help_visible = 1;
		memcpy(&before, ui, sizeof(before));
		for (key = "sSrvdng[]{}"; *key != '\0'; key++)
			ui_context_key(ui, (unsigned char)*key);
		CHECK(memcmp(&before, ui, sizeof(before)) == 0);
		ui->help_visible = 0;
	}
}

static void
test_help_search(void)
{
	struct ui_context ui;
	struct ui_view_input view = {0};

	ui_context_init(&ui);
	view.environment = (struct ui_environment){.width = 80,
	    .height = 24,
	    .version = "test",
	    .colors = 1,
	    .monotonic_now = 1};
	CHECK(help_total("STRATUM") == help_total("stratum") &&
	    help_total("what this page") >= 6);
	test_help_search_visits(&ui, &view);
	test_help_search_place(&ui, &view);
	test_help_search_keys(&ui, &view);
	test_help_keys_stay(&ui);
	ui_context_destroy(&ui);
}

/* AWS's and Google's traffic; every other kind has none. */
static void
kinds_traffic(struct analysis_result *snapshot)
{
	kinds_arrays(snapshot);
	snapshot->requests = 10000;
	/* AWS: 24 of its 200 requests in the last day, from 12 addresses. */
	snapshot->clouds[CLOUD_AWS] = (struct cloud_stats){300, 200, 12, 24};
	snapshot->clouds[CLOUD_GOOGLE] = (struct cloud_stats){100, 50, 4, 50};
	snapshot->cloud_region_rows = 2;
	snapshot->cloud_regions[0] = (struct cloud_region_row){CLOUD_AWS,
	    "eu-west-1", {300, 200, 12, 0}};
	snapshot->cloud_regions[1] = (struct cloud_region_row){CLOUD_GOOGLE,
	    "europe-west1", {100, 50, 4, 0}};
	strlcpy(snapshot->countries[0].code, "DE", CODELEN);
	snapshot->countries[0].total = 5000;
	snapshot->cloud_countries[CLOUD_AWS][0] =
	    (struct cloud_country_stats){250, 10};
	snapshot->registry_loaded = 1;
	snapshot->registry_checked = 8000;
	snapshot->registry_unallocated = 40;
}

/*
 * Tracking off: the provider's addresses are an estimate, marked as on
 * Country; regions and countries keep none, so N/A, not 0. In detail.
 */
static void
test_kinds_estimates(struct ui_context *ui, struct ui_view_input *view,
    struct analysis_result *snapshot)
{
	struct live_frame frame = {0};

	ui->tracking_off = 1;
	snapshot->cloud_regions[0].stats.sources = 0;
	snapshot->cloud_countries[CLOUD_AWS][0].sources = 0;
	render(ui, view, &frame);
	CHECK_STR(frame.data, "~12");
	{
		static const char *const places[] = {"eu-west-1", "Germany"};
		size_t p;

		/*
		 * Each row up to the end of its line, or to the countries
		 * table when the two sit side by side.
		 */
		for (p = 0; p < 2; p++) {
			const char *at = strstr(frame.data, places[p]),
				   *end = at != NULL ? strchr(at, '\n') : NULL;
			const char *next = p == 0 && at != NULL ?
			    strstr(at, "Germany") :
			    NULL;
			const char *na = at != NULL ? strstr(at, "N/A") : NULL;

			if (next != NULL && end != NULL && next < end)
				end = next;
			CHECK(end != NULL && na != NULL && na < end);
		}
	}
	free(frame.data);
	ui->tracking_off = 0;
	snapshot->cloud_regions[0].stats.sources = 12;
	snapshot->cloud_countries[CLOUD_AWS][0].sources = 10;
}

static void
test_kinds_page(void)
{
	static struct analysis_result snapshot;
	struct peeringdb_table peeringdb;
	struct ui_context ui;
	struct ui_view_input view = {0};
	struct live_frame frame = {0};
	struct cloud_table clouds;

	kinds_ranges(&clouds);
	memset(&snapshot, 0, sizeof(snapshot));
	kinds_networks(&snapshot, &peeringdb);
	kinds_traffic(&snapshot);
	ui_context_init(&ui);
	ui.page = UI_PAGE_KINDS;
	ui.clouds = &clouds;
	ui.peeringdb = &peeringdb;
	view.environment = (struct ui_environment){.width = 100,
	    .height = 40,
	    .version = "test",
	    .monotonic_now = 1000000000};
	view.health = (struct ui_health_view){.health = "OK",
	    .ipv6 = "enabled",
	    .filter = "udp dst 123",
	    .wait_mode = "timer"};
	view.analysis = &snapshot;
	render(&ui, &view, &frame);
	CHECK(strstr(frame.data, " | Address kinds\n") != NULL &&
	    strstr(frame.data, "Google Cloud") != NULL);
	/* The table comes first; none of what used to sit above it is left. */
	CHECK(strstr(frame.data, "Unallocated") == NULL &&
	    strstr(frame.data, "Network types") == NULL &&
	    strstr(frame.data, "Categories") == NULL &&
	    strstr(frame.data, "From address kinds") == NULL &&
	    strstr(frame.data, "Sorted by") == NULL &&
	    strstr(frame.data, "Spamhaus Project") == NULL);
	/* Busiest first: AWS's row comes before Google's. */
	CHECK(strstr(frame.data, "AWS") < strstr(frame.data, "Google Cloud"));
	/* Reqs/addr is the last day's: 24 / 12, not 200 / 12. */
	CHECK(strstr(frame.data, "16.67") == NULL &&
	    (strstr(frame.data, "Reqs/addr") == NULL ||
		strstr(frame.data, " 2.00 ") != NULL));
	CHECK(ui.kinds_row_count == 2);
	free(frame.data);
	test_kinds_table_first(&ui, &view);
	test_kinds_quiet(&ui, &view, &snapshot);
	ui.sort_column[UI_TABLE_KINDS] = -1;
	ui.sort_reverse[UI_TABLE_KINDS] = 0;
	test_kinds_beside(&ui, &view);
	test_kinds_credit(&ui, &view);
	kinds_colours(&ui, &view);
	/* d: the first provider's regions and countries. */
	memset(&frame, 0, sizeof(frame));
	CHECK(ui_context_key(&ui, 'd') == UI_ACTION_REDRAW &&
	    ui.kinds_detail_visible && ui_context_table(&ui) == -1);
	render(&ui, &view, &frame);
	CHECK(strstr(frame.data, "Kind detail") != NULL &&
	    strstr(frame.data, "eu-west-1") != NULL &&
	    strstr(frame.data, "europe-west1") == NULL &&
	    strstr(frame.data, "Germany") != NULL);
	free(frame.data);
	test_kinds_estimates(&ui, &view, &snapshot);
	ui.kinds_detail_visible = 0;
	test_protocol_drop(&ui, &view, &snapshot);
	/* Without ranges the page says how to get them. */
	memset(&frame, 0, sizeof(frame));
	ui.kinds_detail_visible = 0;
	ui.clouds = NULL;
	render(&ui, &view, &frame);
	CHECK_STR(frame.data, "share/ntpgeo/setup-kinds.sh");
	free(frame.data);
	ui_context_destroy(&ui);
	cloud_table_clear(&clouds);
	peeringdb_clear(&peeringdb);
}

/* n, as on page 2: the column says it, and sorted rows are redone. */
static void
test_sources_names(struct ui_context *ui, struct ui_view_input *view)
{
	struct live_frame frame = {0};
	uint64_t generation;
	const char *row;

	generation = ui->cache_generation;
	CHECK(ui_context_key(ui, 'n') ==
	    (UI_ACTION_REDRAW | UI_ACTION_INVALIDATE));
	CHECK(!ui->aliases_enabled && ui->cache_generation == generation + 1);
	render(ui, view, &frame);
	row = strstr(frame.data, "Rank");
	CHECK(strstr(row, "Registry name") < strchr(row, '\n'));
	CHECK(strstr(row, " Network") == NULL ||
	    strstr(row, " Network") > strchr(row, '\n'));
	free(frame.data);
	/* Detail shows no such column, so n leaves it alone. */
	ui->source_detail_visible = 1;
	CHECK(ui_context_key(ui, 'n') == 0 && !ui->aliases_enabled);
}

/*
 * Page 3 calls the column what page 2 does, and a long name fits when the
 * terminal has the room: the column grows past 40 as page 2's does.
 */
static void
test_sources_network(void)
{
	static const char name[] = "A Network Name of a Hundred Characters or "
				   "So, Holdings and Partners, of Somewhere "
				   "Far Away Limited";
	static struct analysis_result snapshot;
	static struct live_source source;
	struct ui_context ui;
	struct ui_view_input view;
	struct live_frame frame = {0};

	CHECK(sizeof(name) - 1 > 80);
	memset(&snapshot, 0, sizeof(snapshot));
	memset(&source, 0, sizeof(source));
	memset(&view, 0, sizeof(view));
	source.used = 1;
	source.family = AF_INET;
	source.addr4.s_addr = htonl(0xc0000201);
	source.asn = 64500;
	source.asn_org = name;
	source.packets = 5;
	snapshot.sources = &source;
	snapshot.source_count = snapshot.source_total = 1;
	snapshot.requests = 5;
	view.analysis = &snapshot;
	view.traffic.sources = &source;
	view.traffic.nsources = 1;
	view.traffic.total = 5;
	view.health = (struct ui_health_view){.health = "OK",
	    .ipv6 = "enabled",
	    .filter = "udp dst 123",
	    .wait_mode = "timer"};
	view.environment = (struct ui_environment){.width = 180,
	    .height = 30,
	    .version = "test",
	    .monotonic_now = 1000000000};
	ui_context_init(&ui);
	ui.page = UI_PAGE_SOURCES;
	render(&ui, &view, &frame);
	CHECK(strstr(frame.data, name) != NULL);
	/* Rank on the right, as on every page; then CC and Country. */
	CHECK(strstr(frame.data, "\nRank CC ") != NULL &&
	    strstr(frame.data, "\n   1 ?? ") != NULL);
	CHECK(strstr(frame.data, " Network") != NULL &&
	    strstr(frame.data, " Org ") == NULL &&
	    strstr(frame.data, "Registry name") == NULL &&
	    strstr(frame.data, "n Names") != NULL);
	free(frame.data);
	/* With room left over, the country's name beside its code. */
	view.environment.width = 237;
	memset(&frame, 0, sizeof(frame));
	render(&ui, &view, &frame);
	CHECK_STR(frame.data, "   1 ?? Unknown ");
	free(frame.data);
	view.environment.width = 180;
	test_sources_names(&ui, &view);
	ui_context_destroy(&ui);
}

/*
 * Registration beside location: country detail gives the share and the
 * busiest other registered countries, Health the share of all; nothing
 * without the ranges.
 */
static void
test_registration(void)
{
	static struct analysis_result snapshot;
	struct row rows[1];
	struct ui_context ui;
	struct ui_view_input view = {0};
	struct live_frame frame = {0};

	memset(&snapshot, 0, sizeof(snapshot));
	memset(rows, 0, sizeof(rows));
	snapshot.requests = 5000;
	strlcpy(snapshot.countries[0].code, "DE", CODELEN);
	snapshot.countries[0].total = 5000;
	snapshot.registry_loaded = 1;
	snapshot.registry[0] = (struct registry_located){4000, 400,
	    {"NL", "US", ""}, {300, 100, 0}};
	strlcpy(rows[0].country, "DE", CODELEN);
	rows[0].count = 5000;
	rows[0].pct = 100.0;
	ui_context_init(&ui);
	ui.page = UI_PAGE_COUNTRY;
	ui.traffic_detail_view = 1;
	view.environment = (struct ui_environment){.width = 120,
	    .height = 60,
	    .version = "test",
	    .monotonic_now = 1000000000};
	view.health = (struct ui_health_view){.health = "OK",
	    .ipv6 = "enabled",
	    .filter = "udp dst 123",
	    .wait_mode = "timer",
	    .registry = "loaded",
	    .registry_ranges = 212719,
	    .registry_fetched = "2026-10-30"};
	view.traffic.rows = rows;
	view.traffic.nrows = 1;
	view.traffic.total = 5000;
	view.analysis = &snapshot;
	render(&ui, &view, &frame);
	CHECK(strstr(frame.data,
		   "Registered elsewhere: 10.0% (NL 7.5%, US 2.5%)") != NULL);
	free(frame.data);
	memset(&frame, 0, sizeof(frame));
	ui.page = UI_PAGE_HEALTH;
	ui.health_view_auto = 0;
	ui.health_detail_visible = 0;
	render(&ui, &view, &frame);
	CHECK(strstr(frame.data, "10.0% of located packets registered in "
				  "another country") != NULL &&
	    strstr(frame.data, "Registry 212,719 ranges") != NULL);
	free(frame.data);
	/* Without the ranges: neither line. */
	memset(&frame, 0, sizeof(frame));
	snapshot.registry_loaded = 0;
	view.health.registry = "not found";
	view.health.registry_ranges = 0;
	render(&ui, &view, &frame);
	CHECK(strstr(frame.data, "located packets registered") == NULL &&
	    strstr(frame.data, "Registry not found") != NULL);
	free(frame.data);
	ui_context_destroy(&ui);
}

/*
 * Escape sequences, C1 and bidirectional controls a hostile name might
 * carry. (Not ESC[2J: the display clears the screen with it itself.)
 */
static const char *const hostile_bytes[] = {"\x1b]0;PWNED", "\xc2\x9b",
    "\xe2\x80\xae", "\xe2\x80\xaa", "\xe2\x81\xa6", "\xe2\x80\x8b", "\x07"};

/* The display cells of one line, skipping the display's own sequences. */
static size_t
line_cells(const char *line, const char *end)
{
	size_t cells = 0;

	for (; line < end; line++) {
		unsigned char c = (unsigned char)*line;
		if (c == '\x1b') {
			while (line + 1 < end &&
			    !((line[1] >= 'A' && line[1] <= 'Z') ||
				(line[1] >= 'a' && line[1] <= 'z')))
				line++;
			line++;
			continue;
		}
		if ((c & 0xc0) != 0x80)
			cells++;
	}
	return cells;
}

/*
 * No byte of a hostile name reaches the frame raw, and no line is wider
 * than the terminal. In plain mode there is no ESC at all.
 */
static void
check_hostile_frame(const char *data, int width, int plain)
{
	const char *line, *end;
	size_t i;

	for (i = 0; i < sizeof(hostile_bytes) / sizeof(hostile_bytes[0]); i++)
		if ((line = strstr(data, hostile_bytes[i])) != NULL) {
			end = line;
			while (end > data && end[-1] != '\n')
				end--;
			fprintf(stderr, "hostile bytes %zu shown on: %.*s\n", i,
			    (int)strcspn(end, "\n"), end);
			abort();
		}
	if (plain)
		CHECK(strchr(data, '\x1b') == NULL);
	for (line = data; *line != '\0'; line = *end ? end + 1 : end) {
		end = line + strcspn(line, "\n");
		CHECK(line_cells(line, end) <= (size_t)width);
	}
}

static struct analysis_result hostile_snapshot;
static struct live_asn hostile_asns[2];
static struct live_source hostile_sources[2];
static struct row hostile_rows[1];
static const char hostile_name[] = "\x1b]0;PWNED\x07 a\xe2\x80\xae"
				   "b \xc2\x9b"
				   "2J\xe2\x80\x8b\xe2\x81\xa6"
				   "\xff\xfe\x1b[2J end";

/* A view whose every name from outside data is hostile. */
static void
hostile_view(struct ui_view_input *view)
{
	struct analysis_result *s = &hostile_snapshot;
	size_t p;

	memset(s, 0, sizeof(*s));
	for (p = 0; p < 2; p++) {
		hostile_asns[p].asn = (uint32_t)(64500 + p);
		hostile_asns[p].packets = hostile_asns[p].sources = 10 - p;
		strlcpy(hostile_asns[p].org, hostile_name,
		    sizeof(hostile_asns[p].org));
		memcpy(hostile_asns[p].country, "\x1b[", 3);
		hostile_sources[p].used = 1;
		hostile_sources[p].family = AF_INET;
		hostile_sources[p].addr4.s_addr =
		    htonl(0xc0000201 + (uint32_t)p);
		hostile_sources[p].asn = hostile_asns[p].asn;
		hostile_sources[p].asn_org = hostile_name;
		memcpy(hostile_sources[p].country, "\xe2\x80", 3);
		hostile_sources[p].packets = 5;
	}
	s->asns = hostile_asns;
	s->asn_count = s->asn_total = 2;
	s->sources = hostile_sources;
	s->source_count = 2;
	s->requests = 100;
	memcpy(s->countries[0].code, "\x1b[", 3);
	s->countries[0].total = 100;
	kinds_arrays(s);
	s->clouds[CLOUD_AWS] = (struct cloud_stats){50, 40, 2, 40};
	s->cloud_region_rows = 1;
	s->cloud_regions[0].provider = CLOUD_AWS;
	strlcpy(s->cloud_regions[0].name, hostile_name,
	    sizeof(s->cloud_regions[0].name));
	s->registry_loaded = 1;
	s->registry[0] = (struct registry_located){100, 10,
	    {"\x1b[", "\xe2\x80", ""}, {6, 4, 0}};
	memcpy(hostile_rows[0].country, "\x1b[", 3);
	hostile_rows[0].count = 100;
	hostile_rows[0].pct = 100.0;
	memset(view, 0, sizeof(*view));
	view->analysis = s;
	view->traffic.rows = hostile_rows;
	view->traffic.nrows = 1;
	view->traffic.sources = hostile_sources;
	view->traffic.nsources = 2;
	view->traffic.total = 100;
	view->networks.rows = hostile_asns;
	view->networks.count = 2;
	view->networks.total = 100;
	view->health = (struct ui_health_view){.health = "OK",
	    .ipv6 = "enabled",
	    .filter = "udp dst 123",
	    .wait_mode = "timer",
	    .geoip_type = hostile_name, /* the country database's metadata */
	    .registry = "loaded",
	    .registry_fetched = hostile_name,
	    .registry_changed = hostile_name};
}

/*
 * Names from the network files, the country database's metadata and the
 * kinds file carry escape sequences, C1 and bidirectional controls,
 * zero-width and invalid bytes: every page and detail, plain and on a
 * terminal, at 80 and 200 columns, shows none of them raw.
 */
static void
test_hostile_names(void)
{
	static const int pages[] = {UI_PAGE_COUNTRY, UI_PAGE_NETWORKS,
	    UI_PAGE_SOURCES, UI_PAGE_PROTOCOL, UI_PAGE_HEALTH, UI_PAGE_KINDS};
	struct ui_context ui;
	struct ui_view_input view;
	struct live_frame frame;
	size_t p, k;
	int width, detail, terminal;

	hostile_view(&view);
	for (k = 0; k < 8 * sizeof(pages) / sizeof(pages[0]); k++) {
		p = k / 8;
		terminal = (int)(k & 1);
		width = k & 2 ? 200 : 80;
		detail = (int)((k >> 2) & 1);
		ui_context_init(&ui);
		ui.page = pages[p];
		ui.traffic_detail_view = ui.asn_detail_visible = detail;
		ui.source_detail_visible = ui.kinds_detail_visible = detail;
		ui.health_view_auto = 0;
		ui.health_detail_visible = detail;
		view.environment = (struct ui_environment){.width = width,
		    .height = 60,
		    .terminal_controls = terminal,
		    .colors = terminal,
		    .version = "test",
		    .monotonic_now = 1000000000};
		memset(&frame, 0, sizeof(frame));
		render(&ui, &view, &frame);
		check_hostile_frame(frame.data, width, !terminal);
		free(frame.data);
		ui_context_destroy(&ui);
	}
}

int
main(void)
{
	test_isolation();
	test_network_active_label();
	test_day_ratios_shown();
	test_precedence_and_failure();
	test_search();
	test_scroll_every_view();
	test_help_scroll();
	test_help_tables();
	test_live_controls();
	test_estimated_addresses();
	test_kinds_page();
	test_help_search();
	test_sources_network();
	test_registration();
	test_hostile_names();
	puts("ntpgeo real page dispatch/context tests passed");
	return 0;
}
