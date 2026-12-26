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
#include "../src/peeringdb.h"
#include "ui_test_fixture.h"
#include "check.h"

/*
 * PeeringDB names on screen: the Networks table and its search and sort,
 * network detail (listed, not listed, off), the Sources column and detail,
 * Health's row, and g grouping by organization.
 */

static struct peeringdb_table table;

static void
load_table(void)
{
	static const char text[] = PEERINGDB_HEADER
	    "\n"
	    "# fetched 2026-10-27T04:17:00Z networks 3\n"
	    "4134\tChina Telecom\tChinaNet\tNSP\tGlobal\t308\n"
	    "24444\tCMNET-V4shandong-AS-AP\t\t\tNot Disclosed\t43204\n"
	    "64498\tZeta EX\tZeta Cable\tCable/DSL/ISP\tMiddle East\t9001\n";
	char error[256];
	FILE *f = tmpfile();
	CHECK(f != NULL);
	fputs(text, f);
	rewind(f);
	CHECK(peeringdb_parse(&table, f, error, sizeof(error)) == 0 &&
	    table.count == 3);
	fclose(f);
}

static char *
render(struct analysis_result *snapshot, int page)
{
	struct live_frame frame = {0};
	uint64_t total;
	ui_context.page = page;
	test_render.frame = &frame;
	test_sync();
	if (page == UI_PAGE_NETWORKS) {
		ui_context_prepare_networks(&ui_context, snapshot, &total);
		test_networks(&test_render, snapshot, total, 0, 0);
	} else
		CHECK(ui_page_dispatch(&test_render) == 0);
	live_frame_finish(&test_render, &frame);
	test_render.frame = NULL;
	CHECK(!frame.failed);
	return frame.data;
}

/*
 * The lookup counts in one table, then a blank row and the reference data
 * they use in another: none of the files sits among the counts.
 */
static void
check_reference_table(const char *data)
{
	const char *lookups = strstr(data, "Lookup "),
		   *reference = strstr(data, "Reference data "),
		   *last = strstr(data, "Observed IPv6"),
		   *files[] = {strstr(data, "Country database"),
		       strstr(data, "IPtoASN ranges"),
		       strstr(data, "PeeringDB names")};
	const char *row, *above;
	size_t i, column;

	CHECK(lookups != NULL && reference != NULL && last != NULL &&
	    lookups < last && last < reference);
	for (i = 0; i < sizeof(files) / sizeof(files[0]); i++)
		CHECK(files[i] != NULL && files[i] > reference);
	/* The row above the second header is blank in the Lookups column. */
	for (row = reference; row > data && row[-1] != '\n'; row--)
		;
	column = (size_t)(reference - row);
	CHECK(row > data);
	for (above = row - 1; above > data && above[-1] != '\n'; above--)
		;
	for (i = 0; i < 14 && above + column + i < row - 1; i++)
		CHECK(above[column + i] == ' ');
}

/* The table's header row, and not just the page, says whose names they are. */
static void
check_name_header(const char *data, const char *shown, const char *gone)
{
	const char *row = strstr(data, "Rank"), *end = strchr(row, '\n');
	const char *name = strstr(row, shown), *other = strstr(row, gone);

	CHECK(name != NULL && name < end);
	CHECK(other == NULL || other > end);
}

/* With room to spare, every view names the country as well as its code. */
static void
check_country_column(struct analysis_result *snapshot)
{
	char *data;
	int view;

	test_view.environment.width = 300;
	for (view = 0; view < 3; view++) {
		ui_context.asn_view = view;
		data = render(snapshot, UI_PAGE_NETWORKS);
		CHECK_STR(data, " NO Norway ");
		free(data);
	}
	ui_context.asn_view = 0;
	test_view.environment.width = 160;
}

/*
 * At 237 columns, long names and long registry text still leave Country its
 * room: names have up to 60 columns first, then Country, then the rest.
 */
static void
check_country_beside_long_names(struct analysis_result *snapshot,
    struct live_asn *asns)
{
	char saved[2][sizeof(asns[0].org)], name[121];
	char *data;
	int view, aliases;

	memset(name, 'y', sizeof(name) - 1);
	name[sizeof(name) - 1] = '\0';
	strlcpy(saved[0], asns[1].org, sizeof(saved[0]));
	strlcpy(saved[1], asns[3].org, sizeof(saved[1]));
	strlcpy(asns[1].org, name, sizeof(asns[1].org));
	strlcpy(asns[3].org, name, sizeof(asns[3].org));
	test_view.environment.width = 237;
	for (aliases = 0; aliases <= 1; aliases++)
		for (view = 0; view < 3; view++) {
			ui_context.asn_view = view;
			ui_context.aliases_enabled = aliases;
			data = render(snapshot, UI_PAGE_NETWORKS);
			CHECK(strstr(data, " Country ") != NULL &&
			    strstr(data, " NO Norway ") != NULL);
			free(data);
		}
	ui_context.asn_view = 0;
	ui_context.aliases_enabled = 1;
	test_view.environment.width = 160;
	strlcpy(asns[1].org, saved[0], sizeof(asns[1].org));
	strlcpy(asns[3].org, saved[1], sizeof(asns[3].org));
}

/*
 * Rank is as wide as the ranks on screen, as on Country and Sources: with
 * 1,200 networks the first screen starts at the left edge, and the column
 * widens only when 1,000 is shown.
 */
static void
check_rank_column(void)
{
	static struct live_asn many[1200];
	struct analysis_result snapshot = {0};
	char *data;
	const char *row;
	int i;

	for (i = 0; i < 1200; i++) {
		many[i].asn = (uint32_t)(100000 + i);
		snprintf(many[i].org, sizeof(many[i].org), "NET-%d", i);
		strlcpy(many[i].country, "NO", sizeof(many[i].country));
		many[i].packets = (uint64_t)(5000 - i);
		many[i].sources = 1;
	}
	snapshot.asns = many;
	snapshot.asn_count = snapshot.asn_total = 1200;
	snapshot.requests = 5000000;
	snapshot.start_ns = 1000000000ULL;
	snapshot.asof_ns = 1001000000000ULL;
	ui_context.asn_row_offset = 0;
	data = render(&snapshot, UI_PAGE_NETWORKS);
	row = strstr(data, "\nRank CC ");
	CHECK(row != NULL && strncmp(strchr(row + 1, '\n') + 1, "   1 NO ",
				  8) == 0);
	free(data);
	ui_context.asn_row_offset = 990;
	data = render(&snapshot, UI_PAGE_NETWORKS);
	CHECK(strstr(data, "\n Rank CC ") != NULL &&
	    strstr(data, "\n  991 NO ") != NULL &&
	    strstr(data, "\n1,000 NO ") != NULL);
	free(data);
	ui_context.asn_row_offset = 0;
}

/* A long name takes the room there is, in every view, and no more. */
static void
check_long_names(struct analysis_result *snapshot, struct live_asn *asns)
{
	char saved[sizeof(asns[3].org)], name[121];
	const char *p, *e;
	char *data;
	int view;

	memset(name, 'x', sizeof(name) - 1);
	name[sizeof(name) - 1] = '\0';
	memcpy(name + 110, " the end.", 9);
	CHECK(strlen(name) == 120 && strlen(name) < sizeof(asns[3].org));
	strlcpy(saved, asns[3].org, sizeof(saved));
	strlcpy(asns[3].org, name, sizeof(asns[3].org));
	test_view.environment.width = 300;
	for (view = 0; view < 3; view++) {
		ui_context.asn_view = view;
		ui_context.aliases_enabled = 1;
		data = render(snapshot, UI_PAGE_NETWORKS);
		CHECK(strstr(data, name) != NULL);
		free(data);
		ui_context.aliases_enabled = 0;
		data = render(snapshot, UI_PAGE_NETWORKS);
		CHECK(strstr(data, name) != NULL);
		free(data);
	}
	ui_context.asn_view = 0;
	ui_context.aliases_enabled = 1;
	/* Cut where the terminal ends, with the row inside it. */
	test_view.environment.width = 130;
	data = render(snapshot, UI_PAGE_NETWORKS);
	CHECK(strstr(data, " the end.") == NULL);
	for (p = data; (e = strchr(p, '\n')) != NULL; p = e + 1)
		CHECK(e - p <= 130);
	free(data);
	test_view.environment.width = 160;
	strlcpy(asns[3].org, saved, sizeof(asns[3].org));
}

static void
check_networks(void)
{
	char *data;
	int i;
	static struct live_asn asns[4];
	struct analysis_result snapshot = {0};
	static const uint32_t ids[] = {64498, 4134, 24444, 64512};
	static const char *const orgs[] = {"ZETA-EX",
	    "CHINANET-BACKBONE No.31,Jin-rong Street",
	    "CMNET-V4SHANDONG-AS-AP Shandong Mobile", "PRIVATE-EXAMPLE"};
	for (i = 0; i < 4; i++) {
		asns[i].asn = ids[i];
		strlcpy(asns[i].org, orgs[i], sizeof(asns[i].org));
		strlcpy(asns[i].country, "NO", sizeof(asns[i].country));
		asns[i].packets = (uint64_t)(1000 - i * 100);
		asns[i].sources = 10;
	}
	snapshot.asns = asns;
	snapshot.asn_count = snapshot.asn_total = 4;
	snapshot.requests = 4000;
	snapshot.start_ns = 1000000000ULL;
	snapshot.asof_ns = 1001000000000ULL;
	test_view.environment.width = 160;
	test_view.environment.height = 30;
	output_mode = OUTPUT_PLAIN;
	ui_context.peeringdb = &table;
	data = render(&snapshot, UI_PAGE_NETWORKS);
	/* Alias, PeeringDB name, registry text over a bare handle, unlisted. */
	CHECK(strstr(data, "Zeta Online") != NULL &&
	    strstr(data, "China Telecom") != NULL);
	CHECK(strstr(data, "CMNET-V4SHANDONG-AS-AP Shandong Mobile") != NULL &&
	    strstr(data, "PRIVATE-EXAMPLE") != NULL);
	free(data);
	/*
	 * Wide enough for both names in full (here 160 is one column short):
	 * the registry text in its own column, on the same row, blank where it
	 * is the name shown.
	 */
	data = render(&snapshot, UI_PAGE_NETWORKS);
	CHECK(strstr(data, "Registry name") == NULL);
	free(data);
	test_view.environment.width = 180;
	data = render(&snapshot, UI_PAGE_NETWORKS);
	const char *line = strstr(data, "China Telecom"),
		   *end = line != NULL ? strchr(line, '\n') : NULL;
	CHECK_STR(data, " Registry name ");
	CHECK(end != NULL && strstr(line, "CHINANET-BACKBONE") != NULL &&
	    strstr(line, "CHINANET-BACKBONE") < end);
	line = strstr(data, "Zeta Online");
	end = strchr(line, '\n');
	CHECK(
	    strstr(line, "ZETA-EX") != NULL && strstr(line, "ZETA-EX") < end);
	line = strstr(data, "PRIVATE-EXAMPLE");
	end = strchr(line, '\n');
	CHECK(strstr(line + 1, "PRIVATE-EXAMPLE") == NULL ||
	    strstr(line + 1, "PRIVATE-EXAMPLE") > end);
	for (const char *p = data, *e; (e = strchr(p, '\n')) != NULL; p = e + 1)
		CHECK(e - p <= 180);
	free(data);
	/* Narrow: one name column, as before. */
	test_view.environment.width = 100;
	data = render(&snapshot, UI_PAGE_NETWORKS);
	CHECK(strstr(data, "Registry name") == NULL &&
	    strstr(data, "China Telecom") != NULL);
	free(data);
	test_view.environment.width = 160;
	/* n: registry text everywhere, and no second column. */
	ui_context.aliases_enabled = 0;
	data = render(&snapshot, UI_PAGE_NETWORKS);
	CHECK(strstr(data, "ZETA-EX") != NULL &&
	    strstr(data, "CHINANET-BACKBONE") != NULL &&
	    strstr(data, "China Telecom") == NULL);
	check_name_header(data, "Registry name", "Network");
	free(data);
	for (i = 1; i <= 2; i++) {
		ui_context.asn_view = i;
		data = render(&snapshot, UI_PAGE_NETWORKS);
		check_name_header(data, "Registry name", "Network");
		free(data);
	}
	ui_context.asn_view = 0;
	ui_context.aliases_enabled = 1;
	data = render(&snapshot, UI_PAGE_NETWORKS);
	check_name_header(data, "Network", "Registry name");
	free(data);
	check_long_names(&snapshot, asns);
	check_country_column(&snapshot);
	check_country_beside_long_names(&snapshot, asns);
	check_rank_column();
	/* Search finds the PeeringDB name and aka. */
	strlcpy(ui_context.search[UI_PAGE_NETWORKS], "chinanet",
	    sizeof(ui_context.search[UI_PAGE_NETWORKS]));
	data = render(&snapshot, UI_PAGE_NETWORKS);
	CHECK(strstr(data, "China Telecom") != NULL &&
	    strstr(data, "Zeta Online") == NULL);
	free(data);
	strlcpy(ui_context.search[UI_PAGE_NETWORKS], "Zeta Cable",
	    sizeof(ui_context.search[UI_PAGE_NETWORKS]));
	data = render(&snapshot, UI_PAGE_NETWORKS);
	CHECK(strstr(data, "Zeta Online") != NULL &&
	    strstr(data, "China Telecom") == NULL);
	free(data);
	ui_context.search[UI_PAGE_NETWORKS][0] = '\0';
	/*
	 * Sorting on Network uses the shown names, ignoring case: China
	 * Telecom, CMNET..., PRIVATE..., Zeta Online.
	 */
	ui_context.sort_column[UI_TABLE_NETWORKS] = 4;
	ui_context.sort_reverse[UI_TABLE_NETWORKS] = 0;
	data = render(&snapshot, UI_PAGE_NETWORKS);
	const char *cmnet = strstr(data, "CMNET-V4SHANDONG"),
		   *china = strstr(data, "China Telecom"),
		   *private = strstr(data, "PRIVATE-EXAMPLE"),
		   *zeta = strstr(data, "Zeta Online");
	CHECK(
	    cmnet != NULL && china != NULL && private != NULL && zeta != NULL);
	CHECK(china < cmnet && cmnet < private && private < zeta);
	free(data);
	/* n changes the names, so the rows are put in order again. */
	uint64_t generation = ui_context.cache_generation;
	CHECK(ui_context_key(&ui_context, 'n') ==
	    (UI_ACTION_REDRAW | UI_ACTION_INVALIDATE));
	CHECK(!ui_context.aliases_enabled &&
	    ui_context.cache_generation == generation + 1);
	ui_context_key(&ui_context, 'n');
	ui_context.sort_column[UI_TABLE_NETWORKS] = -1;
	/* Detail: listed with aka, type, scope and page; not listed; off. */
	ui_context.asn_detail_visible = 1;
	ui_context.asn_detail_scroll = 0;
	ui_context.asn_row_offset = 1;
	data = render(&snapshot, UI_PAGE_NETWORKS);
	CHECK(strstr(data, "PeeringDB China Telecom | Declared type NSP") !=
	    NULL);
	CHECK(strstr(data, "Also known as ChinaNet") != NULL &&
	    strstr(data, "Scope Global | Page peeringdb.com/net/308") != NULL);
	free(data);
	ui_context.asn_row_offset = 3;
	data = render(&snapshot, UI_PAGE_NETWORKS);
	CHECK_STR(data, "PeeringDB not listed");
	free(data);
	ui_context.peeringdb = NULL;
	data = render(&snapshot, UI_PAGE_NETWORKS);
	CHECK_STR(data, "PeeringDB off");
	free(data);
	ui_context.asn_detail_visible = 0;
	ui_context.asn_row_offset = 0;
	ui_context.peeringdb = &table;
}

static struct peeringdb_table orgs;
static struct live_asn org_asns[4];
static struct analysis_result org_snapshot;

/* China Telecom's two networks, China Mobile's one, and one unlisted. */
static void
load_orgs(void)
{
	static const char text[] = PEERINGDB_HEADER_ORGS "\n"
	    "4134\tChina Telecom\t\tNSP\tGlobal\t308\t100\t"
	    "China Telecom Group\n"
	    "4809\tCN2\t\tNSP\tGlobal\t309\t100\tChina Telecom Group\n"
	    "24444\tCMNET\t\tNSP\tGlobal\t310\t200\tChina Mobile\n";
	static const uint32_t ids[] = {4134, 4809, 24444, 64512};
	static const uint64_t packets[] = {1000, 500, 800, 100};
	char error[256];
	FILE *f = tmpfile();
	int i;

	CHECK(f != NULL);
	fputs(text, f);
	rewind(f);
	CHECK(peeringdb_parse(&orgs, f, error, sizeof(error)) == 0);
	fclose(f);
	for (i = 0; i < 4; i++) {
		org_asns[i].asn = ids[i];
		strlcpy(org_asns[i].country, i == 3 ? "NO" : "CN",
		    sizeof(org_asns[i].country));
		org_asns[i].packets = packets[i];
		org_asns[i].sources = packets[i] / 100;
		org_asns[i].versions.packets[4] = packets[i];
	}
	org_snapshot.asns = org_asns;
	org_snapshot.asn_count = org_snapshot.asn_total = 4;
	org_snapshot.requests = 2400;
	org_snapshot.start_ns = 1000000000ULL;
	org_snapshot.asof_ns = 1001000000000ULL;
}

/*
 * g: an organization's networks in one row with summed figures, named
 * with their number; alone when not in PeeringDB; search before grouping.
 */
static void
check_grouped_table(void)
{
	const struct live_asn *top = &ui_context.sort_cache[0];
	char *data;

	ui_context.peeringdb = &orgs;
	ui_context.sort_column[UI_TABLE_NETWORKS] = -1;
	ui_context.page = UI_PAGE_NETWORKS;
	CHECK(ui_context_key(&ui_context, 'g') != 0 && ui_context.asn_grouped);
	data = render(&org_snapshot, UI_PAGE_NETWORKS);
	top = &ui_context.sort_cache[0];
	CHECK(ui_context.asn_groups_shown && ui_context.sort_cache_count == 3);
	CHECK(top->asn == 4134 && top->packets == 1500 &&
	    top->sources == 15 && top->versions.packets[4] == 1500 &&
	    !top->multi_country);
	CHECK(ui_context_group_size(&ui_context, 0) == 2 &&
	    ui_context_group_size(&ui_context, 1) == 1);
	CHECK(strstr(data, "Network ranking by organisation") != NULL &&
	    strstr(data, "China Telecom Group (2 networks)") != NULL &&
	    strstr(data, "China Mobile") != NULL &&
	    strstr(data, "CMNET") == NULL &&
	    strstr(data, "Rows 1-3 of 3") != NULL);
	free(data);
	/* Search first: only CN2 matches, so its group holds one network. */
	strlcpy(ui_context.search[UI_PAGE_NETWORKS], "CN2",
	    sizeof(ui_context.search[UI_PAGE_NETWORKS]));
	data = render(&org_snapshot, UI_PAGE_NETWORKS);
	CHECK(ui_context.sort_cache_count == 1 &&
	    ui_context.sort_cache[0].packets == 500 &&
	    ui_context_group_size(&ui_context, 0) == 1);
	free(data);
	/* An organization's name finds its networks. */
	strlcpy(ui_context.search[UI_PAGE_NETWORKS], "telecom group",
	    sizeof(ui_context.search[UI_PAGE_NETWORKS]));
	data = render(&org_snapshot, UI_PAGE_NETWORKS);
	CHECK(ui_context.sort_cache_count == 1 &&
	    ui_context_group_size(&ui_context, 0) == 2);
	free(data);
	ui_context.search[UI_PAGE_NETWORKS][0] = '\0';
}

/* Detail lists the networks; a version 1 file says it has none. */
static void
check_group_detail(void)
{
	const char *list;
	char *data;

	ui_context.asn_detail_visible = 1;
	ui_context.asn_detail_scroll = 0;
	ui_context.asn_row_offset = 0;
	data = render(&org_snapshot, UI_PAGE_NETWORKS);
	list = strstr(data, "Networks in this organisation:");
	CHECK(strstr(data, "Organisation China Telecom Group (2 networks)") !=
	    NULL);
	CHECK(list != NULL && strstr(list, "AS4134") != NULL &&
	    strstr(list, "AS4809") != NULL &&
	    strstr(list, "AS4134") < strstr(list, "AS4809"));
	free(data);
	ui_context.asn_detail_visible = 0;
	ui_context.peeringdb = &table;
	data = render(&org_snapshot, UI_PAGE_NETWORKS);
	CHECK(strstr(data, "has no organisations") != NULL &&
	    ui_context.sort_cache_count == 4);
	free(data);
	CHECK(ui_context_key(&ui_context, 'g') != 0 &&
	    !ui_context.asn_grouped);
	data = render(&org_snapshot, UI_PAGE_NETWORKS);
	CHECK(!ui_context.asn_groups_shown &&
	    strstr(data, "has no organisations") == NULL);
	free(data);
	peeringdb_clear(&orgs);
}

static void
check_sources_and_health(void)
{
	char *data;
	struct live_source source = {0};
	char cells[6][128];
	source.used = 1;
	source.asn = 4134;
	source.asn_org = "CHINANET-BACKBONE";
	source.family = AF_INET;
	CHECK(inet_pton(AF_INET, "192.0.2.1", &source.addr4) == 1);
	traffic_source_cells(&test_render, &source, 100, cells);
	CHECK(strcmp(cells[1], "China Telecom") == 0);
	source.asn = 0;
	source.asn_org = NULL;
	traffic_source_cells(&test_render, &source, 100, cells);
	CHECK(strcmp(cells[1], "unknown") == 0);
	/* Health's technical Lookups section says what is loaded. */
	test_view.health = (struct ui_health_view){.health = "OK",
	    .ipv6 = "enabled",
	    .filter = "udp dst 123",
	    .wait_mode = "poll+timer",
	    .peeringdb = "loaded"};
	ui_context.health_view_auto = 0;
	ui_context.health_detail_visible = 1;
	ui_context.health_row_offset = 0;
	test_view.environment.width = 237;
	test_view.environment.height = 62;
	data = render(NULL, UI_PAGE_HEALTH);
	CHECK(strstr(data, "PeeringDB names") != NULL &&
	    strstr(data, "3 networks") != NULL &&
	    strstr(data, "fetched 2026-10-27") != NULL);
	check_reference_table(data);
	free(data);
	ui_context.peeringdb = NULL;
	test_view.health.peeringdb = "not found";
	data = render(NULL, UI_PAGE_HEALTH);
	CHECK(strstr(data, "PeeringDB names") != NULL &&
	    strstr(data, "not found") != NULL);
	free(data);
	ui_context.health_detail_visible = 0;
}

int
main(void)
{
	test_fixture_init();
	load_table();
	check_networks();
	load_orgs();
	check_grouped_table();
	check_group_detail();
	ui_context.peeringdb = &table;
	check_sources_and_health();
	peeringdb_clear(&table);
	puts("PeeringDB UI tests passed: names, n, search by name and aka, "
	     "name sort, detail listed/not listed/off, Sources, Health, "
	     "grouping by organisation");
	return 0;
}
