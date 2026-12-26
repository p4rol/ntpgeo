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
#include <sys/socket.h>

#include <arpa/inet.h>
#include <assert.h>
#include <time.h>

#include "../src/ui_render.h"
#include "check.h"

/*
 * Sorting the ranked tables: s, S and r visit the shown columns, the
 * sorted header and status line say what happened, narrow terminals never
 * hide the sorted column, ties are stable, search and sort combine, and
 * Sources sorts a large snapshot within a time budget.
 */

static const char *const countries[] = {"US", "DE", "BR", "JP", "NO", "CN"};

static void
draw(struct ui_context *ui, struct ui_view_input *view, char *out, size_t size)
{
	struct live_frame frame = {0};
	struct ui_render_context ctx = {&frame, ui, view};
	CHECK(ui_page_dispatch(&ctx) == 0);
	live_frame_finish(&ctx, &frame);
	CHECK(!frame.failed);
	strlcpy(out, frame.data, size);
	free(frame.data);
}

static void
fixture(struct row rows[6], struct ui_view_input *view, int width)
{
	int i;
	memset(rows, 0, 6 * sizeof(rows[0]));
	for (i = 0; i < 6; i++) {
		strlcpy(rows[i].country, countries[i], sizeof(rows[i].country));
		/*
		 * Packets fall with i; addresses rise; two rows tie on packets.
		 */
		rows[i].count = i == 3 ? 400 : (uint64_t)(600 - 100 * i);
		rows[i].sources = (uint64_t)(i + 1);
		rows[i].requests_mode3 = rows[i].count / 2;
		rows[i].versions.packets[4] = rows[i].count;
		rows[i].versions.sources[4] = rows[i].sources;
		rows[i].pct = (double)rows[i].count / 21.0;
	}
	memset(view, 0, sizeof(*view));
	view->environment = (struct ui_environment){.width = width,
	    .height = 30,
	    .version = "test",
	    .monotonic_now = 1};
	view->traffic =
	    (struct ui_traffic_view){.rows = rows, .nrows = 6, .total = 2100};
}

/* The header row's Rank, which a versions table's ranking marks * or ^. */
static const char *
rank_header(const char *frame)
{
	const char *at = frame;

	while ((at = strstr(at, "Rank")) != NULL) {
		if (at[4] == ' ' || at[4] == '*' || at[4] == '^')
			return at;
		at += 4;
	}
	return NULL;
}

/* First data row's country code: the line after the header row. */
static const char *
first_row(const char *frame, char *code)
{
	const char *line;
	int i;
	const char *header = rank_header(frame);
	CHECK(header != NULL);
	line = strchr(header, '\n') + 1;
	for (i = 0; i < 6; i++)
		if (strstr(line, countries[i]) != NULL &&
		    strstr(line, countries[i]) < strchr(line, '\n')) {
			strlcpy(code, countries[i], 3);
			return code;
		}
	return "";
}

static void
test_keys_visit_shown_columns(void)
{
	int table;
	struct ui_context ui;
	ui_context_init(&ui);
	/* s walks every shown column after Rank and wraps; S walks back. */
	for (table = 0; table < UI_TABLES; table++) {
		int columns = ui_table_columns(table),
		    ranking = table == UI_TABLE_COUNTRY_VERSIONS ||
		    table == UI_TABLE_NETWORK_VERSIONS;
		ui.page = table <= UI_TABLE_COUNTRY_VALIDATION ?
		    UI_PAGE_COUNTRY :
		    table <= UI_TABLE_NETWORK_VALIDATION ? UI_PAGE_NETWORKS :
		    table == UI_TABLE_SOURCES		 ? UI_PAGE_SOURCES :
							   UI_PAGE_KINDS;
		ui.country_view = table == UI_TABLE_COUNTRY_VERSIONS ? 1 :
		    table == UI_TABLE_COUNTRY_VALIDATION             ? 2 :
								       0;
		ui.asn_view = table == UI_TABLE_NETWORK_VERSIONS ? 1 :
		    table == UI_TABLE_NETWORK_VALIDATION         ? 2 :
								   0;
		CHECK(ui_context_table(&ui) == table);
		ui.sort_column[table] = ranking ? -1 : 1;
		int visited = 0, start = ui.sort_column[table];
		do {
			int expected;
			int before = ui.sort_column[table];
			CHECK(ui_context_key(&ui, 's') & UI_ACTION_INVALIDATE);
			expected = before < 1    ? 1 :
			    before + 1 < columns ? before + 1 :
			    ranking              ? -1 :
						   1;
			CHECK(ui.sort_column[table] == expected);
			visited++;
		} while (ui.sort_column[table] != start);
		CHECK(visited == columns - 1 + ranking);
		CHECK(ui_context_key(&ui, 'S') &&
		    ui.sort_column[table] ==
			(ranking ? columns - 1 : columns - 1));
		CHECK(
		    ui_context_key(&ui, 's') && ui.sort_column[table] == start);
		/* r reverses and restores; a new column starts natural. */
		CHECK(ui_context_key(&ui, 'r') && ui.sort_reverse[table]);
		CHECK(ui_context_key(&ui, 's') && !ui.sort_reverse[table]);
		CHECK(ui_context_key(&ui, 'r') && ui_context_key(&ui, 'r') &&
		    !ui.sort_reverse[table]);
	}
	/* Only shown columns are visited. */
	ui.page = UI_PAGE_COUNTRY;
	ui.country_view = 0;
	ui.sort_column[UI_TABLE_COUNTRY] = 3;
	ui.sort_shown[UI_TABLE_COUNTRY] = (1U << 1) | (1U << 3) | (1U << 10);
	CHECK(
	    ui_context_key(&ui, 's') && ui.sort_column[UI_TABLE_COUNTRY] == 10);
	CHECK(
	    ui_context_key(&ui, 's') && ui.sort_column[UI_TABLE_COUNTRY] == 1);
	/* No sorting in detail views, on other pages, or with help open. */
	ui.traffic_detail_view = 1;
	CHECK(ui_context_key(&ui, 's') == 0 &&
	    ui.sort_column[UI_TABLE_COUNTRY] == 1);
	ui.traffic_detail_view = 0;
	ui.help_visible = 1;
	CHECK(ui_context_table(&ui) == -1);
	ui.help_visible = 0;
	ui.page = UI_PAGE_HEALTH;
	CHECK(
	    ui_context_key(&ui, 'r') == UI_ACTION_REDRAW && ui.rates_view == 1);
	ui_context_destroy(&ui);
}

static void
test_marker_status_and_order(void)
{
	struct ui_context ui;
	struct ui_view_input view;
	struct row rows[6];
	char out[16384], code[3];
	ui_context_init(&ui);
	fixture(rows, &view, 120);
	draw(&ui, &view, out, sizeof(out));
	CHECK(strstr(out, "Sorted by") == NULL);
	CHECK(strstr(out, "Packets*") != NULL &&
	    strcmp(first_row(out, code), "US") == 0);
	/* Reversed: fewest packets first, marker ^. */
	CHECK(ui_context_key(&ui, 'r'));
	draw(&ui, &view, out, sizeof(out));
	CHECK(strstr(out, "Sorted by") == NULL &&
	    strstr(out, "Packets^") != NULL);
	CHECK(strcmp(first_row(out, code), "CN") == 0);
	/* Country names sort A to Z: Brazil first. */
	ui.sort_column[UI_TABLE_COUNTRY] = 2;
	ui.sort_reverse[UI_TABLE_COUNTRY] = 0;
	draw(&ui, &view, out, sizeof(out));
	CHECK(strstr(out, "Country*") != NULL &&
	    strcmp(first_row(out, code), "BR") == 0);
	/* Addresses: largest first. */
	ui.sort_column[UI_TABLE_COUNTRY] = 8;
	draw(&ui, &view, out, sizeof(out));
	CHECK(strcmp(first_row(out, code), "CN") == 0);
	/* Search and sort combine: only matching rows, in the chosen order. */
	strlcpy(ui.search[UI_PAGE_COUNTRY], "i",
	    sizeof(ui.search[UI_PAGE_COUNTRY]));
	draw(&ui, &view, out, sizeof(out));
	CHECK(strstr(out, "Filter \"i\"") != NULL &&
	    strstr(out, "Germany") == NULL);
	CHECK(strcmp(first_row(out, code), "CN") == 0);
	ui.search[UI_PAGE_COUNTRY][0] = '\0';
	/*
	 * A version table's packet ranking has no column of its own: Rank
	 * carries the mark, and no line says it (until 3.93.0, one did).
	 */
	ui.country_view = 1;
	draw(&ui, &view, out, sizeof(out));
	CHECK(strstr(out, "Rank*") != NULL && strstr(out, "Sorted by") == NULL);
	CHECK(strcmp(first_row(out, code), "US") == 0);
	ui.sort_reverse[UI_TABLE_COUNTRY_VERSIONS] = 1;
	draw(&ui, &view, out, sizeof(out));
	CHECK(strstr(out, "Rank^") != NULL && strstr(out, "Rank*") == NULL &&
	    strstr(out, "Sorted by") == NULL);
	CHECK(strcmp(first_row(out, code), "CN") == 0);
	/* Another column takes the mark from Rank. */
	ui.sort_column[UI_TABLE_COUNTRY_VERSIONS] = 3;
	ui.sort_reverse[UI_TABLE_COUNTRY_VERSIONS] = 0;
	draw(&ui, &view, out, sizeof(out));
	CHECK(strstr(out, "Rank*") == NULL && strstr(out, "Rank^") == NULL &&
	    strstr(out, "NTPv1*") != NULL);
	ui_context_destroy(&ui);
}

/*
 * The NTP versions view sorts by its own columns: addresses per version,
 * the old-version share, and packets per address. Each has its own leader.
 */
static void
test_version_columns(void)
{
	static const struct {
		int column;
		const char *header, *first;
	} cases[] = {
		{5, "NTPv3*", "JP"},
		{7, "Old ver%*", "BR"},
		{9, "v2 Pkts/addr*", "DE"},
	};
	struct ui_context ui;
	struct ui_view_input view;
	struct row rows[6];
	char out[16384], code[3];
	size_t i;

	ui_context_init(&ui);
	fixture(rows, &view, 200);
	for (i = 0; i < 6; i++)
		rows[i].versions.sources[3] = i;
	rows[3].versions.sources[3] = 50;
	rows[2].versions.packets[1] = 300; /* 300 of Brazil's 400: 75% */
	rows[1].versions.packets[2] = rows[1].day[2] = 90;
	rows[1].versions.sources[2] = 1;
	rows[4].versions.packets[2] = rows[4].day[2] = 10;
	rows[4].versions.sources[2] = 5;
	ui.country_view = 1;
	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		ui.sort_column[UI_TABLE_COUNTRY_VERSIONS] = cases[i].column;
		draw(&ui, &view, out, sizeof(out));
		CHECK_STR(out, cases[i].header);
		CHECK(strcmp(first_row(out, code), cases[i].first) == 0);
	}
	ui_context_destroy(&ui);
}

static void
test_narrow_keeps_sorted_column(void)
{
	struct ui_context ui;
	struct ui_view_input view;
	struct row rows[6];
	char out[16384];
	ui_context_init(&ui);
	fixture(rows, &view, 60);
	/* Reqs/addr is the first column dropped for width; sorted, it stays. */
	ui.sort_column[UI_TABLE_COUNTRY] = 9;
	draw(&ui, &view, out, sizeof(out));
	CHECK_STR(out, "Reqs/addr*");
	CHECK((ui.sort_shown[UI_TABLE_COUNTRY] & (1U << 9)) != 0);
	CHECK((ui.sort_shown[UI_TABLE_COUNTRY] & (1U << 8)) == 0);
	for (const char *line = out, *end; (end = strchr(line, '\n')) != NULL;
	    line = end + 1)
		CHECK(end - line <= 60);
	/* s skips the columns the frame did not show. */
	CHECK(ui_context_key(&ui, 's') &&
	    (ui.sort_shown[UI_TABLE_COUNTRY] &
		(1U << ui.sort_column[UI_TABLE_COUNTRY])));
	ui_context_destroy(&ui);
}

static void
test_ties_and_floor(void)
{
	int reverse;
	struct ui_sort_entry e[4];
	memset(e, 0, sizeof(e));
	/* Equal keys keep packets-then-id order whether or not reversed. */
	for (reverse = 0; reverse < 2; reverse++) {
		int i;
		for (i = 0; i < 4; i++) {
			e[i] = (struct ui_sort_entry){.kind = UI_SORT_COUNT,
			    .count = i < 2 ? 5 : 9,
			    .packets = (uint64_t)(10 + i % 2),
			    .id = (uint64_t)(i % 2),
			    .reverse = (unsigned char)reverse,
			    .index = (size_t)i};
		}
		ui_sort_entries(e, 4);
		size_t expected[2][4] = {{3, 2, 1, 0}, {1, 0, 3, 2}};
		for (i = 0; i < 4; i++)
			CHECK(e[i].index == expected[reverse][i]);
	}
	/* Invalid%: 1 of 2 packets is 50%, but under the 100-packet floor. */
	struct validation_stats tiny = {{1, 0, 0, 1, 0}},
				big = {{990, 0, 0, 10, 0}};
	struct ui_sort_entry a = {0}, b = {0};
	ui_sort_validation_key(&a, &tiny, 6);
	ui_sort_validation_key(&b, &big, 6);
	a.index = 0;
	b.index = 1;
	CHECK(ui_sort_compare(&b, &a) < 0);
	a.reverse = b.reverse = 1;
	CHECK(ui_sort_compare(&b, &a) < 0); /* the floor holds when reversed */
	/* Ratios are exact at the 64-bit limits. */
	ui_sort_ratio(&a, UINT64_MAX, UINT64_MAX);
	ui_sort_ratio(&b, UINT64_MAX - 1, UINT64_MAX - 2);
	a.reverse = b.reverse = 0;
	CHECK(ui_sort_compare(&b, &a) < 0);
}

static void
test_sources_budget(void)
{
	size_t i;
	int column;
	enum {
		COUNT = 500000
	};
	struct ui_context ui;
	struct live_source *sources = calloc(COUNT, sizeof(*sources));
	const struct live_source *const *order;
	struct timespec start, end;
	CHECK(sources != NULL);
	/* Network names live in the ASN table; here, in this array. */
	static char org_names[977][16];
	for (i = 0; i < COUNT; i++) {
		uint32_t address = (uint32_t)(i * 2654435761U);
		sources[i].family = AF_INET;
		memcpy(&sources[i].addr4, &address, sizeof(address));
		sources[i].packets = COUNT - i;
		sources[i].asn = (uint32_t)(i % 7919);
		if (i < 977)
			snprintf(org_names[i], sizeof(org_names[i]), "Org %zu",
			    i);
		sources[i].asn_org = org_names[i % 977];
		strlcpy(sources[i].country, countries[i % 6],
		    sizeof(sources[i].country));
		sources[i].last_seen = (time_t)(i % 3600);
	}
	ui_context_init(&ui);
	ui.page = UI_PAGE_SOURCES;
	/* Packets is the snapshot's own order: no sort, and cached. */
	CHECK(
	    ui_context_order_sources(&ui, 1, sources, COUNT, &order) == COUNT &&
	    order[0] == &sources[0]);
	for (column = 1; column <= 9; column++) {
		double ms;
		ui.sort_column[UI_TABLE_SOURCES] = column;
		ui.cache_generation++;
		clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &start);
		CHECK(ui_context_order_sources(&ui, 1, sources, COUNT,
			   &order) == COUNT);
		clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &end);
		ms = (double)(end.tv_sec - start.tv_sec) * 1000.0 +
		    (double)(end.tv_nsec - start.tv_nsec) / 1e6;
		/*
		 * At most once per snapshot (a second). CPU time, so parallel
		 * tests do not make it flaky; the build host measured 110-480
		 * ms.
		 */
		CHECK(ms < 1000.0);
		printf("sources sort column %d: %d addresses in %.0f ms\n",
		    column, COUNT, ms);
		const struct live_source *const *again;
		CHECK(ui_context_order_sources(&ui, 1, sources, COUNT,
			   &again) == COUNT &&
		    again == order);
	}
	ui_context_destroy(&ui);
	free(sources);
}

/* Whether the first data row holds TEXT. */
static int
first_row_has(const char *frame, const char *text)
{
	const char *line = strchr(rank_header(frame), '\n') + 1;
	const char *found = strstr(line, text);

	return found != NULL && found < strchr(line, '\n');
}

/*
 * CC sorts by code and Country by name, on all three pages: CH comes before
 * CN, but China before Switzerland.
 */
static void
test_code_or_name(void)
{
	struct ui_context ui;
	struct ui_view_input view;
	struct row rows[6];
	struct live_asn a = {.asn = 1, .packets = 2},
			b = {.asn = 2, .packets = 1};
	struct live_source sources[2];
	const struct live_source *const *order;
	char out[16384], code[3];
	int column;

	ui_context_init(&ui);
	fixture(rows, &view, 120);
	strlcpy(rows[0].country, "CH", sizeof(rows[0].country));
	strlcpy(rows[2].country, "SE", sizeof(rows[2].country));
	ui.sort_column[UI_TABLE_COUNTRY] = 1;
	draw(&ui, &view, out, sizeof(out));
	CHECK(first_row_has(out, " CH ") &&
	    first_row_has(out, " Switzerland "));
	ui.sort_column[UI_TABLE_COUNTRY] = 2;
	draw(&ui, &view, out, sizeof(out));
	CHECK(strcmp(first_row(out, code), "CN") == 0);
	strlcpy(a.country, "CH", sizeof(a.country));
	strlcpy(b.country, "CN", sizeof(b.country));
	memset(sources, 0, sizeof(sources));
	for (column = 0; column < 2; column++) {
		sources[column].used = 1;
		sources[column].family = AF_INET;
		sources[column].packets = (uint64_t)(2 - column);
		strlcpy(sources[column].country, column == 0 ? "CH" : "CN",
		    sizeof(sources[column].country));
	}
	for (column = 1; column <= 2; column++) {
		ui.page = UI_PAGE_NETWORKS;
		ui.asn_view = 0;
		ui.sort_column[UI_TABLE_NETWORKS] = column;
		CHECK((ui_context_network_order(&ui, &a, &b) < 0) ==
		    (column == 1));
		ui.page = UI_PAGE_SOURCES;
		ui.sort_column[UI_TABLE_SOURCES] = column;
		ui.cache_generation++;
		CHECK(ui_context_order_sources(&ui, (uint64_t)column, sources,
			   2, &order) == 2);
		CHECK((order[0] == &sources[0]) == (column == 1));
	}
	ui_context_destroy(&ui);
}

/*
 * Sources column 3 is ASN, in numeric order (9 before 10), and column 5 is
 * Address, IPv4 first. The packet order differs from both. Until 3.91.0
 * column 3 was Address and column 5 ASN.
 */
static void
test_sources_asn_and_address(void)
{
	static const uint32_t asns[] = {10, 9, 100000};
	static const size_t by_asn[] = {1, 0, 2}, by_address[] = {2, 1, 0};
	struct ui_context ui;
	struct live_source sources[3];
	const struct live_source *const *order;
	size_t i;

	memset(sources, 0, sizeof(sources));
	for (i = 0; i < 3; i++) {
		sources[i].used = 1;
		sources[i].packets = 3 - i;
		sources[i].asn = asns[i];
		strlcpy(sources[i].country, "US", sizeof(sources[i].country));
	}
	sources[0].family = AF_INET6;
	sources[0].addr6.s6_addr[15] = 1;
	sources[1].family = sources[2].family = AF_INET;
	sources[1].addr4.s_addr = htonl(0xc0000209); /* 192.0.2.9 */
	sources[2].addr4.s_addr = htonl(0xc0000201); /* 192.0.2.1 */
	ui_context_init(&ui);
	ui.page = UI_PAGE_SOURCES;
	ui.sort_column[UI_TABLE_SOURCES] = 3;
	CHECK(ui_context_order_sources(&ui, 1, sources, 3, &order) == 3);
	for (i = 0; i < 3; i++)
		CHECK(order[i] == &sources[by_asn[i]]);
	ui.sort_column[UI_TABLE_SOURCES] = 5;
	ui.cache_generation++;
	CHECK(ui_context_order_sources(&ui, 2, sources, 3, &order) == 3);
	for (i = 0; i < 3; i++)
		CHECK(order[i] == &sources[by_address[i]]);
	ui_context_destroy(&ui);
}

int
main(void)
{
	test_keys_visit_shown_columns();
	test_marker_status_and_order();
	test_version_columns();
	test_narrow_keeps_sorted_column();
	test_ties_and_floor();
	test_sources_budget();
	test_code_or_name();
	test_sources_asn_and_address();
	puts("ui sort tests passed: s/S/r on every table, markers, status, "
	     "version columns, narrow, ties, Invalid% floor, search, Sources "
	     "budget, code or name, Sources ASN and Address");
	return 0;
}
