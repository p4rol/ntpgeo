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

static void
test_health_values(void)
{
	test_view.health = (struct ui_health_view){.health = "WAITING/UNKNOWN",
	    .ipv6 = "enabled",
	    .filter = "udp dst 123",
	    .wait_mode = "poll+timer",
	    .dlt = 1,
	    .wait_ms = 100,
	    .bpf_available = 1,
	    .bpf_recv = 123456,
	    .dispatches = 123456,
	    .batch_ms = 2,
	    .duration_max_ns = 3000000,
	    .lag_ms = 4,
	    .lag_peak_ms = 5,
	    .block_bytes = 24592,
	    .node_bytes = 768,
	    .record_bytes = 744};
}

static void
check_layout(int height, int width)
{
	struct live_frame frame = {0};
	const char *line, *end;
	int lines = 0;
	test_view.environment.height = height;
	test_view.environment.width = width;
	output_mode = OUTPUT_PLAIN;
	ui_context.page = UI_PAGE_HEALTH;
	ui_context.health_detail_visible = 0;
	ui_context.health_row_offset = 0;
	test_render.frame = &frame;
	test_sync();

	test_health_values();
	CHECK(ui_page_health_render(&test_render) == 0);
	live_frame_finish(&test_render, &frame);
	test_render.frame = NULL;

	CHECK(!frame.failed && frame.data != NULL);
	CHECK(strstr(frame.data, "ntpgeo " VERSION " | runtime ") ==
	    frame.data);
	CHECK_STR(frame.data, " | Capture health\n");
	CHECK(
	    strstr(frame.data, "1-6 Pages  Tab Next  ? Help  q Quit") != NULL);
	CHECK_STR(frame.data, "Status    WAITING/UNKNOWN");
	CHECK(strstr(frame.data, "BPF drops 0 of 123,456 received") != NULL &&
	    strstr(frame.data, "IPv6 decoder on") != NULL);
	CHECK(strstr(frame.data, "Database  ") != NULL &&
	    strstr(frame.data, " failed") != NULL);
	CHECK_STR(frame.data, "Checks    all clear");
	CHECK(strstr(frame.data, "packet discarded") == NULL &&
	    strstr(frame.data, "Allocated blocks") == NULL);
	for (line = frame.data; (end = strchr(line, '\n')) != NULL;
	    line = end + 1) {
		CHECK(end - line <= width);
		lines++;
	}
	/* Three header rows, footer, final safety row. */
	CHECK(lines == height - 1);
	CHECK(strstr(frame.data, "PERFORMANCE") != NULL &&
	    strstr(frame.data, "Completion age (wall)") != NULL);
	CHECK(strstr(frame.data, "Dispatch time") != NULL &&
	    strstr(frame.data, "2ms") != NULL &&
	    strstr(frame.data, "3ms") != NULL);
	CHECK_STR(frame.data, "addresses kept in ");
	free(frame.data);
}

static void
check_rates_view(void)
{
	const char *young;
	int i;
	struct analysis_result snapshot = {0};
	struct live_frame frame = {0};
	snapshot.start_ns = 1000000000ULL;
	snapshot.asof_ns = 1001000000000ULL;
	snapshot.source_total = 100;
	snapshot.rates[0].current_count = 2500;
	snapshot.rates[0].total = 2500000;
	snapshot.rates[0].counts[0] = 150000;
	snapshot.rates[0].counts[1] = 750000;
	snapshot.rates[0].counts[2] = 2250000;
	snapshot.rates[0].peak_minute = 180000;
	snapshot.rates[0].peak_tick = 800;
	for (i = 0; i < OBS_WINDOWS; i++) {
		snapshot.active_windows[i] = 100;
		snapshot.new_windows[i] = 10;
	}
	test_view.environment.width = 80;
	test_view.environment.height = 24;
	ui_context.page = UI_PAGE_HEALTH;
	ui_context.rates_view = 1;
	output_mode = OUTPUT_PLAIN;
	test_render.frame = &frame;
	test_sync();
	render_live_rates_page(&test_render, &snapshot);
	live_frame_finish(&test_render, &frame);
	test_render.frame = NULL;
	CHECK(!frame.failed);
	CHECK_STR(frame.data, "Current (completed 1s) 2,500/s");
	CHECK_STR(frame.data, "15m average 2.5K/s");
	CHECK_STR(frame.data, "Peak 1m 3.0K/s | at + 13m19s");
	young = strstr(frame.data, "60m");
	CHECK(young != NULL);
	const char *unavailable = strstr(young, "N/A"),
		   *end_of_row = strchr(young, '\n');
	CHECK(unavailable != NULL && end_of_row != NULL &&
	    unavailable < end_of_row);
	int lines = 0;
	for (const char *line = frame.data, *end;
	    (end = strchr(line, '\n')) != NULL; line = end + 1) {
		CHECK(end - line <= 80);
		lines++;
	}
	CHECK(lines == 23);
	free(frame.data);
	ui_context_key(&ui_context, 'r');
	CHECK(!ui_context.rates_view);
	ui_context_key(&ui_context, 'r');
	CHECK(ui_context.rates_view);
	ui_context_key(&ui_context, 'd');
	CHECK(!ui_context.rates_view && ui_context.health_detail_visible);
	ui_context.page = UI_PAGE_COUNTRY;
	ui_context_key(&ui_context, 'r');
	CHECK(!ui_context.rates_view);
	ui_context.health_detail_visible = 0;
}

static char *
render_page(int page, int detail)
{
	struct live_frame frame = {0};
	ui_context.page = page;
	ui_context.health_detail_visible = detail;
	test_render.frame = &frame;
	test_sync();
	CHECK(ui_page_dispatch(&test_render) == 0);
	live_frame_finish(&test_render, &frame);
	test_render.frame = NULL;
	CHECK(!frame.failed);
	return frame.data;
}

/*
 * The database line, DISK LOW in Status and on every other page's header,
 * and section jumps in the technical view.
 */
static void
check_disk_and_sections(void)
{
	size_t previous;
	int section;
	char *data;
	test_view.environment.width = 80;
	test_view.environment.height = 24;
	output_mode = OUTPUT_PLAIN;
	test_health_values();
	test_view.health.db_known = test_view.health.disk_known = 1;
	test_view.health.db_file_bytes = 163323904;
	test_view.health.db_wal_bytes = 9381272;
	test_view.health.disk_free_bytes = 500000000;
	test_view.health.disk_total_bytes = 30000000000ULL;
	test_view.health.health = "DISK LOW";
	test_view.health.disk_low = 1;
	ui_context.health_row_offset = 0;
	data = render_page(UI_PAGE_HEALTH, 0);
	CHECK_STR(data, "Status    DISK LOW");
	CHECK(strstr(data,
		   "Database  155.8 MiB file + 8.9 MiB WAL | disk free 476.8 "
		   "MiB (1.7%)") != NULL);
	CHECK(strstr(data, "! disk nearly full") == NULL); /* Health shows it
							       in Status */
	free(data);
	data = render_page(UI_PAGE_COUNTRY, 0);
	/* The page the warning names is the number on Health's tab. */
	CHECK_STR(data, "| ! disk nearly full: see 6 Health");
	CHECK_STR(data, " 6 Health ");
	free(data);
	/* Capture loss outranks the disk warning in the header. */
	test_view.health.health = "LOSS/FAILURE";
	data = render_page(UI_PAGE_COUNTRY, 0);
	CHECK(strstr(data, "! capture loss") != NULL &&
	    strstr(data, "! disk nearly full") == NULL);
	free(data);
	test_view.health.health = "OK";
	test_view.health.disk_low = 0;
	data = render_page(UI_PAGE_COUNTRY, 0);
	CHECK(strstr(data, "! disk") == NULL);
	free(data);
	/* Unknown sizes say N/A, never zero. */
	test_view.health.db_known = test_view.health.disk_known = 0;
	data = render_page(UI_PAGE_HEALTH, 0);
	CHECK_STR(data, "Database  file size N/A | disk free N/A");
	free(data);
	/* ] lands on each section heading in turn; [ goes back. */
	test_view.environment.height = 40;
	ui_context.health_row_offset = 0;
	data = render_page(UI_PAGE_HEALTH, 1);
	CHECK(strstr(data, "Section 1 of 9: Packets") != NULL &&
	    strstr(data, "PACKETS") != NULL);
	free(data);
	previous = 0;
	for (section = 1; section < UI_HEALTH_SECTIONS; section++) {
		CHECK(ui_context_key(&ui_context, ']') == UI_ACTION_REDRAW);
		CHECK(ui_context.health_row_offset > previous);
		data = render_page(UI_PAGE_HEALTH, 1);
		/*
		 * The window clamps near the end; until then the heading is on
		 * top.
		 */
		if (ui_context.health_row_offset ==
		    ui_context.health_sections[section]) {
			char expected[64];
			snprintf(expected, sizeof(expected),
			    "Section %d of 9: ", section + 1);
			CHECK(strstr(data, expected) != NULL);
		}
		previous = ui_context.health_row_offset;
		free(data);
		if (previous != ui_context.health_sections[section])
			break;
	}
	CHECK(ui_context_key(&ui_context, '[') == UI_ACTION_REDRAW &&
	    ui_context.health_row_offset < previous);
	ui_context.health_row_offset = 0;
	ui_context.health_detail_visible = 0;
	test_view.health.db_known = test_view.health.disk_known = 0;
	test_view.health.health = "WAITING/UNKNOWN";
}

/*
 * Wide terminals put sections side by side; each band's headings share a
 * row, and a terminal big enough shows all nine with their meanings.
 */
static void
check_columns(void)
{
	const char *band;
	char *data;
	output_mode = OUTPUT_PLAIN;
	test_health_values();
	ui_context.health_row_offset = 0;
	test_view.environment.width = 80;
	test_view.environment.height = 40;
	data = render_page(UI_PAGE_HEALTH, 1);
	CHECK(strstr(data, "\nPACKETS\n") != NULL &&
	    strstr(data, "Section 1 of 9: Packets;") != NULL);
	free(data);
	test_view.environment.width = 120;
	data = render_page(UI_PAGE_HEALTH, 1);
	band = strstr(data, "\nPACKETS ");
	CHECK(band != NULL &&
	    strstr(band, " CHECKS\n") == strchr(band + 1, '\n') - 7);
	CHECK_STR(data, "Sections 1-2 of 9: Packets, Checks;");
	free(data);
	test_view.environment.width = 237;
	test_view.environment.height = 62;
	data = render_page(UI_PAGE_HEALTH, 1);
	band = strstr(data, "\nPACKETS ");
	CHECK(band != NULL &&
	    strstr(band, " PERFORMANCE\n") == strchr(band + 1, '\n') - 12);
	CHECK(strstr(data, "LOOKUPS") != NULL &&
	    strstr(data, "arrows scroll") == NULL);
	CHECK(strstr(data, " not an error") != NULL &&
	    strstr(data, " ASN 0 ranges") != NULL);
	for (const char *line = data, *end; (end = strchr(line, '\n')) != NULL;
	    line = end + 1)
		CHECK(end - line <= 237);
	free(data);
	/* ] steps band by band: the first band, then the second. */
	CHECK(ui_context_key(&ui_context, ']') == UI_ACTION_REDRAW &&
	    ui_context.health_row_offset == ui_context.health_sections[0]);
	CHECK(ui_context_key(&ui_context, ']') == UI_ACTION_REDRAW);
	CHECK(ui_context.health_row_offset == ui_context.health_sections[3] &&
	    ui_context.health_sections[3] == ui_context.health_sections[5]);
	ui_context.health_row_offset = 0;
	ui_context.health_detail_visible = 0;
	test_view.environment.width = 80;
	test_view.environment.height = 24;
}

/*
 * Lookup data: MaxMind, IPtoASN and PeeringDB with their dates and ages,
 * stale ones marked, and the same in the technical Lookups section.
 */
static void
check_lookups(void)
{
	char *data;
	struct peeringdb_table table;
	char error[128];
	FILE *f = tmpfile();
	CHECK(f != NULL);
	fputs(PEERINGDB_HEADER "\n# fetched 2026-10-27T04:17:00Z networks "
			       "1\n64498\tZeta EX\t\tNSP\tGlobal\t1\n",
	    f);
	rewind(f);
	CHECK(peeringdb_parse(&table, f, error, sizeof(error)) == 0);
	fclose(f);
	output_mode = OUTPUT_PLAIN;
	test_health_values();
	/*
	 * 2026-10-27 12:00 UTC; MaxMind built 2026-09-17, IPtoASN today,
	 * PeeringDB 5 days ago.
	 */
	test_view.environment.wall_now = 1793102400;
	test_view.health.geoip_type = "GeoLite2-Country";
	test_view.health.geoip_built = 1793102400 - 40 * 86400;
	test_view.health.asn_ranges = 723505;
	test_view.health.asn_file_time = 1793102400 - 3600;
	test_view.health.peeringdb_file_time = 1793102400 - 5 * 86400 - 60;
	ui_context.peeringdb = &table;
	ui_context.health_view_auto = 0;
	ui_context.health_row_offset = 0;
	test_view.environment.width = 237;
	test_view.environment.height = 40;
	data = render_page(UI_PAGE_HEALTH, 0);
	CHECK(
	    strstr(data,
		"Lookups   Countries GeoLite2-Country built 2026-09-17 (40 "
		"days "
		"ago) | "
		"IPtoASN 723,505 ranges, file 2026-10-27 (today) | PeeringDB 1 "
		"networks, file 2026-10-22 (5 days ago, stale)") != NULL);
	free(data);
	/* 80 columns: wrapped at the separators, nothing cut off. */
	test_view.environment.width = 80;
	test_view.environment.height = 24;
	data = render_page(UI_PAGE_HEALTH, 0);
	CHECK(strstr(data,
		   "Lookups   Countries GeoLite2-Country built 2026-09-17 (40 "
		   "days ago)\n") != NULL);
	CHECK(strstr(data,
		   "          IPtoASN 723,505 ranges, file 2026-10-27 "
		   "(today)\n") != NULL);
	CHECK(strstr(data,
		   "          PeeringDB 1 networks, file 2026-10-22 (5 days "
		   "ago, stale)\n") != NULL);
	CHECK(strstr(data, "Health rows 1-") != NULL &&
	    strstr(data, "arrows scroll") == NULL); /* still one screen */
	free(data);
	CHECK(ui_presentation_row_style(UI_PAGE_HEALTH,
		   "          PeeringDB 1 networks, file 2026-10-22 (5 days "
		   "ago, stale)") == UI_STYLE_WARNING);
	CHECK(ui_presentation_row_style(UI_PAGE_HEALTH,
		   "          IPtoASN 723,505 ranges, file 2026-10-27 "
		   "(today)") == UI_STYLE_NONE);
	/*
	 * Older than 45 days, the country database is stale too; unknown things
	 * say so.
	 */
	test_view.health.geoip_built = 1793102400 - 46 * 86400;
	test_view.health.asn_off = 1;
	ui_context.peeringdb = NULL;
	test_view.health.peeringdb = "not found";
	test_view.environment.width = 237;
	data = render_page(UI_PAGE_HEALTH, 0);
	CHECK(strstr(data,
		   "Countries GeoLite2-Country built 2026-09-11 (46 days ago, "
		   "stale) | IPtoASN off | PeeringDB not found") != NULL);
	free(data);
	test_view.health.geoip_type = NULL;
	data = render_page(UI_PAGE_HEALTH, 0);
	CHECK(
	    strstr(data,
		"Lookups   Countries not loaded | IPtoASN off | PeeringDB not "
		"found") != NULL);
	free(data);
	/* Technical Lookups section. */
	test_view.health.geoip_type = "GeoLite2-Country";
	test_view.health.asn_off = 0;
	ui_context.peeringdb = &table;
	/* every section in three columns, Meaning included */
	test_view.environment.height = 90;
	data = render_page(UI_PAGE_HEALTH, 1);
	CHECK(strstr(data, "Country database") != NULL &&
	    strstr(data, "GeoLite2-Country") != NULL);
	CHECK(strstr(data, "Country data built") != NULL &&
	    strstr(data, "2026-09-11 (46 days ago, stale)") != NULL);
	CHECK(strstr(data, "IPtoASN ranges") != NULL &&
	    strstr(data, "723,505") != NULL);
	CHECK(strstr(data, "PeeringDB names") != NULL &&
	    strstr(data, "fetched 2026-10-27") != NULL);
	CHECK_STR(data, "PeeringDB file");
	free(data);
	/*
	 * In colour, side by side: only the stale entry is yellow, not the
	 * other sections' parts of the same screen line; headings stay bold per
	 * part.
	 */
	output_mode = OUTPUT_AUTO;
	live_stdout_tty = 1;
	CHECK(setenv("TERM", "xterm", 1) == 0 && unsetenv("NO_COLOR") == 0);
	test_view.environment.width = 237;
	test_view.environment.height = 62; /* Lookups beside Parser stages */
	test_view.health.health = "OK"; /* WAITING/UNKNOWN would be yellow too
					 */
	data = render_page(UI_PAGE_HEALTH, 1);
	int yellow = 0, shared = 0;
	for (char *line = data, *end; (end = strchr(line, '\n')) != NULL;
	    line = end + 1) {
		char *span;
		*end = '\0';
		for (span = strstr(line, "\033[33m"); span != NULL;
		    span = strstr(span + 1, "\033[33m")) {
			char *close = strstr(span, "\033[0m");
			CHECK(close != NULL);
			*close = '\0';
			CHECK_STR(span, "stale");
			*close = '\033';
			yellow++;
			if (span != line)
				shared++;
		}
		*end = '\n';
	}
	/* MaxMind built and PeeringDB file */
	CHECK(yellow == 2 && shared >= 1);
	CHECK(strstr(data, "\033[1mPACKETS\033[0m") != NULL &&
	    strstr(data, "\033[1mLOOKUPS\033[0m") != NULL);
	free(data);
	live_stdout_tty = 0;
	output_mode = OUTPUT_PLAIN;
	ui_context.peeringdb = NULL;
	peeringdb_clear(&table);
	test_view.health = (struct ui_health_view){0};
	test_view.environment.wall_now = 0;
	ui_context.health_detail_visible = 0;
	ui_context.health_row_offset = 0;
	test_view.environment.width = 80;
	test_view.environment.height = 24;
}

/* The slowest pass's split wraps in a narrow section rather than being cut. */
static void
check_analysis_peak(void)
{
	char *data;

	output_mode = OUTPUT_PLAIN;
	test_health_values();
	test_view.health.analysis_peak_ms = 7.25;
	ui_context.health_view_auto = 0;
	ui_context.health_detail_visible = 1;
	ui_context.health_row_offset = 0;
	ui_context.rates_view = 0;
	test_view.environment.width = 126;
	test_view.environment.height = 62;
	data = render_page(UI_PAGE_HEALTH, 1);
	CHECK(strstr(data, "Analysis peak: polling 0ns, copy 0ns,") != NULL &&
	    strstr(data, "rest 7.25ms") != NULL);
	free(data);
	ui_context.health_detail_visible = 0;
	test_view.environment.width = 80;
	test_view.environment.height = 24;
}

/*
 * Wide terminals open the technical view, narrow ones the summary; d
 * makes a choice that then survives resizes.
 */
static void
check_wide_default(void)
{
	char *data;
	output_mode = OUTPUT_PLAIN;
	test_health_values();
	ui_context.health_view_auto = 1;
	ui_context.health_detail_visible = 0;
	ui_context.health_row_offset = 0;
	ui_context.page = UI_PAGE_HEALTH;
	ui_context.rates_view = 0;
	test_view.environment.width = 125;
	test_view.environment.height = 40;
	data = render_page(UI_PAGE_HEALTH, ui_context.health_detail_visible);
	free(data);
	data = render_page(UI_PAGE_HEALTH, ui_context.health_detail_visible);
	CHECK(!ui_context.health_detail_visible &&
	    strstr(data, "Checks    all clear") != NULL);
	free(data);
	test_view.environment.width = 126;
	data = render_page(UI_PAGE_HEALTH, ui_context.health_detail_visible);
	CHECK(ui_context.health_detail_visible &&
	    strstr(data, "PACKETS ") != NULL &&
	    strstr(data, "Capture health technical") != NULL);
	CHECK_STR(data, "[/] Section r Rates d Summary");
	free(data);
	/* d chooses the summary; it stays at any width. */
	CHECK(ui_context_key(&ui_context, 'd') == UI_ACTION_REDRAW &&
	    !ui_context.health_view_auto);
	data = render_page(UI_PAGE_HEALTH, ui_context.health_detail_visible);
	CHECK(!ui_context.health_detail_visible &&
	    strstr(data, "Checks    all clear") != NULL);
	free(data);
	test_view.environment.width = 237;
	test_view.environment.height = 62;
	data = render_page(UI_PAGE_HEALTH, ui_context.health_detail_visible);
	CHECK(!ui_context.health_detail_visible);
	free(data);
	/* and the technical view chosen on a narrow terminal stays too. */
	CHECK(ui_context_key(&ui_context, 'd') == UI_ACTION_REDRAW &&
	    ui_context.health_detail_visible);
	test_view.environment.width = 80;
	test_view.environment.height = 24;
	data = render_page(UI_PAGE_HEALTH, ui_context.health_detail_visible);
	CHECK(ui_context.health_detail_visible &&
	    strstr(data, "PACKETS") != NULL);
	free(data);
	ui_context.health_view_auto = 0;
	ui_context.health_detail_visible = 0;
	ui_context.health_row_offset = 0;
}

int
main(void)
{
	test_fixture_init();
	check_wide_default();
	check_analysis_peak();
	/* The checks below choose the view themselves. */
	ui_context.health_view_auto = 0;
	check_layout(24, 80);
	check_layout(40, 120);
	check_layout(44, 120);
	check_layout(40, 80);
	check_layout(45, 120);
	check_layout(60, 120);
	check_layout(62, 237);
	check_rates_view();
	check_disk_and_sections();
	check_lookups();
	check_columns();
	puts("ntpgeo standalone health layout tests passed");
	return 0;
}
