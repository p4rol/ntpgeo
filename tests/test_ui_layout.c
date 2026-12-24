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

#include "ui_test_fixture.h"
#include "check.h"

static int
decode_frame(char *plain, size_t size, const char *styled, int width)
{
	const char *p;
	size_t used = 0;
	int cells = 0, rows = 0, sgr = 0;
	for (p = styled; *p != '\0'; p++) {
		if (*p == '\033') {
			const char *begin;
			CHECK(p[1] == '[');
			p += 2;
			if (*p == 'H' || *p == 'J' ||
			    (*p == '2' && p[1] == 'J')) {
				if (*p == '2')
					p++;
				CHECK(rows == 0 && cells == 0);
				continue;
			}
			begin = p;
			while ((*p >= '0' && *p <= '9') || *p == ';')
				p++;
			CHECK(*p == 'm' && p > begin);
			CHECK((p - begin == 1 &&
				   (*begin == '0' || *begin == '1')) ||
			    (p - begin == 2 && begin[0] == '3' &&
				begin[1] >= '1' && begin[1] <= '3') ||
			    (p - begin == 4 &&
				(memcmp(begin, "1;36", 4) == 0 ||
				    memcmp(begin, "4;36", 4) == 0)));
			sgr = p - begin == 1 && *begin == '0' ? 0 : 1;
			continue;
		}
		CHECK(used + 1 < size);
		plain[used++] = *p;
		if (*p == '\n') {
			CHECK(!sgr && cells <= width);
			rows++;
			cells = 0;
		} else {
			CHECK((unsigned char)*p >= 0x20 &&
			    (unsigned char)*p <= 0x7e);
			cells++;
		}
	}
	CHECK(!sgr && cells == 0);
	plain[used] = '\0';
	return rows;
}

/* The names in the page tabs stay put as the selected page changes. */
static void
test_tabs_stay(void)
{
	static const char *const names[] = {"Country", "Networks", "Sources",
	    "Kinds", "Protocol", "Health"};
	long first[UI_PAGE_COUNT];
	int page, n;

	for (page = 1; page <= UI_PAGE_COUNT; page++) {
		struct live_frame frame = {0};
		const char *row;
		char selected[32];
		ui_context.page = page;
		test_render.frame = &frame;
		test_sync();
		live_page_header(&test_render, "Title", 0, 0);
		test_render.frame = NULL;
		row = strchr(frame.data, '\n') + 1;
		for (n = 0; n < UI_PAGE_COUNT; n++) {
			const char *name = strstr(row, names[n]);
			CHECK(name != NULL);
			if (page == 1)
				first[n] = name - row;
			else
				CHECK(name - row == first[n]);
		}
		snprintf(selected, sizeof(selected), "[%d %s]", page,
		    names[page - 1]);
		CHECK(strstr(row, selected) != NULL);
		free(frame.data);
	}
	ui_context.page = UI_PAGE_COUNTRY;
}

/*
 * The longest titles fit at 80 columns, so nothing after the title is lost, and
 * the address note is last on its row so it cannot cost a warning.
 */
static void
test_header_widths(void)
{
	static const char *const titles[] = {
	    "Traffic rates and address activity",
	    "Network ranking by organisation", "Country validation outcomes"};
	char plain[65536], heading[80];
	size_t i;
	CHECK(setenv("TERM", "xterm-256color", 1) == 0);
	live_stdout_tty = 1;
	output_mode = OUTPUT_AUTO;
	test_view.environment.width = 80;
	test_view.environment.height = 24;
	ui_context.page = UI_PAGE_COUNTRY;
	ui_context.tracking_off = 1;
	test_view.health.disk_low = 1;
	for (i = 0; i < sizeof(titles) / sizeof(titles[0]); i++) {
		struct live_frame frame = {0};
		test_render.frame = &frame;
		test_sync();
		live_page_header(&test_render, titles[i], 90061, 1);
		live_frame_finish(&test_render, &frame);
		test_render.frame = NULL;
		CHECK(!frame.failed && frame.data != NULL);
		CHECK(decode_frame(plain, sizeof(plain), frame.data, 80) > 0);
		snprintf(heading, sizeof(heading),
		    "ntpgeo " VERSION " | runtime 25:01:01 | %s\n", titles[i]);
		CHECK(strstr(plain, heading) == plain);
		CHECK(strstr(plain, "! disk nearly full: see 6 Health | "
				     "addresses off\n") != NULL);
		free(frame.data);
	}
	ui_context.tracking_off = 0;
	test_view.health.disk_low = 0;
}

static void
test_chrome(void)
{
	size_t d;
	static const int dimensions[][2] = {{80, 24}, {100, 30}, {120, 40},
	    {160, 45}, {200, 60}, {237, 62}};
	static const char *const names[] = {"Country", "Networks", "Sources",
	    "Kinds", "Protocol", "Health"};
	struct analysis_result snapshot = {0}, before;
	struct live_source source = {0}, source_before;
	struct live_asn asn = {0}, asn_before;
	struct capture_schedule schedule_before;
	char plain[65536], selected[32], heading[64];
	snapshot.sources = &source;
	snapshot.source_count = 1;
	snapshot.asns = &asn;
	snapshot.asn_count = 1;
	snapshot.requests = UINT64_MAX;
	snapshot.mode3_requests = 123;
	strlcpy(asn.org, "Org\033]0;bad\a\303\251", sizeof(asn.org));
	source.asn_org = asn.org;
	before = snapshot;
	source_before = source;
	asn_before = asn;

	capture_schedule.instant_qps = 123.75;
	schedule_before = capture_schedule;
	CHECK(setenv("TERM", "xterm-256color", 1) == 0);
	CHECK(unsetenv("NO_COLOR") == 0);
	live_stdout_tty = 1;
	output_mode = OUTPUT_AUTO;
	ui_context.monochrome = ui_context.help_visible = 0;
	for (d = 0; d < sizeof(dimensions) / sizeof(dimensions[0]); d++) {
		int page;
		test_view.environment.width = dimensions[d][0];
		test_view.environment.height = dimensions[d][1];
		for (page = 1; page <= UI_PAGE_COUNT; page++) {
			int row;
			struct live_frame frame = {0};
			ui_context.page = page;
			test_render.frame = &frame;
			test_sync();
			live_page_header(&test_render, names[page - 1], 90061,
			    1);
			live_frame_printf(&test_render, "Organisation: %s\n",
			    asn.org);
			live_frame_printf(&test_render,
			    "Embedded\nnewline\r\t\233 and \033[31m style\n");
			for (row = 0; row < 100; row++)
				live_frame_printf(&test_render,
				    "Fixture body row %d\n", row);
			live_frame_finish(&test_render, &frame);
			test_render.frame = NULL;
			CHECK(!frame.failed && frame.data != NULL);
			CHECK(decode_frame(plain, sizeof(plain), frame.data,
				   test_view.environment.width) ==
			    test_view.environment.height - 1);
			snprintf(heading, sizeof(heading),
			    "ntpgeo " VERSION " | runtime 25:01:01 | %s\n",
			    names[page - 1]);
			CHECK(strstr(plain, heading) == plain);
			CHECK_STR(plain, "\nRequests ");
			CHECK(strstr(plain, "| local ") == NULL &&
			    strstr(plain, "Page ") == NULL &&
			    strstr(plain, "attached") == NULL);
			CHECK(strstr(plain, "Organisation: Org?]0;bad???\n") !=
			    NULL);
			CHECK(strstr(plain,
				   "Embedded?newline??? and ?[31m style\n") !=
			    NULL);
			snprintf(selected, sizeof(selected), "[%d %s]", page,
			    names[page - 1]);
			CHECK(strstr(plain, selected) != NULL);
			CHECK(
			    strstr(plain,
				"1-6 Pages  Tab Next  ? Help  q Quit") != NULL);
			CHECK_STR(frame.data, "\033[1;36m");
			/* Only the page's name in the title is coloured. */
			snprintf(heading, sizeof(heading),
			    "ntpgeo " VERSION " | runtime 25:01:01 | "
			    "\033[1;36m%s\033[0m\n", names[page - 1]);
			CHECK_STR(frame.data, heading);
			CHECK(strstr(frame.data, "\033[1;36mntpgeo") == NULL);
			CHECK(strstr(frame.data, "\033]") == NULL);
			CHECK(strstr(frame.data, "\033[31m") == NULL);
			free(frame.data);
		}
	}
	CHECK(memcmp(&snapshot, &before, sizeof(snapshot)) == 0);
	CHECK(memcmp(&source, &source_before, sizeof(source)) == 0);
	CHECK(memcmp(&asn, &asn_before, sizeof(asn)) == 0);
	CHECK(memcmp(&capture_schedule, &schedule_before,
		   sizeof(capture_schedule)) == 0);
}

static void
test_capabilities_help(void)
{
	int mode;
	int state;
	char plain[65536];
	test_view.environment.width = 80;
	test_view.environment.height = 24;
	for (mode = 0; mode <= 6; mode++) {
		int page;
		live_stdout_tty = mode == 2 ? 0 : 1;
		output_mode = mode == 1 ? OUTPUT_PLAIN : OUTPUT_AUTO;
		ui_context.monochrome = mode == 6;
		CHECK(setenv("TERM", mode == 3 ? "dumb" : "xterm", 1) == 0);
		CHECK(unsetenv("NO_COLOR") == 0);
		if (mode == 4 || mode == 5)
			CHECK(
			    setenv("NO_COLOR", mode == 4 ? "" : "1", 1) == 0);
		for (page = 1; page <= UI_PAGE_COUNT; page++) {
			struct live_frame frame = {0};
			ui_context.page = page;
			ui_context.help_visible = 1;
			test_render.frame = &frame;
			test_sync();
			live_help_page(&test_render);
			live_frame_finish(&test_render, &frame);
			test_render.frame = NULL;
			CHECK(!frame.failed);
			CHECK(decode_frame(plain, sizeof(plain), frame.data,
				   80) == 23);
			CHECK(strstr(plain, " | Help\n") != NULL &&
			    strstr(plain, "\nRequests ") != NULL);
			CHECK_STR(plain, "WHAT THIS PAGE SHOWS\n");
			CHECK_STR(plain, "-- lines 1-18 of ");
			CHECK(
			    strstr(plain,
				"1-6 Pages  Tab Next  ? Help  q Quit") != NULL);
			CHECK(strstr(frame.data, "\033[1;36m") != NULL ?
				mode == 0 :
				mode != 0);
			if (mode >= 1 && mode <= 3)
				CHECK(strchr(frame.data, '\033') == NULL);
			if (page == UI_PAGE_COUNTRY)
				CHECK(
				    strstr(plain,
					"which countries are asking") != NULL);
			if (page == UI_PAGE_NETWORKS)
				CHECK(strstr(plain,
					   "grouped by the network they came "
					   "from") != NULL);
			if (page == UI_PAGE_SOURCES)
				CHECK_STR(plain, "busiest first");
			if (page == UI_PAGE_PROTOCOL)
				CHECK(strstr(plain,
					   "What kind of NTP packets are "
					   "arriving") != NULL);
			if (page == UI_PAGE_HEALTH)
				CHECK(strstr(plain,
					   "Whether ntpgeo itself is working "
					   "properly") != NULL);
			free(frame.data);
		}
	}
	ui_context.help_visible = ui_context.monochrome = 0;
	live_stdout_tty = 1;
	output_mode = OUTPUT_AUTO;
	CHECK(unsetenv("NO_COLOR") == 0 && setenv("TERM", "xterm", 1) == 0);
	CHECK(ui_presentation_row_style(UI_PAGE_HEALTH, "Status    OK") ==
	    UI_STYLE_HEALTHY);
	CHECK(ui_presentation_row_style(UI_PAGE_HEALTH,
		   "Status    WAITING/UNKNOWN") == UI_STYLE_WARNING);
	CHECK(ui_presentation_row_style(UI_PAGE_HEALTH,
		   "Status    LOSS/FAILURE") == UI_STYLE_FAILURE);
	CHECK(ui_presentation_row_style(UI_PAGE_NETWORKS, "Status    OK") ==
	    UI_STYLE_NONE);
	CHECK(ui_presentation_row_style(UI_PAGE_HEALTH,
		   "Organisation: health=OK;") == UI_STYLE_NONE);
	CHECK(ui_presentation_row_style(UI_PAGE_NETWORKS,
		   "Rank ASN Country Network") == UI_STYLE_HEADING);
	CHECK(ui_presentation_row_style(UI_PAGE_NETWORKS,
		   "  Rank ASN Country Network") == UI_STYLE_HEADING);
	CHECK(ui_presentation_row_style(UI_PAGE_PROTOCOL,
		   "Version Seen Packets Tracked Addresses Pkts/addr Share") ==
	    UI_STYLE_HEADING);
	CHECK(ui_presentation_row_style(UI_PAGE_PROTOCOL, "Mode Seen Seen%") ==
	    UI_STYLE_HEADING);
	/* Panel rows: titles and headers are headings, a data row is not. */
	CHECK(ui_presentation_row_style(UI_PAGE_PROTOCOL,
		   "VERSION | MODE | VERSION x MODE") == UI_STYLE_HEADING);
	CHECK(ui_presentation_row_style(UI_PAGE_PROTOCOL,
		   "STRATUM | STRATUM x MODE | STRATUM x VERSION") ==
	    UI_STYLE_HEADING);
	CHECK(ui_presentation_row_style(UI_PAGE_PROTOCOL, "Ver m1 m2 m3") ==
	    UI_STYLE_HEADING);
	CHECK(ui_presentation_row_style(UI_PAGE_PROTOCOL, "Str m1 m2 m3") ==
	    UI_STYLE_HEADING);
	CHECK(ui_presentation_row_style(UI_PAGE_PROTOCOL,
		   "s0 unspecified/KoD 1 5% | s0 1 2 | s0 3 4") ==
	    UI_STYLE_NONE);
	CHECK(ui_presentation_row_style(UI_PAGE_PROTOCOL,
		   "m0 reserved 0 0%") == UI_STYLE_NONE);
	CHECK(ui_presentation_row_style(UI_PAGE_HEALTH,
		   "Metric Current Peak") == UI_STYLE_HEADING);
	CHECK(ui_presentation_row_style(UI_PAGE_KINDS,
		   "From address kinds 400 | Share 5%") == UI_STYLE_HEADING);
	CHECK(ui_presentation_row_style(UI_PAGE_KINDS,
		   "Region Packets Requests") == UI_STYLE_HEADING);
	CHECK(ui_presentation_row_style(UI_PAGE_KINDS,
		   "Country CC Packets") == UI_STYLE_HEADING);
	for (state = 0; state < 3; state++) {
		static const char *const labels[] = {"OK", "WAITING/UNKNOWN",
		    "LOSS/FAILURE"};
		static const char *const sgr[] = {"\033[32m", "\033[33m",
		    "\033[31m"};
		struct live_frame frame = {0};
		ui_context.page = UI_PAGE_HEALTH;
		test_render.frame = &frame;
		test_sync();
		live_page_header(&test_render, "Capture health", 0, 0);
		live_frame_printf(&test_render, "Status    %s\n",
		    labels[state]);
		live_frame_finish(&test_render, &frame);
		test_render.frame = NULL;
		CHECK(strstr(frame.data, sgr[state]) != NULL);
		CHECK(
		    decode_frame(plain, sizeof(plain), frame.data, 80) == 23);
		free(frame.data);
	}
}

static void
test_original_and_cells(void)
{
	const char *expected;
	size_t size;
	char out[128], guarded[128], source[] = "Org\033\n\303\251\\";
	char before[sizeof(source)];
	memcpy(before, source, sizeof(source));
	expected = "Org\\x1B\\x0A\\xC3\\xA9\\\\";
	CHECK(
	    ui_format_original(out, sizeof(out), source) == strlen(expected));
	CHECK(strcmp(out, expected) == 0 &&
	    memcmp(source, before, sizeof(source)) == 0);
	CHECK(ui_format_original(NULL, 0, source) == strlen(expected));
	for (size = 1; size <= strlen(expected) + 2; size++) {
		memset(guarded, 'X', sizeof(guarded));
		CHECK(ui_format_original(guarded + 1, size, source) ==
		    strlen(expected));
		CHECK(guarded[0] == 'X' && guarded[size + 1] == 'X');
		CHECK(strlen(guarded + 1) < size);
		if (size > strlen(expected))
			CHECK(strcmp(guarded + 1, expected) == 0);
		else if (size > 1)
			CHECK(guarded[strlen(guarded + 1)] == '.');
	}
	CHECK(ui_format_original(out, 5, "ABCD") == 4 &&
	    strcmp(out, "ABCD") == 0);
	CHECK(ui_format_original(out, 8, "A\033BCD") == 8 &&
	    strcmp(out, "A...") == 0);
	CHECK(ui_format_field(out, sizeof(out), "Exact", 5, 0) == 5 &&
	    strcmp(out, "Exact") == 0);
	CHECK(ui_format_field(out, sizeof(out), "Important Org", 8, 0) == 8 &&
	    strcmp(out, "Impor...") == 0);
	CHECK(ui_format_sanitize(out, sizeof(out), source) == strlen(source));
	CHECK(strcmp(out, "Org????\\") == 0);
}

/*
 * Shared page-1 and page-3 fixture: three countries and three sources whose
 * counters run from empty (state 0) through ordinary (1) to saturated (2).
 */
struct traffic_fixture {
	struct analysis_result snapshot;
	struct live_source sources[3];
	struct live_asn asns[3];
	struct row countries[3];
	uint64_t diagnostics[10];
};

static const char fixture_ipv6[] = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";

static void
traffic_fixture_init(struct traffic_fixture *f)
{
	int i;
	static const char *const codes[] = {"US", "DE", "ZZ"};
	memset(f, 0, sizeof(*f));
	f->snapshot.sources = f->sources;
	f->snapshot.asns = f->asns;
	f->snapshot.start_ns = 1000000000ULL;
	f->snapshot.asof_ns = 1001000000000ULL;
	test_view.environment.monotonic_now =
	    f->snapshot.asof_ns + 100000000ULL;
	static const char unsafe_org[] = "Org\033]0;unsafe\a\303\251\\raw";
	f->sources[0].family = AF_INET6;
	CHECK(inet_pton(AF_INET6, fixture_ipv6, &f->sources[0].addr6) == 1);
	f->sources[1].family = AF_INET;
	CHECK(inet_pton(AF_INET, "192.0.2.123", &f->sources[1].addr4) == 1);
	f->sources[2].family = AF_INET6;
	CHECK(inet_pton(AF_INET6, "2001:db8::1", &f->sources[2].addr6) == 1);
	for (i = 0; i < 3; i++) {
		strlcpy(f->sources[i].country, codes[i],
		    sizeof(f->sources[i].country));
		f->sources[i].asn_org = unsafe_org;
		f->sources[i].asn = i == 0 ? 64500 : i == 1 ? UINT32_MAX : 0;
		f->asns[i].asn = f->sources[i].asn;
		strlcpy(f->asns[i].org, unsafe_org, sizeof(f->asns[i].org));
		strlcpy(f->countries[i].country, codes[i], CODELEN);
		strlcpy(f->snapshot.countries[i].code, codes[i], CODELEN);
	}
	f->sources[2].asn_org = NULL;
	f->asns[2].org[0] = '\0';
}

static void
traffic_fixture_state(struct traffic_fixture *f, int state)
{
	int i;
	struct analysis_result *s = &f->snapshot;
	s->rates[0].current_count = state == 0 ? 0 : 2500;
	s->rates[0].total = state == 0 ? 0 : 500000;
	s->rates[0].counts[0] = state == 0 ? 0 : 150000;
	s->rates[0].counts[1] = state == 0 ? 0 : 750000;
	s->rates[0].peak_minute = state == 0 ? 0 : 180000;
	s->rates[0].peak_tick = state == 0 ? 0 : 800;
	s->requests = state == 2 ? UINT64_MAX : state == 1 ? 1000000 : 0;
	s->mode3_requests = state == 2 ? UINT64_MAX : state == 1 ? 500000 : 0;
	s->source_count = s->asn_count = state == 0 ? 0 : 3;
	s->source_total = state == 2 ? UINT64_MAX : s->source_count;
	s->country_count = state == 0 ? 0 : 3;
	s->country_top2 = s->country_top5 = s->requests;
	f->diagnostics[2] = state == 2 ? UINT64_MAX : state == 1 ? 17 : 0;
	f->diagnostics[3] = s->source_total;
	f->diagnostics[4] = state == 2 ? 7 : 0;
	for (i = 0; i < 3; i++) {
		int v;
		f->countries[i].count = state == 2 ? UINT64_MAX :
		    state == 0                     ? 0 :
						     1000;
		f->countries[i].sources = state == 2 ? UINT64_MAX :
		    state == 0                       ? 0 :
						       2;
		f->countries[i].requests_mode3 = state == 2 ? UINT64_MAX :
		    state == 0                              ? 0 :
							      10;
		/*
		 * NTPv1-NTPv4 packets 2/7/13/978 from 1/1/2/5 addresses; ZZ
		 * never used NTPv1.
		 */
		static const uint64_t packets[] = {0, 2, 7, 13, 978},
				      addresses[] = {0, 1, 1, 2, 5};
		for (v = 1; v < NTP_VERSION_MAX; v++) {
			f->countries[i].versions.packets[v] = state == 2 ?
			    UINT64_MAX - (uint64_t)(4 - v) :
			    state == 0 || (i == 2 && v == 1) ? 0 :
							       packets[v];
			f->countries[i].versions.sources[v] = state == 2 ?
			    UINT64_MAX :
			    state == 0 || (i == 2 && v == 1) ? 0 :
							       addresses[v];
			/* All of it within the last 24 hours. */
			f->countries[i].day[v] =
			    f->countries[i].versions.packets[v];
		}
		f->countries[i].day[DAY_RING_REQUESTS] =
		    f->countries[i].requests_mode3;
		f->countries[i].pct = s->requests ?
		    ((double)f->countries[i].count * 100.0) /
			(double)s->requests :
		    0.0;
		f->sources[i].packets = f->countries[i].count;
		f->sources[i].requests_mode3 = f->countries[i].requests_mode3;
		s->countries[i].total = f->countries[i].count;
		for (v = 1; v < NTP_VERSION_MAX; v++) {
			s->country_stats[i].versions.packets[v] =
			    f->countries[i].count;
			s->country_stats[i].versions.sources[v] =
			    f->countries[i].sources;
		}
		s->country_stats[i].validation.outcomes[0] =
		    f->countries[i].count;
		s->country_stats[i].validation.outcomes[3] = state == 2 ?
		    UINT64_MAX :
		    state == 0 ? 0 :
				 3;
	}
}

/* Row budget and width are checked before the finalizer can hide mistakes. */
static void
check_frame(struct live_frame *frame, char *plain, size_t size)
{
	CHECK(
	    ui_rows(&test_render, frame) <= test_view.environment.height - 2);
	for (const char *line = frame->data, *end;
	    (end = strchr(line, '\n')) != NULL; line = end + 1)
		CHECK(end - line <= test_view.environment.width);
	live_frame_finish(&test_render, frame);
	test_render.frame = NULL;
	CHECK(!frame->failed &&
	    decode_frame(plain, size, frame->data,
		test_view.environment.width) ==
		test_view.environment.height - 1);
}

static void
test_country_page(void)
{
	int state;
	static const int dimensions[][2] = {{80, 24}, {100, 30}, {120, 40},
	    {160, 45}, {200, 60}, {237, 62}};
	struct traffic_fixture f, before;
	struct capture_schedule schedule_before;
	char plain[65536], cells[5][128];
	CHECK(strcmp(ui_country_name("US"), "United States") == 0);
	CHECK(strcmp(ui_country_name("DE"), "Germany") == 0);
	CHECK(strcmp(ui_country_name("AZ"), "Azerbaijan") == 0);
	CHECK(strcmp(ui_country_name("YE"), "Yemen") == 0);
	CHECK(strcmp(ui_country_name("MM"), "Myanmar") == 0);
	CHECK(strcmp(ui_country_name("SN"), "Senegal") == 0);
	CHECK(strcmp(ui_country_name("ZM"), "Zambia") == 0);
	CHECK(strcmp(ui_country_name("TJ"), "Tajikistan") == 0);
	CHECK(strcmp(ui_country_name("KH"), "Cambodia") == 0);
	CHECK(strcmp(ui_country_name("SY"), "Syria") == 0);
	CHECK(strcmp(ui_country_name("LA"), "Laos") == 0);
	CHECK(strcmp(ui_country_name("LK"), "Sri Lanka") == 0);
	CHECK(strcmp(ui_country_name("NP"), "Nepal") == 0);
	CHECK(strcmp(ui_country_name("VI"), "U.S. Virgin Islands") == 0);
	CHECK(strcmp(ui_country_name("MO"), "Macau") == 0);
	CHECK(strcmp(ui_country_name("AL"), "Albania") == 0);
	CHECK(strcmp(ui_country_name("AM"), "Armenia") == 0);
	CHECK(strcmp(ui_country_name("BA"), "Bosnia and Herzegovina") == 0);
	CHECK(strcmp(ui_country_name("BN"), "Brunei") == 0);
	CHECK(strcmp(ui_country_name("CR"), "Costa Rica") == 0);
	CHECK(strcmp(ui_country_name("CY"), "Cyprus") == 0);
	CHECK(strcmp(ui_country_name("DO"), "Dominican Republic") == 0);
	CHECK(strcmp(ui_country_name("EC"), "Ecuador") == 0);
	CHECK(strcmp(ui_country_name("ET"), "Ethiopia") == 0);
	CHECK(strcmp(ui_country_name("GE"), "Georgia") == 0);
	CHECK(strcmp(ui_country_name("KG"), "Kyrgyzstan") == 0);
	CHECK(strcmp(ui_country_name("MC"), "Monaco") == 0);
	CHECK(strcmp(ui_country_name("MN"), "Mongolia") == 0);
	CHECK(strcmp(ui_country_name("SD"), "Sudan") == 0);
	CHECK(strcmp(ui_country_name("SK"), "Slovakia") == 0);
	CHECK(strcmp(ui_country_name("UZ"), "Uzbekistan") == 0);
	CHECK(strcmp(ui_country_name("VU"), "Vanuatu") == 0);
	CHECK(strcmp(ui_country_name("AF"), "Afghanistan") == 0);
	CHECK(strcmp(ui_country_name("BO"), "Bolivia") == 0);
	CHECK(strcmp(ui_country_name("GT"), "Guatemala") == 0);
	CHECK(strcmp(ui_country_name("HN"), "Honduras") == 0);
	CHECK(strcmp(ui_country_name("PS"), "Palestine") == 0);
	CHECK(strcmp(ui_country_name("SI"), "Slovenia") == 0);
	CHECK(strcmp(ui_country_name("TZ"), "Tanzania") == 0);
	CHECK(strcmp(ui_country_name("UG"), "Uganda") == 0);
	CHECK(strcmp(ui_country_name("AD"), "Andorra") == 0);
	CHECK(strcmp(ui_country_name("SS"), "South Sudan") == 0);
	CHECK(strcmp(ui_country_name("VG"), "British Virgin Islands") == 0);
	CHECK(strcmp(ui_country_name("ZW"), "Zimbabwe") == 0);
	CHECK(strcmp(ui_country_name("IY"), "IY") == 0);
	CHECK(strcmp(ui_country_name("ZZ"), "ZZ") == 0);
	CHECK(strcmp(ui_country_name("??"), "Unknown") == 0);
	traffic_fixture_init(&f);
	capture_schedule.instant_qps = 12345.6;
	schedule_before = capture_schedule;
	ui_context.page = UI_PAGE_COUNTRY;
	for (state = 0; state < 3; state++) {
		size_t d;
		traffic_fixture_state(&f, state);
		memcpy(&before, &f, sizeof(before));
		for (d = 0; d < sizeof(dimensions) / sizeof(dimensions[0]);
		    d++) {
			int mono;
			int view;
			test_view.environment.width = dimensions[d][0];
			test_view.environment.height = dimensions[d][1];
			for (mono = 0; mono < 2; mono++) {
				int detail;
				output_mode = OUTPUT_AUTO;
				live_stdout_tty = 1;
				ui_context.monochrome = mono;
				for (detail = 0; detail < 2; detail++) {
					struct live_frame frame = {0};
					ui_context.traffic_detail_view = detail;
					ui_context.traffic_detail_offset =
					    ui_context.traffic_detail_scroll =
						0;
					ui_context.country_view = 0;
					ui_context.traffic_row_offset = 0;
					test_render.frame = &frame;
					test_sync();
					test_country(&test_render, &f.snapshot,
					    f.countries, state == 0 ? 0 : 3,
					    f.snapshot.requests, f.diagnostics);
					check_frame(&frame, plain,
					    sizeof(plain));
					CHECK(strstr(plain, "[1 Country]") !=
						NULL &&
					    strstr(plain, "\nRequests ") !=
						NULL);
					CHECK(strstr(plain,
						   state == 0 ?
						       " | 0.0/s" :
						       " | 2.5K/s") != NULL);
					CHECK(strstr(plain, "capture loss") ==
					    NULL);
					if (detail == 0) {
						CHECK(strstr(plain,
							   "Country ranking") !=
						    NULL);
						CHECK(
						    strstr(plain,
							"Unknown country ") ==
							NULL &&
						    strstr(plain,
							"Countries not "
							"shown ") != NULL);
						CHECK(strstr(plain,
							   "v Views d "
							   "Detail") != NULL);
						/*
						 * The version columns outrank
						 * Addresses, Reqs/addr and CC
						 * for width.
						 */
						if (state == 1)
							CHECK(
							    strstr(plain,
								" Packets* "
								"NTPv1 NTPv2 "
								"NTPv3 "
								"NTPv4 ") !=
							    NULL);
						if (state == 1)
							CHECK(
							    strstr(plain,
								" 1,000     2  "
								"   7    13   "
								"978 ") !=
							    NULL);
						if (state != 0)
							CHECK(strstr(plain,
								   "United "
								   "States") !=
								NULL ||
							    strstr(plain,
								" US ") !=
								NULL);
						if (state == 2)
							CHECK(
							    strstr(plain,
								"18,446,744,"
								"073,709,551,"
								"615") != NULL);
					} else {
						CHECK(strstr(plain,
							   "Country detail") !=
						    NULL);
						if (state != 0)
							CHECK(strstr(plain,
								   "United "
								   "States") !=
								NULL &&
							    strstr(plain,
								"Reqs/addr") !=
								NULL);
						else
							CHECK(
							    strstr(plain,
								"No accounted "
								"country "
								"rows.") !=
							    NULL);
						if (state == 1)
							CHECK(
							    strstr(plain,
								"By NTP "
								"version:") !=
								NULL &&
							    strstr(plain,
								"NTPv4       "
								"978         5 "
								"   195.60") !=
								NULL);
						if (state == 2)
							CHECK(
							    strstr(plain,
								"18,446,744,"
								"073,709,551,"
								"614") != NULL);
					}
					free(frame.data);
				}
			}
			for (view = 1; view <= 2; view++) {
				int wide;
				struct live_frame frame = {0};
				ui_context.traffic_detail_view = 0;
				ui_context.country_view = view;
				ui_context.traffic_row_offset = 0;
				test_render.frame = &frame;
				test_sync();
				if (view == 1)
					render_country_versions(&test_render,
					    f.countries, state == 0 ? 0 : 3, 1);
				else
					render_country_alternate(&test_render,
					    &f.snapshot);
				check_frame(&frame, plain, sizeof(plain));
				if (view == 2) {
					/*
					 * One ranked row per country, most
					 * invalid packets first.
					 */
					CHECK(strstr(plain,
						   "Country validation "
						   "outcomes") != NULL &&
					    strstr(plain, "Sorted by") ==
						NULL);
					CHECK(
					    strstr(plain, "Invalid*") != NULL &&
					    strstr(plain,
						"Countries not shown") != NULL);
					CHECK(
					    strstr(plain, "UNATTR") == NULL &&
					    strstr(plain, "Ctrl") == NULL);
					free(frame.data);
					continue;
				}
				/*
				 * One row per country, in ranking order, with
				 * the same ranks.
				 */
				wide = test_view.environment.width >=
				    /*
				     * the Pkts/addr group needs 108 columns
				     * here
				     */
				    120;
				CHECK(strstr(plain, "Country NTP versions") !=
					NULL &&
				    strstr(plain, "Countries not shown 0") !=
					NULL);
				if (state == 1)
					CHECK((strstr(plain, "v1 Pkts/addr") !=
						   NULL) == wide);
				if (state == 0)
					CHECK(strstr(plain,
						   "No accounted country "
						   "rows.") != NULL);
				if (state == 1) {
					/* The ranking's mark is on Rank. */
					CHECK(strstr(plain,
						   "Rank* CC Country       "
						   "NTPv1 NTPv2 NTPv3 NTPv4 "
						   "Old ver%") != NULL);
					CHECK(strstr(plain,
						   "    1 US United States     "
						   "1     1     2     5     "
						   "2.2%") != NULL);
					CHECK(strstr(plain,
						   "    2 DE Germany           "
						   "1     1     2     5     "
						   "2.2%") != NULL);
					CHECK(strstr(plain,
						   "    3 ZZ ZZ                "
						   "-     1     2     5     "
						   "2.0%") != NULL);
					if (wide)
						CHECK(strstr(plain,
							   "195.60") != NULL &&
						    strstr(plain, "2.00") !=
							NULL);
				}
				if (state == 2 &&
				    test_view.environment.width == 80)
					CHECK(strstr(plain,
						   "Some columns omitted for "
						   "width") != NULL &&
					    strstr(plain,
						"18,446,744,073,709,551,615") !=
						NULL);
				free(frame.data);
			}
			ui_context.country_view = 0;
		}
		CHECK(memcmp(&f.snapshot, &before.snapshot,
			   sizeof(f.snapshot)) == 0);
		CHECK(
		    memcmp(f.sources, before.sources, sizeof(f.sources)) == 0);
		CHECK(memcmp(f.countries, before.countries,
			   sizeof(f.countries)) == 0);
		CHECK(memcmp(&capture_schedule, &schedule_before,
			   sizeof(schedule_before)) == 0);
	}
	/* Scrolling moves the ranking window; ranks stay absolute. */
	{
		struct live_frame frame = {0};
		test_view.environment.width = 80;
		test_view.environment.height = 24;
		ui_context.monochrome = 0;
		ui_context.traffic_row_offset = 2;
		test_render.frame = &frame;
		test_sync();
		test_country(&test_render, &f.snapshot, f.countries, 3,
		    f.snapshot.requests, f.diagnostics);
		check_frame(&frame, plain, sizeof(plain));
		CHECK(ui_context.traffic_row_count == 3 &&
		    ui_context.traffic_row_offset == 2);
		CHECK(strstr(plain, "United States") == NULL &&
		    strstr(plain, "Countries not shown 2") != NULL);
		free(frame.data);
		ui_context.traffic_row_offset = 0;
	}
	{
		struct live_frame frame = {0};
		uint64_t empty[10] = {0};
		test_render.frame = &frame;
		test_sync();
		test_country(&test_render, NULL, NULL, 0, 0, empty);
		check_frame(&frame, plain, sizeof(plain));
		CHECK(strstr(plain, "No accounted country rows.") != NULL &&
		    strstr(plain, " | N/A") != NULL);
		free(frame.data);
	}
	traffic_country_cells(&test_render, &f.countries[0], 0, 1, cells);
	CHECK(strcmp(cells[4], "N/A") == 0);
	/*
	 * d toggles detail, [ ] choose the country, v leaves detail for the
	 * views.
	 */
	ui_context.traffic_detail_view = 0;
	ui_context.traffic_detail_offset = 0;
	ui_context.country_view = 0;
	ui_context.monochrome = 0;
	ui_context.page = UI_PAGE_COUNTRY;
	ui_context_key(&ui_context, 'd');
	CHECK(ui_context.traffic_detail_view == 1);
	ui_context_key(&ui_context, ']');
	CHECK(ui_context.traffic_detail_offset == 1);
	ui_context_key(&ui_context, '[');
	CHECK(ui_context.traffic_detail_offset == 0);
	ui_context_key(&ui_context, '}');
	CHECK(ui_context.traffic_detail_scroll == 1);
	ui_context_key(&ui_context, 'd');
	CHECK(ui_context.traffic_detail_view == 0 &&
	    ui_context.traffic_detail_scroll == 0);
	ui_context_key(&ui_context, 'r');
	CHECK(!ui_context.rates_view && ui_context.page == UI_PAGE_COUNTRY);
	ui_context_key(&ui_context, 'd');
	ui_context_key(&ui_context, ']');
	ui_context_key(&ui_context, 'v');
	CHECK(ui_context.traffic_detail_view == 0 &&
	    ui_context.country_view == 1 && !ui_context.traffic_detail_offset);
	/* Detail remembers the table it opened from; d returns to it. */
	ui_context_key(&ui_context, 'd');
	CHECK(ui_context.traffic_detail_view == 1 &&
	    ui_context.country_view == 1);
	ui_context_key(&ui_context, 'd');
	CHECK(ui_context.traffic_detail_view == 0 &&
	    ui_context.country_view == 1);
	ui_context.country_view = ui_context.traffic_detail_view = 0;
	ui_context.traffic_detail_offset = ui_context.traffic_detail_scroll = 0;
	/*
	 * The version table scrolls with the ranking; d opens the focused row.
	 */
	ui_context.country_view = 1;
	ui_context.traffic_row_count = 3;
	ui_context.traffic_row_offset = 0;
	ui_context_key(&ui_context, ']');
	ui_context_key(&ui_context, ']');
	CHECK(ui_context.traffic_row_offset == 2);
	ui_context_key(&ui_context, ']');
	CHECK(ui_context.traffic_row_offset == 2);
	ui_context_key(&ui_context, '[');
	CHECK(ui_context.traffic_row_offset == 1);
	{
		struct live_frame frame = {0};
		test_view.environment.width = 80;
		test_view.environment.height = 24;
		test_render.frame = &frame;
		test_sync();
		render_country_versions(&test_render, f.countries, 3, 1);
		check_frame(&frame, plain, sizeof(plain));
		CHECK(strstr(plain, "United States") == NULL &&
		    strstr(plain, "   2 Germany") != NULL);
		free(frame.data);
	}
	ui_context_key(&ui_context, 'd');
	CHECK(ui_context.traffic_detail_view == 1 &&
	    ui_context.traffic_detail_offset == 1);
	ui_context.country_view = ui_context.traffic_detail_view = 0;
	ui_context.traffic_detail_offset = ui_context.traffic_row_offset =
	    ui_context.traffic_row_count = 0;
}

static void
test_sources_page(void)
{
	int i;
	int state;
	size_t index;
	static const int dimensions[][2] = {{80, 24}, {100, 30}, {120, 40},
	    {160, 45}, {200, 60}, {237, 62}};
	struct traffic_fixture f, before;
	char plain[65536], cells[6][128];
	traffic_fixture_init(&f);
	ui_context.page = UI_PAGE_SOURCES;
	test_view.environment.wall_now = 1000000;
	for (i = 0; i < 3; i++)
		f.sources[i].last_seen =
		    i == 2 ? 0 : test_view.environment.wall_now - 5 - i * 60;
	for (state = 0; state < 3; state++) {
		size_t d;
		traffic_fixture_state(&f, state);
		memcpy(&before, &f, sizeof(before));
		for (d = 0; d < sizeof(dimensions) / sizeof(dimensions[0]);
		    d++) {
			int mono;
			test_view.environment.width = dimensions[d][0];
			test_view.environment.height = dimensions[d][1];
			for (mono = 0; mono < 2; mono++) {
				int detail;
				output_mode = OUTPUT_AUTO;
				live_stdout_tty = 1;
				ui_context.monochrome = mono;
				for (detail = 0; detail < 2; detail++) {
					struct live_frame frame = {0};
					ui_context.source_detail_visible =
					    detail;
					ui_context.source_detail_offset = 0;
					ui_context.source_row_offset = 0;
					ui_context.source_detail_scroll = 0;
					test_render.frame = &frame;
					test_sync();
					test_sources(&test_render, &f.snapshot,
					    f.sources,
					    (int)f.snapshot.source_count,
					    f.snapshot.requests, f.diagnostics);
					check_frame(&frame, plain,
					    sizeof(plain));
					CHECK(strstr(plain, "[3 Sources]") !=
						NULL &&
					    strstr(plain, "\nRequests ") !=
						NULL);
					if (detail == 0) {
						CHECK(
						    strstr(plain,
							"Busiest source "
							"addresses") != NULL);
						CHECK(strstr(plain,
							   "Addresses kept ") ==
						    NULL);
						CHECK(strstr(plain,
							   "Addresses not "
							   "shown ") != NULL &&
						    strstr(plain,
							"  s/S/r Sort n Names "
							"d Detail") != NULL);
						if (state != 0)
							CHECK(
							    strstr(plain,
								fixture_ipv6) !=
							    NULL);
						if (state != 0 &&
						    test_view.environment
							    .width >= 160)
							CHECK(
							    strstr(plain,
								"Last seen") !=
								NULL &&
							    strstr(plain,
								"Requests") !=
								NULL);
						if (state == 2) {
							CHECK(
							    strstr(plain,
								"18,446,744,"
								"073,709,551,"
								"615") != NULL);
							CHECK(
							    strstr(plain,
								"Listed "
								"(partial) 3 | "
								"kept "
								"18,446,744,"
								"073,709,551,"
								"615") != NULL);
							CHECK(strstr(plain,
								   "ran out of "
								   "memory") !=
							    NULL);
						}
					} else {
						CHECK(strstr(plain,
							   "Source address "
							   "detail") != NULL &&
						    strstr(plain,
							"d Back [/] Source") !=
							NULL);
						if (state != 0) {
							CHECK(
							    strstr(plain,
								fixture_ipv6) !=
							    NULL);
							CHECK(
							    strstr(plain,
								"\\x1B]0;"
								"unsafe\\x07\\x"
								"C3\\xA9\\\\ra"
								"w") != NULL);
							CHECK(
							    strstr(plain,
								"Requests ") !=
								NULL &&
							    strstr(plain,
								"Last seen "
								"5") != NULL);
						} else
							CHECK(
							    strstr(plain,
								"No addresses "
								"to show.") !=
							    NULL);
					}
					free(frame.data);
				}
			}
		}
		CHECK(memcmp(&f.snapshot, &before.snapshot,
			   sizeof(f.snapshot)) == 0);
		CHECK(
		    memcmp(f.sources, before.sources, sizeof(f.sources)) == 0);
	}
	test_view.environment.width = 80;
	test_view.environment.height = 24;
	ui_context.monochrome = 0;
	for (index = 1; index < 3; index++) {
		struct live_frame frame = {0};
		ui_context.source_detail_visible = 1;
		ui_context.source_detail_offset = index;
		test_render.frame = &frame;
		test_sync();
		test_sources(&test_render, &f.snapshot, f.sources, 3,
		    f.snapshot.requests, f.diagnostics);
		check_frame(&frame, plain, sizeof(plain));
		CHECK(
		    strstr(plain,
			index == 1 ? "ASN 4294967295" : "ASN unknown") != NULL);
		if (index == 2)
			CHECK(strstr(plain,
				   "Organisation unavailable: empty stored "
				   "text.") != NULL);
		if (index == 2)
			CHECK_STR(plain, "Last seen N/A");
		free(frame.data);
	}
	ui_context.source_detail_visible = 0;
	{
		struct live_frame frame = {0};
		uint64_t empty[10] = {0};
		test_render.frame = &frame;
		test_sync();
		test_sources(&test_render, NULL, NULL, 0, 0, empty);
		check_frame(&frame, plain, sizeof(plain));
		CHECK(strstr(plain,
			   "Addresses N/A: waiting for the first analysis") !=
		    NULL);
		free(frame.data);
	}
	/*
	 * The address column is clipped only after every other column has gone;
	 * exact numeric fields still fit in this narrow viewport.
	 */
	{
		struct live_frame frame = {0};
		test_view.environment.width = 40;
		test_view.environment.height = 40;
		test_render.frame = &frame;
		test_sync();
		test_sources(&test_render, &f.snapshot, f.sources, 3,
		    f.snapshot.requests, f.diagnostics);
		/*
		 * The header is wider than 40 cells until the finalizer clips
		 * it.
		 */
		live_frame_finish(&test_render, &frame);
		test_render.frame = NULL;
		CHECK(
		    decode_frame(plain, sizeof(plain), frame.data, 40) == 39);
		CHECK(strstr(plain, "ffff:ffff:") != NULL &&
		    strstr(plain, fixture_ipv6) == NULL);
		CHECK_STR(plain, "18,446,744,073,709,551,615");
		CHECK_STR(plain, "Lower-priority columns omitted");
		free(frame.data);
		test_view.environment.width = 80;
		test_view.environment.height = 24;
	}
	traffic_source_cells(&test_render, &f.sources[2], f.snapshot.requests,
	    cells);
	CHECK(strcmp(cells[2], "unknown") == 0);
	/* d opens the selected row; [ ] move between addresses; d returns. */
	ui_context.page = UI_PAGE_SOURCES;
	ui_context.source_row_offset = 2;
	ui_context_key(&ui_context, 'd');
	CHECK(ui_context.source_detail_visible &&
	    ui_context.source_detail_offset == 2);
	ui_context_key(&ui_context, '[');
	CHECK(ui_context.source_detail_offset == 1);
	ui_context_key(&ui_context, '}');
	CHECK(ui_context.source_detail_scroll == 1);
	ui_context_key(&ui_context, ']');
	CHECK(ui_context.source_detail_offset == 2 &&
	    ui_context.source_detail_scroll == 0);
	ui_context_key(&ui_context, 'd');
	CHECK(!ui_context.source_detail_visible);
	ui_context.source_row_offset = ui_context.source_detail_offset = 0;
	test_view.environment.wall_now = 0;
}

static void
test_rates_view(void)
{
	int i;
	struct traffic_fixture f;
	struct analysis_result before;
	char plain[65536];
	traffic_fixture_init(&f);
	traffic_fixture_state(&f, 1);
	ui_context.page = UI_PAGE_HEALTH;
	ui_context.rates_view = 1;
	{
		struct live_frame frame = {0};
		ui_context.rates_offset = 0;
		test_render.frame = &frame;
		test_sync();
		render_live_rates_page(&test_render, &f.snapshot);
		check_frame(&frame, plain, sizeof(plain));
		CHECK(strstr(plain, "[6 Health]") != NULL &&
		    strstr(plain, "r Health") != NULL);
		CHECK_STR(plain, "Rows ");
		free(frame.data);
	}
	/*
	 * Every activity window stays accessible when full-width counters
	 * require folded rows; brackets scroll presentation only, not the
	 * snapshot.
	 */
	for (i = 0; i < OBS_WINDOWS; i++) {
		f.snapshot.active_windows[i] = UINT64_MAX;
		f.snapshot.new_windows[i] = UINT64_C(9223372036854775807);
	}
	f.snapshot.asof_ns = 4001000000000ULL;
	test_view.environment.monotonic_now = f.snapshot.asof_ns + 100000000ULL;
	memcpy(&before, &f.snapshot, sizeof(before));
	{
		struct live_frame frame = {0};
		ui_context.rates_offset = SIZE_MAX;
		test_render.frame = &frame;
		test_sync();
		render_live_rates_page(&test_render, &f.snapshot);
		live_frame_finish(&test_render, &frame);
		test_render.frame = NULL;
		CHECK(
		    decode_frame(plain, sizeof(plain), frame.data, 80) == 23);
		CHECK(strstr(plain, "60m") != NULL &&
		    strstr(plain, "18,446,744,073,709,551,615") != NULL);
		CHECK(strstr(plain, "9,223,372,036,854,775,807") != NULL &&
		    strstr(plain, "Returning") != NULL);
		CHECK(strstr(plain, "Returning 9,223,372,036,854,775,808") !=
		    NULL);
		CHECK(memcmp(&f.snapshot, &before, sizeof(before)) == 0);
		free(frame.data);
	}
	/* r toggles the rates view on Health only; d returns to the summary. */
	ui_context.rates_view = 0;
	ui_context.rates_offset = 0;
	ui_context_key(&ui_context, 'r');
	CHECK(ui_context.rates_view && ui_context.rates_offset == 0);
	ui_context_key(&ui_context, ']');
	CHECK(ui_context.rates_offset == 1);
	ui_context_key(&ui_context, 'r');
	CHECK(!ui_context.rates_view);
	ui_context_key(&ui_context, 'r');
	ui_context_key(&ui_context, 'd');
	CHECK(!ui_context.rates_view);
	ui_context.health_detail_visible = 0;
	ui_context.health_row_offset = 0;
	ui_context.rates_offset = 0;
	ui_context.page = UI_PAGE_COUNTRY;
}

/* A loss on Health is flagged in the header of every other page. */
static void
test_loss_marker(void)
{
	int loss;
	char plain[65536];
	struct ui_view_input saved = test_view;
	test_view.environment.width = 80;
	test_view.environment.height = 24;
	output_mode = OUTPUT_AUTO;
	live_stdout_tty = 1;
	ui_context.monochrome = 0;
	for (loss = 0; loss < 2; loss++) {
		int page;
		test_view.health.health = loss ? "LOSS/FAILURE" : "OK";
		for (page = 1; page <= UI_PAGE_COUNT; page++) {
			int marked;
			struct live_frame frame = {0};
			ui_context.page = page;
			test_render.frame = &frame;
			test_sync();
			live_page_header(&test_render, "Fixture", 0, 0);
			live_frame_finish(&test_render, &frame);
			test_render.frame = NULL;
			CHECK(decode_frame(plain, sizeof(plain), frame.data,
				   80) == 23);
			marked = strstr(plain,
				     "! capture loss: see 6 Health") != NULL;
			CHECK(marked == (loss && page != UI_PAGE_HEALTH));
			if (marked)
				CHECK_STR(frame.data, "\033[31m");
			free(frame.data);
		}
	}
	test_view = saved;
	ui_context.page = UI_PAGE_COUNTRY;
}

static void
test_country_display_names(void)
{
	int narrow;
	static const char *const codes[] = {"NO", "JO", "TN", "LB", "IQ", "QA",
	    "BH", "BT", "OM", "CN"};
	static const char *const names[] = {"Norway", "Jordan", "Tunisia",
	    "Lebanon", "Iraq", "Qatar", "Bahrain", "Bhutan", "Oman", "China"};
	for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); i++)
		CHECK(strcmp(ui_country_name(codes[i]), names[i]) == 0);
	struct analysis_result snapshot = {0}, before;
	struct row rows[2] = {{0}}, rows_before[2];
	uint64_t diagnostics[10] = {0};
	char plain[65536];
	strlcpy(rows[0].country, "NO", CODELEN);
	strlcpy(rows[1].country, "CN", CODELEN);
	for (int i = 0; i < 2; i++)
		rows[i].count = rows[i].sources = rows[i].requests_mode3 =
		    UINT64_MAX;
	snapshot.start_ns = 1000000000ULL;
	snapshot.asof_ns = 1001000000000ULL;
	snapshot.requests = UINT64_MAX;
	memcpy(&before, &snapshot, sizeof(before));
	memcpy(rows_before, rows, sizeof(rows));
	ui_context.page = UI_PAGE_COUNTRY;
	ui_context.traffic_detail_view = ui_context.country_view = 0;
	ui_context.traffic_row_offset = 0;
	output_mode = OUTPUT_PLAIN;
	live_stdout_tty = 0;
	for (narrow = 0; narrow < 2; narrow++) {
		struct live_frame frame = {0};
		test_view.environment.width = narrow ? 30 : 120;
		test_view.environment.height = 40;
		test_render.frame = &frame;
		test_sync();
		test_country(&test_render, &snapshot, rows, 2,
		    snapshot.requests, diagnostics);
		live_frame_finish(&test_render, &frame);
		test_render.frame = NULL;
		CHECK(decode_frame(plain, sizeof(plain), frame.data,
			   test_view.environment.width) == 39);
		if (!narrow)
			CHECK(strstr(plain, "Norway") != NULL &&
			    strstr(plain, "China") != NULL);
		else {
			/*
			 * Saturated counters leave no room for names; codes
			 * still identify rows.
			 */
			CHECK(strstr(plain, "NO") != NULL &&
			    strstr(plain, "CN") != NULL);
			CHECK(strstr(plain,
				   "Lower-priority columns omitted") != NULL);
		}
		free(frame.data);
	}
	/*
	 * When summary rows cannot fit, country details must still expose both
	 * identities.
	 */
	for (size_t i = 0; i < 2; i++) {
		struct live_frame frame = {0};
		ui_context.traffic_detail_view = 1;
		ui_context.traffic_detail_offset = i;
		ui_context.traffic_detail_scroll = 0;
		test_render.frame = &frame;
		test_sync();
		test_country(&test_render, &snapshot, rows, 2,
		    snapshot.requests, diagnostics);
		live_frame_finish(&test_render, &frame);
		test_render.frame = NULL;
		CHECK(decode_frame(plain, sizeof(plain), frame.data,
			   test_view.environment.width) == 39);
		CHECK(strstr(plain, i == 0 ? "Norway" : "China") != NULL);
		CHECK_STR(plain, "18,446,744,073,709,551,615");
		free(frame.data);
	}
	ui_context.traffic_detail_view = 0;
	ui_context.traffic_detail_offset = ui_context.traffic_detail_scroll = 0;
	CHECK(memcmp(&snapshot, &before, sizeof(snapshot)) == 0 &&
	    memcmp(rows, rows_before, sizeof(rows)) == 0);
}

/*
 * A versions table shows Old ver% as a column, or says columns were left
 * out; no line above the table explains it (until 3.93.0, one did).
 */
static int
old_ver_shown(const char *plain)
{
	return strstr(plain, "Old ver% =") == NULL &&
	    (strstr(plain, "Old ver%") != NULL ||
		strstr(plain, "omitted") != NULL);
}

static void
test_page2(void)
{
	int i, v;
	int extreme;
	int kind;
	static const int sizes[][2] = {{80, 24}, {100, 30}, {120, 40},
	    {160, 45}, {200, 60}, {237, 62}};
	static const uint32_t ids[] = {64498, 64505, 64504, 64503, 64497, 64496,
	    64499, UINT32_MAX};
	/* Addresses, Packets, Share, Active 5m, Pkts/addr */
	static const int sorts[] = {5, 7, 13, 6, 12};
	struct analysis_result snapshot = {0}, before;
	struct live_asn asns[8] = {{0}}, asns_before[8], cache_before[8];
	struct live_source source = {0}, source_before;
	struct capture_schedule schedule_before = capture_schedule;
	char plain[65536], cells[NETWORKS_CELLS][128], escaped[1024],
	    joined[1024];
	uint64_t total = 0;
	snapshot.asns = asns;
	snapshot.sources = &source;
	snapshot.start_ns = 1000000000ULL;
	snapshot.asof_ns = 1001000000000ULL;
	snapshot.asn_count = snapshot.asn_total = 8;
	snapshot.asn_unknown = 1234;
	snapshot.asn_malformed_rows = 3;
	snapshot.asn_unrouted_rows = 4;
	for (i = 0; i < 8; i++) {
		asns[i].asn = ids[i];
		strlcpy(asns[i].country, i == 7 ? "DE" : "NO",
		    sizeof(asns[i].country));
		snprintf(asns[i].org, sizeof(asns[i].org),
		    "Stored organisation %u", ids[i]);
	}
	for (i = 0; i < 120; i += 2) {
		asns[0].org[i] = (char)0xc3;
		asns[0].org[i + 1] = (char)0xa9;
	}
	memcpy(asns[0].org + 120, "\033[31m\\", 6);
	asns[0].org[126] = '\0';
	strlcpy(asns[2].country, "MIXED", sizeof(asns[2].country));
	asns[2].multi_country = 1;
	strlcpy(asns[3].org, "Org\033]0;unsafe\a\377", sizeof(asns[3].org));
	asns[4].org[0] = '\0';
	/*
	 * Aliases first, then a PeeringDB name that says more than a handle,
	 * then the registry text; without tidy names, the registry text.
	 */
	CHECK(strcmp(ui_asn_display_name(64498, "Stored", "Zeta EX", 1),
		   "Zeta Online") == 0);
	CHECK(strcmp(ui_asn_display_name(64505, "Stored", NULL, 1),
		   "Stored") == 0);
	CHECK(strcmp(ui_asn_display_name(64505, "Stored", "Sigma Link", 1),
		   "Sigma Link") == 0);
	CHECK(strcmp(ui_asn_display_name(64504, "Stored", NULL, 1),
		   "Omega Networks") == 0);
	CHECK(strcmp(ui_asn_display_name(64503, "Stored", NULL, 1),
		   "Fibrelink") == 0);
	CHECK(
	    strcmp(ui_asn_display_name(64497, "Stored", "Sigma Fibre Link", 1),
		"Quantumnet") == 0);
	CHECK(strcmp(ui_asn_display_name(64496, "Stored", NULL, 1),
		   "Bluenet") == 0);
	CHECK(strcmp(ui_asn_display_name(64499, "Stored", NULL, 1),
		   "Arc/Zenith") == 0);
	CHECK(strcmp(ui_asn_display_name(64498, "Stored", "Zeta EX", 0),
		   "Stored") == 0);
	CHECK(strcmp(ui_asn_display_name(4134, "CHINANET-BACKBONE No.31",
			  "China Telecom", 0),
		   "CHINANET-BACKBONE No.31") == 0);
	CHECK(strcmp(ui_asn_display_name(4134, "CHINANET-BACKBONE No.31",
			  "China Telecom", 1),
		   "China Telecom") == 0);
	CHECK(strcmp(ui_asn_display_name(24444,
			  "CMNET-V4SHANDONG-AS-AP Shandong Mobile",
			  "CMNET-V4shandong-AS-AP", 1),
		   "CMNET-V4SHANDONG-AS-AP Shandong Mobile") == 0);
	CHECK(strcmp(ui_asn_display_name(24444, "Shandong Mobile",
			  "CMNET-V4shandong-AS-AP", 1),
		   "CMNET-V4shandong-AS-AP") == 0);
	CHECK(
	    strcmp(ui_asn_display_name(1, "ACME-NET", "Acme", 1), "Acme") == 0);
	CHECK(
	    strcmp(ui_asn_display_name(1, "Original", "", 1), "Original") == 0);
	CHECK(strcmp(ui_asn_display_name(UINT32_MAX, "Original", NULL, 1),
		   "Original") == 0);
	CHECK(strcmp(ui_asn_display_name(0, "", NULL, 1), "unknown") == 0);
	CHECK(ui_contains_nocase("abc", "") &&
	    ui_contains_nocase("xABCx", "abc") &&
	    !ui_contains_nocase("ab", "abc"));
	ui_context.page = UI_PAGE_NETWORKS;
	output_mode = OUTPUT_AUTO;
	live_stdout_tty = 1;
	CHECK(setenv("TERM", "xterm", 1) == 0 && unsetenv("NO_COLOR") == 0);
	for (extreme = 0; extreme < 2; extreme++) {
		size_t sort;
		snapshot.requests = extreme ? UINT64_MAX : 1000000000;
		for (i = 0; i < 8; i++) {
			asns[i].sources = extreme ? UINT64_MAX - (uint64_t)i :
						    (uint64_t)(i + 1) * 1000;
			asns[i].active5 = extreme ?
			    UINT64_C(10000000000000000000) - (uint64_t)i :
			    (uint64_t)(8 - i) * 100;
			asns[i].packets = extreme ? UINT64_MAX - (uint64_t)i :
			    i == 7                ? 1 :
						    (uint64_t)(i + 1) * 10000;
			for (v = 1; v < NTP_VERSION_MAX; v++) {
				asns[i].versions.packets[v] = asns[i].packets;
				asns[i].versions.sources[v] = asns[i].sources;
			}
			asns[i].validation.outcomes[0] = asns[i].packets;
			asns[i].validation.outcomes[3] = 1;
		}
		asns[5].sources = asns[5].active5 = asns[5].packets = 0;
		memset(&asns[5].versions, 0, sizeof(asns[5].versions));
		asns[5].validation.outcomes[0] = 0;
		memcpy(&before, &snapshot, sizeof(before));
		memcpy(asns_before, asns, sizeof(asns));
		memcpy(&source_before, &source, sizeof(source));
		for (sort = 0; sort < sizeof(sorts) / sizeof(sorts[0]);
		    sort++) {
			size_t size;
			ui_context.asn_view = 0;
			ui_context.sort_column[UI_TABLE_NETWORKS] = sorts[sort];
			ui_context_prepare_networks(&ui_context, &snapshot,
			    &total);
			CHECK(total == snapshot.requests &&
			    ui_context.sort_cache_count == 8);
			for (i = 1; i < 8; i++)
				CHECK(ui_context_network_order(&ui_context,
					   &ui_context.sort_cache[i - 1],
					   &ui_context.sort_cache[i]) <= 0);
			memcpy(cache_before, ui_context.sort_cache,
			    sizeof(cache_before));
			for (size = 0; size < sizeof(sizes) / sizeof(sizes[0]);
			    size++) {
				int names;
				test_view.environment.width = sizes[size][0];
				test_view.environment.height = sizes[size][1];
				for (names = 0; names < 2; names++) {
					int view;
					size_t row;
					ui_context.aliases_enabled = names;
					for (view = 0; view < 3; view++) {
						struct live_frame frame = {0};
						ui_context.asn_view = view;
						ui_context.asn_detail_visible =
						    0;
						ui_context.asn_row_offset =
						    ui_context
							.asn_detail_scroll = 0;
						ui_context.monochrome =
						    names == 0;
						test_render.frame = &frame;
						test_sync();
						test_networks(&test_render,
						    &snapshot, total,
						    snapshot.asn_unknown,
						    snapshot
							.asn_tracking_alloc_failures);
						CHECK(ui_rows(&test_render,
							   &frame) <=
						    test_view.environment
							    .height -
							2);
						for (const char *
							 line = frame.data,
							*end;
						    (end = strchr(line,
							 '\n')) != NULL;
						    line = end + 1)
							CHECK(end - line <=
							    test_view
								.environment
								.width);
						if (view == 0) {
							CHECK(
							    frame.sort_length !=
								0 &&
							    frame.sort_start +
								    frame
									.sort_length <=
								(size_t)test_view
								    .environment
								    .width);
							CHECK(
							    strstr(frame.data,
								"Network "
								"ranking") !=
							    NULL);
							CHECK(
							    strstr(frame.data,
								"Sorted by ") ==
							    NULL);
						}
						live_frame_finish(&test_render,
						    &frame);
						test_render.frame = NULL;
						CHECK(!frame.failed &&
						    decode_frame(plain,
							sizeof(plain),
							frame.data,
							test_view.environment
							    .width) ==
							test_view.environment
								.height -
							    1);
						/* Gone in 3.93.0. */
						if (view == 2)
							CHECK(
							    strstr(plain,
								"Not "
								"attributed to "
								"a network") ==
								NULL &&
							    strstr(plain,
								"Invalid%") !=
								NULL);
						if (view == 1) {
							CHECK(
							    strstr(plain,
								"Network NTP "
								"versions") !=
								NULL &&
							    strstr(plain,
								"Networks not "
								"shown ") !=
								NULL);
							CHECK(old_ver_shown(
							    plain));
							CHECK(strstr(plain,
								   "v Views d "
								   "Detail") !=
							    NULL);
						}
						if (view == 0 && !extreme &&
						    sort == 0 &&
						    test_view.environment
							    .width >= 120)
							CHECK(
							    strstr(plain,
								" Packets  "
								"NTPv1  NTPv2  "
								"NTPv3  "
								"NTPv4 ") !=
							    NULL);
						if (view == 0 && names &&
						    sort == 0)
							CHECK(
							    strstr(frame.data,
								"\033[1;"
								"36mAddresses*"
								"\033[0m") !=
							    NULL);
						free(frame.data);
					}
					for (row = 0; row < 8; row++) {
						struct live_frame frame = {0};
						ui_context.asn_detail_visible =
						    1;
						ui_context.asn_row_offset = row;
						ui_context.asn_detail_scroll =
						    0;
						test_render.frame = &frame;
						test_sync();
						test_networks(&test_render,
						    &snapshot, total,
						    snapshot.asn_unknown,
						    snapshot
							.asn_tracking_alloc_failures);
						CHECK(ui_rows(&test_render,
							   &frame) <=
						    test_view.environment
							    .height -
							2);
						live_frame_finish(&test_render,
						    &frame);
						test_render.frame = NULL;
						CHECK(decode_frame(plain,
							   sizeof(plain),
							   frame.data,
							   test_view.environment
							       .width) ==
						    test_view.environment
							    .height -
							1);
						CHECK(strstr(plain,
							   "Original "
							   "organisation") !=
							NULL &&
						    strstr(plain,
							"By NTP version:") !=
							NULL);
						if (ui_context.sort_cache[row]
							.asn == UINT32_MAX)
							CHECK(
							    strstr(plain,
								"ASN "
								"4294967295") !=
							    NULL);
						if (ui_context.sort_cache[row]
							.sources == 0)
							CHECK(
							    strstr(plain,
								"Pkts/addr "
								"N/A") != NULL);
						if (ui_context.sort_cache[row]
							.multi_country)
							CHECK(strstr(plain,
								   "Range CC "
								   "MIXED") !=
							    NULL);
						free(frame.data);
					}
				}
			}
			CHECK(memcmp(ui_context.sort_cache, cache_before,
				   sizeof(cache_before)) == 0);
		}
		CHECK(memcmp(&snapshot, &before, sizeof(before)) == 0 &&
		    memcmp(asns, asns_before, sizeof(asns)) == 0);
		CHECK(memcmp(&source, &source_before, sizeof(source)) == 0);
		CHECK(memcmp(&capture_schedule, &schedule_before,
			   sizeof(schedule_before)) == 0);
	}
	test_view.environment.width = 80;
	test_view.environment.height = 24;
	{
		struct live_frame frame = {0};
		test_render.frame = &frame;
		test_sync();
		networks_original(&test_render, asns[0].org);
		test_render.frame = NULL;
		joined[0] = '\0';
		for (char *line = frame.data, *end;
		    (end = strchr(line, '\n')) != NULL; line = end + 1) {
			*end = '\0';
			if (strncmp(line, "  ", 2) == 0)
				strlcat(joined, line + 2, sizeof(joined));
		}
		ui_format_original(escaped, sizeof(escaped), asns[0].org);
		CHECK(strcmp(joined, escaped) == 0 && strlen(escaped) > 480);
		free(frame.data);
	}
	{
		struct live_frame frame = {0};
		ui_context.asn_detail_visible = 1;
		ui_context.asn_detail_scroll = SIZE_MAX;
		ui_context.asn_row_offset = 0;
		test_render.frame = &frame;
		test_sync();
		test_networks(&test_render, &snapshot, total,
		    snapshot.asn_unknown, 0);
		live_frame_finish(&test_render, &frame);
		test_render.frame = NULL;
		CHECK(
		    decode_frame(plain, sizeof(plain), frame.data, 80) == 23);
		CHECK(strstr(plain, "Malformed rows 3") != NULL &&
		    strstr(plain, "Detail lines ") != NULL);
		free(frame.data);
	}
	networks_cells(&test_render, &asns[7], 7, 1000000000,
	    /* Formatting availability is explicit. */
	    cells);
	asns[7].packets = 1;
	networks_cells(&test_render, &asns[7], 7, 1000000000, cells);
	CHECK(strcmp(cells[8], "<0.01%") == 0);
	networks_cells(&test_render, &asns[5], 5, 0, cells);
	CHECK(strcmp(cells[7], "N/A") == 0 && strcmp(cells[8], "N/A") == 0);
	for (v = 1; v <= 4; v++)
		asns[7].versions.packets[v] = (uint64_t)v * 1000;
	networks_cells(&test_render, &asns[7], 7, 1000000000, cells);
	for (v = 1; v <= 4; v++) {
		char want[32];
		snprintf(want, sizeof(want), "%d,000", v);
		CHECK(strcmp(cells[8 + v], want) == 0);
	}
	for (kind = 0; kind < 4; kind++) {
		struct live_frame frame = {0};
		struct analysis_result empty = {0};
		ui_context.asn_detail_visible = ui_context.asn_view = 0;
		ui_context.asn_row_offset = 0;
		if (kind == 2) {
			empty.asn_total = 10;
		}
		if (kind == 3) {
			empty.asns = asns;
			empty.asn_count = empty.asn_total = 8;
			empty.requests = total;
		}
		ui_context_prepare_networks(&ui_context,
		    kind == 0 ? NULL : &empty, &total);
		if (kind == 3)
			/* Isolated display-cache allocation failure fixture. */
			ui_context.sort_cache_count = 0;
		test_render.frame = &frame;
		test_sync();
		test_networks(&test_render, kind == 0 ? NULL : &empty, total, 0,
		    0);
		CHECK(ui_rows(&test_render, &frame) <= 22);
		live_frame_finish(&test_render, &frame);
		test_render.frame = NULL;
		CHECK(
		    decode_frame(plain, sizeof(plain), frame.data, 80) == 23);
		CHECK(strstr(plain,
			   kind == 0     ? "waiting for the first analysis" :
			       kind == 2 ? "Listed (partial) 0 | kept 10" :
			       kind == 3 ? "Network list unavailable" :
					   "No networks yet") != NULL);
		free(frame.data);
	}
	ui_context.aliases_enabled = 1;
	ui_context.asn_detail_visible = ui_context.asn_view = 0;
	ui_context.asn_row_offset = ui_context.asn_detail_scroll = 0;
	ui_context_key(&ui_context, 'n');
	CHECK(!ui_context.aliases_enabled);
	ui_context_key(&ui_context, 'n');
	CHECK(ui_context.aliases_enabled);
	ui_context_key(&ui_context, 'd');
	CHECK(ui_context.asn_detail_visible);
	ui_context_key(&ui_context, ']');
	CHECK(ui_context.asn_row_offset == 1);
	ui_context_key(&ui_context, '}');
	CHECK(ui_context.asn_detail_scroll == 1);
	ui_context_key(&ui_context, '{');
	CHECK(!ui_context.asn_detail_scroll);
	ui_context_key(&ui_context, 'v');
	CHECK(ui_context.asn_view == 1 && !ui_context.asn_detail_visible &&
	    !ui_context.asn_row_offset);
	ui_context_key(&ui_context, 'v');
	ui_context_key(&ui_context, 'v');
	CHECK(ui_context.asn_view == 0);
	free(ui_context.sort_cache);
	ui_context.sort_cache = NULL;
	ui_context.sort_cache_count = 0;
	ui_context.sort_cache_capacity = 0;
	ui_context.asn_detail_visible = ui_context.asn_view = 0;
	ui_context.aliases_enabled = 1;
	ui_context.asn_row_offset = ui_context.asn_detail_scroll = 0;
	ui_context.monochrome = 0;
}

static void
test_page3(void)
{
	int v, m, s;
	int state;
	static const int sizes[][2] = {{80, 24}, {100, 30}, {120, 40},
	    {160, 45}, {200, 60}, {237, 62}};
	struct analysis_result snapshot = {0}, before;
	struct live_source sources[2] = {{0}}, sources_before[2];
	struct live_asn asns[2] = {{0}}, asns_before[2];
	struct mem_country countries_before[NCOUNTRY];
	struct capture_schedule schedule_before = capture_schedule;
	char plain[65536], expected[64];
	snapshot.sources = sources;
	snapshot.source_count = 2;
	snapshot.asns = asns;
	snapshot.asn_count = 2;
	CHECK(strcmp(ui_protocol_mode_label(0), "reserved") == 0);
	CHECK(strcmp(ui_protocol_mode_label(1), "symmetric-active") == 0);
	CHECK(strcmp(ui_protocol_mode_label(2), "symmetric-passive") == 0);
	CHECK(strcmp(ui_protocol_mode_label(3), "client") == 0 &&
	    strcmp(ui_protocol_mode_label(4), "server") == 0);
	CHECK(strcmp(ui_protocol_mode_label(5), "broadcast") == 0 &&
	    strcmp(ui_protocol_mode_label(6), "control") == 0 &&
	    strcmp(ui_protocol_mode_label(7), "private") == 0);
	CHECK(strcmp(ui_protocol_stratum_label(0), "unspecified/KoD") == 0 &&
	    strcmp(ui_protocol_stratum_label(1), "primary") == 0);
	CHECK(strcmp(ui_protocol_stratum_label(2), "secondary") == 0 &&
	    strcmp(ui_protocol_stratum_label(16), "unsynchronised") == 0);
	ui_context.page = UI_PAGE_PROTOCOL;
	live_stdout_tty = 1;
	output_mode = OUTPUT_AUTO;
	CHECK(setenv("TERM", "xterm", 1) == 0 && unsetenv("NO_COLOR") == 0);
	for (state = 0; state < 3; state++) {
		size_t size;
		struct phase4_stats *stats = &snapshot.phase4;
		memset(stats, 0, sizeof(*stats));
		if (state != 0) {
			stats->seen = state == 2 ? UINT64_MAX : 10000;
			stats->recognized = state == 2 ? UINT64_MAX : 9000;
			stats->data = state == 2 ? UINT64_MAX : 7000;
			stats->control = 1200;
			stats->private = 700;
			stats->accounted = state == 2 ? UINT64_MAX : 6999;
			stats->invalid = 60;
			stats->truncated = 40;
			stats->mode3 = 6000;
			stats->ipv4 = 6000;
			stats->ipv6 = 999;
			for (v = 1; v < NTP_VERSION_MAX; v++) {
				stats->header_versions[v] =
				    state == 2 ? UINT64_MAX : (uint64_t)v * 100;
				stats->population.distinct[v] =
				    state == 2 ? UINT64_MAX : (uint64_t)v + 10;
				stats->population.tracked_packets[v] =
				    state == 2 ? UINT64_MAX : (uint64_t)v * 20;
				stats->population.only[v] = (uint64_t)v;
			}
			stats->population.mixed = 7;
			for (m = 1; m < NTP_MODE_MAX; m++)
				stats->header_modes[m] =
				    state == 2 ? UINT64_MAX : (uint64_t)m * 10;
			for (s = 0; s < 17; s++)
				stats->data_strata[s] =
				    state == 2 ? UINT64_MAX : (uint64_t)s + 1;
			for (v = 1; v < NTP_VERSION_MAX; v++)
				for (m = 1; m <= 5; m++)
					stats->cross.version_mode[v][m] =
					    state == 2 ?
					    UINT64_MAX :
					    (uint64_t)(100 * v + m);
			for (s = 0; s < 17; s++) {
				for (m = 1; m <= 5; m++)
					stats->cross.stratum_mode[s][m] =
					    state == 2 ?
					    UINT64_MAX :
					    (uint64_t)(100 * s + m);
				for (v = 1; v < NTP_VERSION_MAX; v++)
					stats->cross.stratum_version[s][v] =
					    state == 2 ?
					    UINT64_MAX :
					    (uint64_t)(100 * s + v);
			}
		}
		memcpy(&before, &snapshot, sizeof(before));
		memcpy(sources_before, sources, sizeof(sources));
		memcpy(asns_before, asns, sizeof(asns));
		memcpy(countries_before, snapshot.countries,
		    sizeof(countries_before));
		for (size = 0; size < sizeof(sizes) / sizeof(sizes[0]);
		    size++) {
			int mono;
			test_view.environment.width = sizes[size][0];
			test_view.environment.height = sizes[size][1];
			for (mono = 0; mono < 2; mono++) {
				int view;
				ui_context.monochrome = mono;
				for (view = 0; view < 4; view++) {
					int columns;
					int col;
					ui_context.ntp_view = view;
					ui_context.ntp_detail_visible = 0;
					ui_context.ntp_row_offset =
					    ui_context.ntp_col_offset = 0;
					columns = view == 0 ? 1 :
					    view == 3       ? NTP_VERSION_MAX :
							      NTP_MODE_MAX;
					for (col = 0; col < columns; col++) {
						struct live_frame frame = {0};
						ui_context.ntp_col_offset =
						    (size_t)col;
						test_render.frame = &frame;
						test_sync();
						render_live_ntp_page(
						    &test_render, stats,
						    1001000000000ULL,
						    1000000000ULL, 1);
						CHECK(ui_rows(&test_render,
							   &frame) <=
						    test_view.environment
							    .height -
							2);
						for (const char *
							 line = frame.data,
							*end;
						    (end = strchr(line,
							 '\n')) != NULL;
						    line = end + 1)
							CHECK(end - line <=
							    test_view
								.environment
								.width);
						live_frame_finish(&test_render,
						    &frame);
						test_render.frame = NULL;
						CHECK(!frame.failed &&
						    decode_frame(plain,
							sizeof(plain),
							frame.data,
							test_view.environment
							    .width) ==
							test_view.environment
								.height -
							    1);
						if (view == 0) {
							CHECK(
							    strstr(plain,
								"Protocol "
								"overview") !=
								NULL &&
							    strstr(plain,
								"CAPTURE "
								"callbacks ") !=
								NULL);
							CHECK(strstr(plain,
								   "STRUCTURAL "
								   "valid ") !=
								NULL &&
							    strstr(plain,
								"PACKETS "
								"counted ") !=
								NULL);
							CHECK(strstr(plain,
								   "VERSION") !=
							    NULL);
							if (size >= 3) {
								CHECK(
								    strstr(
									plain,
									"MOD"
									"E") !=
									NULL &&
								    strstr(
									plain,
									"STRATU"
									"M") !=
									NULL);
							}
						} else {
							int row;
							CHECK(
							    strstr(plain,
								"DATA only") !=
								NULL &&
							    strstr(plain,
								"[/] "
								"columns") !=
								NULL);
							row =
							    view == 1 ? 4 : 16;
							ui_format_count(
							    expected,
							    sizeof(expected),
							    protocol_matrix_value(
								&test_render,
								stats, row,
								col));
							CHECK(strstr(plain,
								   expected) !=
							    NULL);
							if (view >= 2)
								CHECK(
								    strstr(
									plain,
									"s1"
									"6") !=
								    NULL);
						}
						free(frame.data);
					}
				}
				{
					struct live_frame frame = {0};
					ui_context.ntp_view = 0;
					ui_context.ntp_detail_visible = 1;
					ui_context.ntp_row_offset = SIZE_MAX;
					test_render.frame = &frame;
					test_sync();
					render_live_ntp_page(&test_render,
					    stats, 1001000000000ULL,
					    1000000000ULL, 1);
					CHECK(ui_rows(&test_render, &frame) <=
					    test_view.environment.height - 2);
					live_frame_finish(&test_render, &frame);
					test_render.frame = NULL;
					CHECK(
					    decode_frame(plain, sizeof(plain),
						frame.data,
						test_view.environment.width) ==
					    test_view.environment.height - 1);
					CHECK(strstr(plain, "No network") !=
						NULL &&
					    strstr(plain, "arrows scroll") !=
						NULL);
					free(frame.data);
				}
			}
		}
		/*
		 * Validate the meaning of each field without relying on clipped
		 * text.
		 */
		struct protocol_table tables[3] = {{0}};
		uint64_t data[NTP_VERSION_MAX] = {0}, modes = 0, strata = 0;
		for (v = 1; v < NTP_VERSION_MAX; v++)
			for (m = 1; m <= 5; m++)
				data[v] += stats->cross.version_mode[v][m];
		for (m = 1; m < NTP_MODE_MAX; m++)
			modes += stats->header_modes[m];
		for (s = 0; s < 17; s++)
			strata += stats->data_strata[s];
		protocol_tables(&test_render, stats, data, modes, strata,
		    tables);
		CHECK(strcmp(tables[1].cells[0][0], "m3 client") == 0 &&
		    strcmp(tables[1].cells[1][0], "m4 server") == 0);
		CHECK(strcmp(tables[1].cells[7][0], "m0 reserved") == 0);
		CHECK(
		    strstr(tables[2].cells[0][0], "unspecified/KoD") != NULL &&
		    strstr(tables[2].cells[16][0], "unsynchronised") != NULL);
		if (state == 0)
			CHECK(strcmp(tables[0].cells[0][5], "N/A") == 0 &&
			    strcmp(tables[2].cells[0][2], "N/A") == 0);
		for (v = 0; v < NTP_VERSION_MAX; v++)
			CHECK(stats->cross.version_mode[v][0] == 0 &&
			    stats->cross.version_mode[v][6] == 0 &&
			    stats->cross.version_mode[v][7] == 0);
		CHECK(memcmp(&snapshot, &before, sizeof(snapshot)) == 0);
		CHECK(memcmp(sources, sources_before, sizeof(sources)) == 0 &&
		    memcmp(asns, asns_before, sizeof(asns)) == 0);
		CHECK(memcmp(snapshot.countries, countries_before,
			   sizeof(countries_before)) == 0);
		CHECK(memcmp(&capture_schedule, &schedule_before,
			   sizeof(schedule_before)) == 0);
	}
	{
		struct live_frame frame = {0};
		test_render.frame = &frame;
		test_sync();
		ui_context.ntp_view = 0;
		ui_context.ntp_detail_visible = 0;
		render_live_ntp_page(&test_render, NULL, 0, 0, 1);
		live_frame_finish(&test_render, &frame);
		test_render.frame = NULL;
		CHECK(strstr(frame.data,
			   "N/A: immutable protocol snapshot unavailable") !=
		    NULL);
		free(frame.data);
	}
	{
		struct phase4_stats control_only = {0};
		struct protocol_table tables[3] = {{0}};
		uint64_t data[NTP_VERSION_MAX] = {0};
		control_only.control = 20;
		control_only.private = 30;
		control_only.header_versions[1] = 50;
		control_only.header_modes[6] = 20;
		control_only.header_modes[7] = 30;
		protocol_tables(&test_render, &control_only, data, 50, 0,
		    tables);
		CHECK(strcmp(tables[0].cells[0][1], "50") == 0 &&
		    strcmp(tables[0].cells[0][2], "0") == 0);
		CHECK(strcmp(tables[0].cells[0][4], "0") == 0 &&
		    strcmp(tables[0].cells[0][5], "N/A") == 0);
		CHECK(strcmp(tables[0].cells[0][6], "N/A") == 0);
		CHECK(strcmp(tables[1].cells[5][0], "m6 control") == 0 &&
		    strcmp(tables[1].cells[5][2], "40.0%") == 0);
		CHECK(strcmp(tables[1].cells[6][0], "m7 private") == 0 &&
		    strcmp(tables[1].cells[6][2], "60.0%") == 0);
		control_only.header_modes[3] = control_only.data_strata[0] =
		    data[1] = 1;
		control_only.data = 1000000000;
		protocol_tables(&test_render, &control_only, data, 1000000000,
		    1000000000, tables);
		CHECK(strcmp(tables[0].cells[0][6], "<0.01%") == 0);
		CHECK(strcmp(tables[1].cells[0][2], "<0.01%") == 0 &&
		    strcmp(tables[2].cells[0][2], "<0.01%") == 0);
	}
	ui_context.ntp_view = 0;
	ui_context.ntp_detail_visible = 0;
	ui_context.ntp_row_offset = ui_context.ntp_col_offset = 0;
	ui_context_key(&ui_context, ']');
	CHECK(
	    ui_context.ntp_row_offset == 1 && ui_context.ntp_col_offset == 0);
	ui_context_key(&ui_context, 'v');
	CHECK(ui_context.ntp_view == 1 && !ui_context.ntp_row_offset);
	ui_context_key(&ui_context, ']');
	CHECK(ui_context.ntp_col_offset == 1 && !ui_context.ntp_row_offset);
	ui_context_key(&ui_context, 'd');
	CHECK(ui_context.ntp_detail_visible);
	ui_context_key(&ui_context, ']');
	CHECK(ui_context.ntp_row_offset == 1);
	ui_context_key(&ui_context, 'd');
	CHECK(!ui_context.ntp_detail_visible && !ui_context.ntp_row_offset);
	ui_context_key(&ui_context, 'v');
	ui_context_key(&ui_context, 'v');
	ui_context_key(&ui_context, 'v');
	CHECK(ui_context.ntp_view == 0);
	ui_context.monochrome = 0;
	ui_context.ntp_detail_visible = ui_context.ntp_view = 0;
	ui_context.ntp_row_offset = ui_context.ntp_col_offset = 0;
}

static void
test_page4(void)
{
	int state;
	static const int sizes[][2] = {{80, 24}, {100, 30}, {120, 40},
	    {160, 45}, {200, 60}, {237, 62}};
	struct ui_health_view view = {0}, before;
	struct analysis_result snapshot = {0}, snapshot_before;
	struct live_source source = {0}, source_before;
	struct live_asn asn = {0}, asn_before;
	struct capture_schedule schedule_before = capture_schedule;
	char plain[65536], time[64];
	snapshot.sources = &source;
	snapshot.asns = &asn;
	memcpy(&snapshot_before, &snapshot, sizeof(snapshot));
	memcpy(&source_before, &source, sizeof(source));
	memcpy(&asn_before, &asn, sizeof(asn));
	view.ipv6 = "enabled";
	view.filter = "udp dst 123";
	view.wait_mode = "poll+timer";
	view.dlt = 1;
	view.wait_ms = 100;
	view.uptime = 90061;
	view.bpf_recv = 123456;
	view.analysis_available = 1;
	view.analysis_age = 7;
	view.analysis_age_peak_s = 9;
	view.analysis_ms = 13.262;
	view.analysis_peak_ms = 1009.44;
	view.batch_ms = 2;
	view.duration_max_ns = 13262000;
	view.dispatches = 1;
	view.lag_ms = 0.001;
	view.lag_peak_ms = 4.000;
	view.flush_ms = 0;
	view.duration_peak = 104714;
	view.commits_ok = 1;
	view.block_bytes = 191504;
	view.node_bytes = 752;
	view.record_bytes = sizeof(struct live_source);
	view.blocks = 3;
	view.retained_sources = 1000;
	view.index_bytes = 1024;
	view.retired_bytes = 1536;
	ui_context.page = UI_PAGE_HEALTH;
	live_stdout_tty = 1;
	output_mode = OUTPUT_AUTO;
	CHECK(setenv("TERM", "xterm", 1) == 0 && unsetenv("NO_COLOR") == 0);
	for (state = 0; state < 4; state++) {
		size_t size;
		view.health = state == 0 ? "WAITING/UNKNOWN" :
		    state >= 2           ? "LOSS/FAILURE" :
					   "OK";
		view.bpf_available = state != 0;
		view.bpf_drop = state == 2 ? 400 : 0;
		if (state == 3) {
			view.retained_sources = view.index_bytes =
			    view.retired_bytes = view.blocks = UINT64_MAX;
			view.seen = view.recognized = view.accounted =
			    view.valid = view.invalid = UINT64_MAX;
			view.accounting_failed = view.source_failures =
			    view.commits_failed = UINT64_MAX;
			view.protocol_reasons[0] = UINT64_MAX;
			view.parser_reasons[3] = UINT64_MAX;
		}
		memcpy(&before, &view, sizeof(view));
		for (size = 0; size < sizeof(sizes) / sizeof(sizes[0]);
		    size++) {
			int mono;
			test_view.environment.width = sizes[size][0];
			test_view.environment.height = sizes[size][1];
			for (mono = 0; mono < 2; mono++) {
				int detail;
				ui_context.monochrome = mono;
				for (detail = 0; detail < 2; detail++) {
					struct live_frame frame = {0},
							  body = {0};
					test_render.frame = &frame;
					test_sync();
					ui_context.health_detail_visible =
					    detail;
					ui_context.health_row_offset = 0;
					live_page_begin(&test_render,
					    detail ?
						"Capture health technical" :
						"Capture health");
					test_render.frame = &body;
					health_body(&test_render, &view);
					health_window(&test_render, &frame,
					    &body);
					CHECK(ui_rows(&test_render, &frame) <=
					    test_view.environment.height - 2);
					for (const char *line = frame.data,
							*end;
					    (end = strchr(line, '\n')) != NULL;
					    line = end + 1)
						CHECK(end - line <=
						    test_view.environment
							.width);
					live_frame_finish(&test_render, &frame);
					test_render.frame = NULL;
					CHECK(!frame.failed &&
					    decode_frame(plain, sizeof(plain),
						frame.data,
						test_view.environment.width) ==
						test_view.environment.height -
						    1);
					CHECK(
					    strstr(plain, "Status ") != NULL);
					if (!detail && state != 3) {
						CHECK(
						    strstr(plain,
							"BPF drops ") != NULL &&
						    strstr(plain,
							"Database ") != NULL);
						CHECK(strstr(plain,
							   "Completion age "
							   "(wall)") != NULL);
						CHECK(strstr(plain,
							   "0ms (coarse)") !=
							NULL &&
						    strstr(plain, "13.3ms") !=
							NULL);
						CHECK(strstr(plain,
							   "1,000 addresses "
							   "kept in") != NULL);
					}
					free(frame.data);
				}
			}
		}
		CHECK(memcmp(&view, &before, sizeof(view)) == 0);
	}
	test_view.environment.width = 80;
	test_view.environment.height = 24;
	ui_context.health_detail_visible = 1;
	ui_context.health_row_offset = SIZE_MAX;
	{
		struct live_frame frame = {0}, body = {0};
		test_render.frame = &frame;
		test_sync();
		live_page_begin(&test_render, "Capture health technical");
		test_render.frame = &body;
		health_body(&test_render, &view);
		health_window(&test_render, &frame, &body);
		live_frame_finish(&test_render, &frame);
		test_render.frame = NULL;
		CHECK(
		    decode_frame(plain, sizeof(plain), frame.data, 80) == 23);
		CHECK(strstr(plain, "Unrouted rows") != NULL &&
		    strstr(plain, "arrows scroll") != NULL);
		free(frame.data);
	}
	health_coarse_ms(&test_render, time, sizeof(time), 0, 1);
	CHECK(strcmp(time, "0ms (coarse)") == 0);
	health_coarse_ms(&test_render, time, sizeof(time), 2, 1);
	CHECK(strcmp(time, "2ms") == 0);
	health_coarse_ms(&test_render, time, sizeof(time), 0, 0);
	CHECK(strcmp(time, "N/A") == 0);
	CHECK(ui_presentation_row_style(UI_PAGE_HEALTH,
		   "Capture   BPF drops 0 of 0 received | DLT 1") ==
	    UI_STYLE_HEALTHY);
	CHECK(ui_presentation_row_style(UI_PAGE_HEALTH,
		   "Capture   BPF drops 1 of 0 received | DLT 1") ==
	    UI_STYLE_FAILURE);
	CHECK(ui_presentation_row_style(UI_PAGE_HEALTH,
		   "Capture   BPF drops 10 of 9 received") == UI_STYLE_FAILURE);
	CHECK(
	    ui_presentation_row_style(UI_PAGE_HEALTH,
		"Capture   BPF drops N/A (no statistics)") == UI_STYLE_WARNING);
	CHECK(ui_presentation_row_style(UI_PAGE_HEALTH,
		   "Status    DISK LOW") == UI_STYLE_FAILURE);
	CHECK(ui_presentation_row_style(UI_PAGE_HEALTH, "Status    OK") ==
	    UI_STYLE_HEALTHY);
	CHECK(ui_presentation_row_style(UI_PAGE_HEALTH,
		   "Checks    all clear | reconciliation") == UI_STYLE_HEALTHY);
	CHECK(ui_presentation_row_style(UI_PAGE_HEALTH,
		   "Checks    1 not zero | seen gap 1") == UI_STYLE_FAILURE);
	CHECK(ui_presentation_row_style(UI_PAGE_HEALTH, "DATABASE") ==
	    UI_STYLE_HEADING);
	CHECK(ui_presentation_row_style(UI_PAGE_HEALTH,
		   "Version invalid 10") == UI_STYLE_NONE);
	CHECK(memcmp(&snapshot, &snapshot_before, sizeof(snapshot)) == 0);
	CHECK(memcmp(&source, &source_before, sizeof(source)) == 0 &&
	    memcmp(&asn, &asn_before, sizeof(asn)) == 0);
	CHECK(memcmp(&capture_schedule, &schedule_before,
		   sizeof(schedule_before)) == 0);
	ui_context.health_detail_visible = 0;
	ui_context.health_row_offset = 0;
	ui_context.monochrome = 0;
	ui_context_key(&ui_context, 'd');
	CHECK(ui_context.health_detail_visible);
	ui_context_key(&ui_context, ']');
	CHECK(ui_context.health_row_offset == ui_context.health_sections[0] &&
	    ui_context.health_row_offset > 0);
	ui_context_key(&ui_context, '[');
	CHECK(!ui_context.health_row_offset);
	ui_context_key(&ui_context, 'd');
	CHECK(
	    !ui_context.health_detail_visible && !ui_context.health_row_offset);
}

static void
test_page4_scroll_coverage(void)
{
	size_t size;
	static const int sizes[][2] = {{80, 24}, {100, 30}, {120, 40},
	    {160, 45}, {200, 60}, {237, 62}};
	struct ui_health_view view = {0}, before;
	struct capture_schedule schedule_before = capture_schedule;
	struct live_frame reference = {0};
	char plain[65536], number[64];
	view.health = "LOSS/FAILURE";
	view.ipv6 = "enabled";
	view.filter = "udp dst 123";
	view.wait_mode = "poll+timer";
	view.dlt = 1;
	view.wait_ms = 100;
	view.bpf_available = view.analysis_available = 1;
	view.bpf_recv = view.bpf_drop = UINT32_MAX;
	view.seen = view.recognized = view.retained_sources = view.blocks =
	    UINT64_MAX;
	view.accounting_failed = view.source_failures = view.commits_failed =
	    UINT64_MAX;
	view.protocol_reasons[0] = view.parser_reasons[0] = UINT64_MAX;
	view.dispatches = 1;
	view.batch_ms = view.flush_ms = 0;
	view.duration_max_ns = 13262;
	view.analysis_ms = 1009.44;
	view.analysis_age = 7;
	memcpy(&before, &view, sizeof(before));
	ui_context.page = UI_PAGE_HEALTH;
	live_stdout_tty = 1;
	output_mode = OUTPUT_AUTO;
	ui_context.health_detail_visible = 1;
	for (size = 0; size < sizeof(sizes) / sizeof(sizes[0]); size++) {
		size_t h;
		test_view.environment.width = sizes[size][0];
		test_view.environment.height = sizes[size][1];
		memset(&reference, 0, sizeof(reference));
		test_render.frame = &reference;
		test_sync();
		health_body(&test_render, &view);
		test_render.frame = NULL;
		/*
		 * Every diagnostic category is still in the body, one section
		 * each.
		 */
		static const char *const headings[] = {"PACKETS", "CHECKS",
		    "PERFORMANCE", "DATABASE", "CAPTURE", "MEMORY",
		    "VALIDATION REASONS", "PARSER STAGES", "LOOKUPS"};
		for (h = 0; h < sizeof(headings) / sizeof(headings[0]); h++)
			CHECK(strstr(reference.data, headings[h]) != NULL);
		CHECK(strstr(reference.data, "Status ") != NULL &&
		    strstr(reference.data, "Snapshot network") != NULL);
		/*
		 * Meaning columns drop before numbers do when a column is
		 * narrow.
		 */
		CHECK(strstr(reference.data, "IPv4 non-UDP") != NULL &&
		    strstr(reference.data, "Unrouted rows") != NULL);
		/*
		 * One drop count, the run's: "Drops since start" was reset by
		 * every verbose periodic report.
		 */
		CHECK_STR(reference.data, "BPF drops");
		CHECK(strstr(reference.data, "Drops since start") == NULL);
		ui_format_count(number, sizeof(number), UINT32_MAX);
		CHECK(strstr(reference.data, number) != NULL);
		for (char *line = reference.data, *end;
		    (end = strchr(line, '\n')) != NULL; line = end + 1) {
			size_t offset;
			char *p;
			CHECK(end - line <= test_view.environment.width);
			/*
			 * Put each body row at the viewport start. The last
			 * page clamps; the sought row must still be present,
			 * including its exact numbers.
			 */
			offset = 0;
			for (p = reference.data; p < line; p++)
				if (*p == '\n')
					offset++;
			struct live_frame frame = {0}, body = {0};
			test_render.frame = &frame;
			test_sync();
			live_page_begin(&test_render,
			    "Capture health technical");
			live_frame_append(&test_render, &body, reference.data,
			    reference.length);
			ui_context.health_row_offset = offset;
			health_window(&test_render, &frame, &body);
			live_frame_finish(&test_render, &frame);
			test_render.frame = NULL;
			CHECK(!frame.failed &&
			    decode_frame(plain, sizeof(plain), frame.data,
				test_view.environment.width) ==
				test_view.environment.height - 1);
			char saved = *end;
			*end = '\0';
			CHECK(strstr(plain, line) != NULL);
			*end = saved;
			free(frame.data);
		}
		free(reference.data);
	}
	CHECK(memcmp(&view, &before, sizeof(view)) == 0);
	CHECK(memcmp(&capture_schedule, &schedule_before,
		   sizeof(schedule_before)) == 0);
	ui_context.health_detail_visible = 0;
	ui_context.health_row_offset = 0;
	ui_context.monochrome = 0;
}

static uint64_t
ui_test_grouped_integer(const char *text)
{
	const char *p;
	uint64_t result = 0;
	for (p = text; *p != '\0'; p++) {
		unsigned int digit;
		if (*p == ',')
			continue;
		CHECK(*p >= '0' && *p <= '9');
		digit = (unsigned int)(*p - '0');
		CHECK(result <= (UINT64_MAX - digit) / 10);
		result = result * 10 + digit;
	}
	return result;
}

static void
test_narrow_review_regressions(void)
{
	size_t size;
	int col;
	int v;
	int view;
	int mode;
	static const int sizes[][2] = {{40, 24}, {80, 20}, {80, 24}, {100, 30},
	    {120, 40}, {160, 45}, {200, 60}};
	struct analysis_result snapshot = {0}, before;
	struct live_source sources[2] = {{0}}, sources_before[2];
	struct live_asn asns[2] = {{0}}, asns_before[2];
	/* The context's own cache, put back after borrowing asns as it. */
	struct live_asn *cache = ui_context.sort_cache;
	size_t cache_count = ui_context.sort_cache_count;
	struct capture_schedule schedule_before = capture_schedule;
	struct phase4_stats protocol = {0}, protocol_before;
	uint64_t diagnostics[10] = {0};
	char plain[65536], expected[1024], recovered[1024], body_rows[64][256];
	snapshot.start_ns = 1000000000ULL;
	snapshot.asof_ns = 1001000000000ULL;
	snapshot.sources = sources;
	snapshot.source_count = snapshot.source_total = 2;
	snapshot.asns = asns;
	snapshot.asn_count = snapshot.asn_total = 2;
	snapshot.requests = 1;
	diagnostics[3] = 2;
	static char hostile_org[ASN_ORG_LEN];
	sources[0].family = sources[1].family = AF_INET6;
	memset(&sources[0].addr6, 0xff, sizeof(sources[0].addr6));
	CHECK(inet_pton(AF_INET6, "2001:db8::1", &sources[1].addr6) == 1);
	memset(hostile_org, 0xff, sizeof(hostile_org) - 1);
	hostile_org[sizeof(hostile_org) - 2] = 'Z';
	sources[0].asn_org = hostile_org;
	sources[0].packets = 1;
	strlcpy(sources[0].country, "US", sizeof(sources[0].country));
	asns[0].asn = 64500;
	asns[1].asn = UINT32_MAX;
	for (v = 1; v < NTP_VERSION_MAX; v++) {
		asns[0].versions.packets[v] = UINT64_MAX;
		asns[0].versions.sources[v] = v == 1 ? 1 : UINT64_MAX;
		asns[0].day[v] = UINT64_MAX;
	}
	memcpy(&before, &snapshot, sizeof(before));
	memcpy(sources_before, sources, sizeof(sources));
	memcpy(asns_before, asns, sizeof(asns));
	CHECK(ui_format_original(expected, sizeof(expected),
		   sources[0].asn_org) == 505);
	live_stdout_tty = 1;
	output_mode = OUTPUT_AUTO;
	CHECK(setenv("TERM", "xterm", 1) == 0 && unsetenv("NO_COLOR") == 0);
	for (size = 0; size < sizeof(sizes) / sizeof(sizes[0]); size++) {
		int mono;
		test_view.environment.width = sizes[size][0];
		test_view.environment.height = sizes[size][1];
		for (mono = 0; mono < 2; mono++) {
			size_t requested;
			size_t row;
			size_t p;
			ui_context.monochrome = mono;
			ui_context.page = UI_PAGE_SOURCES;
			ui_context.source_detail_visible = 1;
			ui_context.source_detail_offset =
			    ui_context.source_detail_scroll = 0;
			memset(body_rows, 0, sizeof(body_rows));
			size_t count = 0, last_start = 0;
			for (requested = 0; requested < 64; requested++) {
				char *line;
				int header;
				struct live_frame frame = {0};
				test_render.frame = &frame;
				test_sync();
				ui_context.source_detail_scroll = requested;
				test_sources(&test_render, &snapshot, sources,
				    2, 1, diagnostics);
				CHECK(ui_rows(&test_render, &frame) <=
				    test_view.environment.height - 2);
				last_start = ui_context.source_detail_scroll;
				live_frame_finish(&test_render, &frame);
				test_render.frame = NULL;
				CHECK(!frame.failed &&
				    decode_frame(plain, sizeof(plain),
					frame.data,
					test_view.environment.width) ==
					test_view.environment.height - 1);
				CHECK(ui_context.source_detail_offset == 0);
				line = plain;
				for (header = 0; header < 3; header++)
					line = strchr(line, '\n') + 1;
				size_t slot = last_start;
				while (strncmp(line, "Rows ", 5) != 0) {
					char *end = strchr(line, '\n');
					CHECK(end != NULL && slot < 64);
					*end = '\0';
					if (body_rows[slot][0] != '\0')
						CHECK(strcmp(body_rows[slot],
							   line) == 0);
					else
						strlcpy(body_rows[slot], line,
						    sizeof(body_rows[slot]));
					if (++slot > count)
						count = slot;
					line = end + 1;
				}
				free(frame.data);
				if (requested > last_start)
					break;
			}
			recovered[0] = '\0';
			int organization = 0;
			for (row = 0; row < count; row++) {
				if (strcmp(body_rows[row],
					"Organisation (escaped original):") ==
				    0)
					organization = 1;
				else if (organization &&
				    strncmp(body_rows[row], "  ", 2) == 0)
					strlcat(recovered, body_rows[row] + 2,
					    sizeof(recovered));
			}
			CHECK(strcmp(recovered, expected) == 0 &&
			    strstr(recovered, "\\xFF\\xFFZ") != NULL);
			char original[128];
			size_t used = 0;
			for (p = 0; recovered[p] != '\0';) {
				if (recovered[p] == '\\') {
					CHECK(memcmp(recovered + p, "\\xFF",
						   4) == 0);
					original[used++] = (char)0xff;
					p += 4;
				} else
					original[used++] = recovered[p++];
			}
			original[used] = '\0';
			CHECK(used == 127 &&
			    memcmp(original, sources[0].asn_org,
				sizeof(original)) == 0);
			recovered[0] = '\0';
			int address = 0;
			for (row = 0; row < count; row++) {
				if (strcmp(body_rows[row],
					"Address (escaped original):") == 0)
					address = 1;
				else if (address &&
				    strncmp(body_rows[row], "  ", 2) == 0)
					strlcat(recovered, body_rows[row] + 2,
					    sizeof(recovered));
				else if (address)
					break;
			}
			CHECK(strcmp(recovered,
				   "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff") ==
			    0);
			ui_context_key(&ui_context, '}');
			CHECK(ui_context.source_detail_offset == 0);
			ui_context_key(&ui_context, ']');
			CHECK(ui_context.source_detail_offset == 1 &&
			    ui_context.source_detail_scroll == 0);
		}
	}
	for (view = 1; view <= 3; view++) {
		memset(&protocol, 0, sizeof(protocol));
		ui_context.ntp_view = view;
		int rows = view == 1 ? NTP_VERSION_MAX : 17,
		    columns = view == 3 ? NTP_VERSION_MAX : NTP_MODE_MAX;
		for (int row = 0; row < rows; row++)
			for (col = 0; col < columns; col++) {
				uint64_t value = col % 2 == 0 ?
				    UINT64_MAX - (uint64_t)(row * 10 + col) :
				    (uint64_t)(100000000 + row * 10 + col);
				if (view == 1)
					protocol.cross.version_mode[row][col] =
					    value;
				else if (view == 2)
					protocol.cross.stratum_mode[row][col] =
					    value;
				else
					protocol.cross
					    .stratum_version[row][col] = value;
			}
		if (view == 2)
			protocol.cross.stratum_mode[16][3] = 123456789;
		memcpy(&protocol_before, &protocol, sizeof(protocol));
		for (size = 0; size < sizeof(sizes) / sizeof(sizes[0]);
		    size++) {
			int start;
			test_view.environment.width = sizes[size][0];
			test_view.environment.height = sizes[size][1];
			unsigned char seen[17][8] = {{0}};
			ui_context.page = UI_PAGE_PROTOCOL;
			ui_context.ntp_detail_visible = 0;
			for (col = 0; col < columns; col++)
				for (start = 0; start < rows; start++) {
					int header;
					struct live_frame frame = {0};
					ui_context.ntp_row_offset =
					    (size_t)start;
					ui_context.ntp_col_offset = (size_t)col;
					test_render.frame = &frame;
					test_sync();
					render_live_ntp_page(&test_render,
					    &protocol, snapshot.asof_ns,
					    snapshot.start_ns, 1);
					CHECK(ui_rows(&test_render, &frame) <=
					    test_view.environment.height - 2);
					live_frame_finish(&test_render, &frame);
					test_render.frame = NULL;
					CHECK(
					    decode_frame(plain, sizeof(plain),
						frame.data,
						test_view.environment.width) ==
					    test_view.environment.height - 1);
					int labels[8], nlabels = 0;
					char *line = plain, *end;
					for (header = 0; header < 4; header++)
						line = strchr(line, '\n') + 1;
					end = strchr(line, '\n');
					*end = '\0';
					char *save,
					    *token = strtok_r(line, " ", &save);
					CHECK(token != NULL);
					while ((token = strtok_r(NULL, " ",
						    &save)) != NULL) {
						CHECK(nlabels < 8);
						labels[nlabels++] =
						    atoi(token + 1);
					}
					for (line = end + 1;
					    (end = strchr(line, '\n')) != NULL;
					    line = end + 1) {
						int row;
						int slot;
						if (!((line[0] == 's' ||
							  line[0] == 'v') &&
							line[1] >= '0' &&
							line[1] <= '9'))
							continue;
						*end = '\0';
						token =
						    strtok_r(line, " ", &save);
						row = atoi(token + 1);
						CHECK(row < rows);
						for (slot = 0; slot < nlabels;
						    slot++) {
							token = strtok_r(NULL,
							    " ", &save);
							CHECK(token != NULL);
							CHECK(
							    ui_test_grouped_integer(
								token) ==
							    protocol_matrix_value(
								&test_render,
								&protocol, row,
								labels[slot]));
							seen[row]
							    [labels[slot]] = 1;
						}
					}
					free(frame.data);
				}
			for (int row = 0; row < rows; row++)
				for (col = 0; col < columns; col++)
					CHECK(seen[row][col]);
			ui_context.ntp_col_offset = 3;
			ui_context.ntp_row_offset = 0;
			ui_context_key(&ui_context, '}');
			CHECK(ui_context.ntp_row_offset == 1 &&
			    ui_context.ntp_col_offset == 3);
			ui_context_key(&ui_context, ']');
			CHECK(ui_context.ntp_col_offset == 4 &&
			    ui_context.ntp_row_offset == 1);
		}
		CHECK(
		    memcmp(&protocol, &protocol_before, sizeof(protocol)) == 0);
	}
	/*
	 * At 40 columns the per-version detail folds into pairs and keeps
	 * complete values, including UINT64_MAX, on both pages.
	 */
	test_view.environment.width = 40;
	test_view.environment.height = 24;
	for (mode = 0; mode < 2; mode++) {
		size_t start;
		int found = 0, ratio = 0;
		struct row detail_row = {.country = "US",
		    .count = UINT64_MAX,
		    .versions = asns[0].versions,
		    .day = {0, UINT64_MAX, UINT64_MAX, UINT64_MAX,
			UINT64_MAX}};
		ui_context.page = mode ? UI_PAGE_NETWORKS : UI_PAGE_COUNTRY;
		ui_context.asn_view = ui_context.country_view = 0;
		ui_context.asn_detail_visible = mode;
		ui_context.traffic_detail_view = !mode;
		ui_context.traffic_detail_offset = 0;
		ui_context.sort_cache = asns;
		ui_context.sort_cache_count = 2;
		ui_context.asn_row_offset = 0;
		for (start = 0; start < 40; start++) {
			struct live_frame frame = {0};
			test_render.frame = &frame;
			test_sync();
			ui_context.asn_detail_scroll =
			    ui_context.traffic_detail_scroll = start;
			if (mode)
				test_networks(&test_render, &snapshot,
				    UINT64_MAX, 0, 0);
			else
				test_country(&test_render, &snapshot,
				    &detail_row, 1, UINT64_MAX, diagnostics);
			live_frame_finish(&test_render, &frame);
			test_render.frame = NULL;
			CHECK(decode_frame(plain, sizeof(plain), frame.data,
				   40) == 23);
			found |=
			    strstr(plain, "18,446,744,073,709,551,615") != NULL;
			ratio |= strstr(plain, "Pkts/addr 1.00") != NULL;
			CHECK(ui_context.asn_row_offset == 0);
			free(frame.data);
		}
		CHECK(found && ratio);
	}
	ui_context.asn_detail_visible = ui_context.traffic_detail_view = 0;
	ui_context.asn_detail_scroll = ui_context.traffic_detail_scroll = 0;
	ui_context.sort_cache = cache;
	ui_context.sort_cache_count = cache_count;
	CHECK(ui_presentation_row_style(UI_PAGE_HEALTH,
		   "Capture   BPF drops 0 of 1 received") == UI_STYLE_HEALTHY);
	CHECK(ui_presentation_row_style(UI_PAGE_HEALTH,
		   "Capture   BPF drops 0 of 1 received | DLT 1") ==
	    UI_STYLE_HEALTHY);
	CHECK(ui_presentation_row_style(UI_PAGE_HEALTH,
		   "Capture   BPF drops 01 of 1 received") == UI_STYLE_FAILURE);
	CHECK(ui_presentation_row_style(UI_PAGE_HEALTH,
		   "Capture   BPF drops 1 of 1 received") == UI_STYLE_FAILURE);
	CHECK(
	    ui_presentation_row_style(UI_PAGE_HEALTH,
		"Capture   BPF drops N/A (no statistics)") == UI_STYLE_WARNING);
	/*
	 * Country version fixture above is the only deliberate test-input
	 * change.
	 */
	snapshot.country_stats[0].versions = before.country_stats[0].versions;
	memcpy(snapshot.countries, before.countries,
	    sizeof(snapshot.countries));
	CHECK(memcmp(&snapshot, &before, sizeof(snapshot)) == 0);
	CHECK(memcmp(sources, sources_before, sizeof(sources)) == 0 &&
	    memcmp(asns, asns_before, sizeof(asns)) == 0);
	CHECK(memcmp(&capture_schedule, &schedule_before,
		   sizeof(schedule_before)) == 0);
	ui_context.traffic_detail_view = ui_context.country_view =
	    ui_context.asn_view = ui_context.ntp_view = 0;
	ui_context.traffic_detail_offset = ui_context.traffic_detail_scroll =
	    ui_context.asn_row_offset = ui_context.asn_detail_scroll =
		ui_context.ntp_row_offset = ui_context.ntp_col_offset = 0;
}

/* The row under the page header, past a note that columns were left out. */
static const char *
table_first_row(const char *plain)
{
	const char *line = plain, *found;
	int i;

	for (i = 0; i < 3; i++)
		line = strchr(line, '\n') + 1;
	found = strstr(line, "omitted");
	if (found != NULL && found < strchr(line, '\n'))
		line = strchr(line, '\n') + 1;
	while (*line == ' ')
		line++;
	return line;
}

static void
table_page_render(struct traffic_fixture *f, int page, char *plain, size_t size)
{
	struct live_frame frame = {0};
	uint64_t total = f->snapshot.requests, networks;

	test_render.frame = &frame;
	test_sync();
	/* Networks follows asn_view itself; Country's views are drawn here. */
	if (page == UI_PAGE_COUNTRY && ui_context.country_view == 1)
		render_country_versions(&test_render, f->countries, 3, 1);
	else if (page == UI_PAGE_COUNTRY && ui_context.country_view == 2)
		render_country_alternate(&test_render, &f->snapshot);
	else if (page == UI_PAGE_COUNTRY)
		test_country(&test_render, &f->snapshot, f->countries, 3, total,
		    f->diagnostics);
	else if (page == UI_PAGE_NETWORKS) {
		ui_context_prepare_networks(&ui_context, &f->snapshot,
		    &networks);
		test_networks(&test_render, &f->snapshot, total, 0, 0);
	} else
		test_sources(&test_render, &f->snapshot, f->sources, 3, total,
		    f->diagnostics);
	check_frame(&frame, plain, size);
	free(frame.data);
}

/*
 * Each table comes straight after the header, and its marker is all that
 * shows the sort: on every column s and r reach, and when reversed. The
 * same for the NTP versions and validation views (v), where the packet
 * ranking is marked on Rank (until 3.93.0 they had lines above the table).
 */
static void
test_tables_come_first(void)
{
	/* Page and view: Country and Networks have three each. */
	static const int pages[][2] = {{UI_PAGE_COUNTRY, 0},
	    {UI_PAGE_COUNTRY, 1}, {UI_PAGE_COUNTRY, 2}, {UI_PAGE_NETWORKS, 0},
	    {UI_PAGE_NETWORKS, 1}, {UI_PAGE_NETWORKS, 2}, {UI_PAGE_SOURCES, 0}};
	static const int sizes[][2] = {{80, 24}, {237, 62}};
	static struct traffic_fixture f;
	static char plain[65536];
	size_t page, size;
	const size_t npages = sizeof(pages) / sizeof(pages[0]);

	traffic_fixture_init(&f);
	traffic_fixture_state(&f, 1);
	for (size = 0; size < sizeof(sizes) / sizeof(sizes[0]); size++)
		for (page = 0; page < npages; page++) {
			int saved[UI_TABLES], reverse[UI_TABLES], step;
			int ranking = 0;

			memcpy(saved, ui_context.sort_column, sizeof(saved));
			memcpy(reverse, ui_context.sort_reverse,
			    sizeof(reverse));
			test_view.environment.width = sizes[size][0];
			test_view.environment.height = sizes[size][1];
			ui_context.page = pages[page][0];
			ui_context.country_view = ui_context.asn_view =
			    pages[page][1];
			for (step = 0; step < 28; step++) {
				const char *row, *c;
				int marks = 0;

				table_page_render(&f, pages[page][0], plain,
				    sizeof(plain));
				row = table_first_row(plain);
				/*
				 * Only a table's header has the mark; narrow
				 * Sources gives up Rank, so it is not a name.
				 */
				for (c = row; *c != '\n'; c++)
					marks += *c == '*' || *c == '^';
				CHECK(marks == 1);
				CHECK(strncmp(row, "Rank", 4) == 0 ||
				    pages[page][0] == UI_PAGE_SOURCES);
				ranking += strncmp(row, "Rank*", 5) == 0 ||
				    strncmp(row, "Rank^", 5) == 0;
				CHECK(strstr(plain, "Sorted by") == NULL &&
				    strstr(plain, "Not attributed") == NULL &&
				    strstr(plain, "UDP 123 packets") == NULL &&
				    strstr(plain, "Old ver% =") == NULL);
				ui_context_key(&ui_context,
				    step % 2 == 0 ? 'r' : 's');
			}
			/* s reaches a versions table's ranking, only there. */
			CHECK((ranking != 0) == (pages[page][1] == 1));
			memcpy(ui_context.sort_column, saved, sizeof(saved));
			memcpy(ui_context.sort_reverse, reverse,
			    sizeof(reverse));
		}
	test_view.environment.width = 80;
	test_view.environment.height = 24;
	ui_context.page = UI_PAGE_COUNTRY;
	ui_context.country_view = ui_context.asn_view = 0;
}

/*
 * Help's rows, as drawn: every style is a whole heading in bold, whatever the
 * text, at any width, and without colour there is none at all.
 */
static int
help_rows_checked(const char *data, int colour)
{
	const char *line = data, *end, *p;
	int i, headings = 0;

	for (i = 0; i < 3; i++)
		line = strchr(line, '\n') + 1;
	for (; (end = strchr(line, '\n')) != NULL; line = end + 1) {
		if (strncmp(line, "-- ", 3) == 0)
			break;
		if (memchr(line, '\033', (size_t)(end - line)) == NULL)
			continue;
		CHECK(colour && strncmp(line, "\033[1m", 4) == 0 &&
		    strncmp(end - 4, "\033[0m", 4) == 0);
		for (p = line + 4; p < end - 4; p++)
			CHECK(*p != '\033' && !(*p >= 'a' && *p <= 'z'));
		headings++;
	}
	return headings;
}

static void
test_help_styling(void)
{
	static const int widths[] = {40, 60, 80, 120, 237};
	size_t w;
	int page, colour;

	CHECK(setenv("TERM", "xterm", 1) == 0 && unsetenv("NO_COLOR") == 0);
	output_mode = OUTPUT_AUTO;
	live_stdout_tty = 1;
	ui_context.help_visible = 1;
	test_view.environment.height = 24;
	for (colour = 0; colour < 2; colour++)
		for (page = 1; page <= UI_PAGE_COUNT; page++)
			for (w = 0; w < 5; w++) {
				size_t scroll, last = SIZE_MAX;
				int headings = 0;

				ui_context.monochrome = !colour;
				ui_context.page = page;
				test_view.environment.width = widths[w];
				for (scroll = 0;; scroll += 8) {
					struct live_frame frame = {0};

					ui_context.help_scroll = scroll;
					test_render.frame = &frame;
					test_sync();
					live_help_page(&test_render);
					live_frame_finish(&test_render, &frame);
					test_render.frame = NULL;
					CHECK(!frame.failed);
					headings += help_rows_checked(
					    frame.data, colour);
					free(frame.data);
					if (ui_context.help_scroll == last)
						break;
					last = ui_context.help_scroll;
				}
				CHECK(colour ? headings >= 11 : headings == 0);
			}
	ui_context.help_visible = ui_context.monochrome = 0;
	ui_context.help_scroll = 0;
	ui_context.page = UI_PAGE_COUNTRY;
	test_view.environment.width = 80;
}

/* Where WORD is in the row up to END, or NULL. */
static const char *
row_word(const char *row, const char *end, const char *word)
{
	const char *p = strstr(row, word);

	return p != NULL && p < end ? p : NULL;
}

/*
 * Pages 2 and 3 start alike: Rank, CC, Country, ASN, then the name, with n
 * on and off; on page 3 Address comes after the name, before Packets. Until
 * 3.91.0 page 3 had Address, Network, ASN.
 */
static void
test_identity_columns(void)
{
	static const int pages[] = {UI_PAGE_NETWORKS, UI_PAGE_SOURCES};
	static struct traffic_fixture f;
	static char plain[65536];
	size_t page;
	int names;

	traffic_fixture_init(&f);
	traffic_fixture_state(&f, 1);
	test_view.environment.width = 237;
	test_view.environment.height = 62;
	for (names = 0; names < 2; names++)
		for (page = 0; page < 2; page++) {
			const char *row, *end, *cc, *country, *asn, *name;
			const char *next;

			ui_context.page = pages[page];
			ui_context.aliases_enabled = names;
			table_page_render(&f, pages[page], plain,
			    sizeof(plain));
			row = table_first_row(plain);
			end = strchr(row, '\n');
			CHECK(strncmp(row, "Rank ", 5) == 0);
			cc = row_word(row, end, " CC ");
			country = row_word(row, end, " Country ");
			asn = row_word(row, end, " ASN ");
			name = row_word(row, end,
			    names ? " Network " : " Registry name ");
			next = row_word(row, end,
			    pages[page] == UI_PAGE_SOURCES ? " Address " :
							     " Addresses ");
			CHECK(cc != NULL && country != NULL && asn != NULL &&
			    name != NULL && next != NULL);
			CHECK(cc < country && country < asn && asn < name &&
			    name < next);
			/* ASN straight after Country, nothing between. */
			for (country += strlen(" Country"); country < asn;
			    country++)
				CHECK(*country == ' ');
		}
	ui_context.aliases_enabled = 1;
	ui_context.page = UI_PAGE_COUNTRY;
	test_view.environment.width = 80;
	test_view.environment.height = 24;
}

/* What the pages still say above a table: only when it applies. */
static void
test_table_notes(void)
{
	static struct traffic_fixture f;
	static char plain[65536];
	struct live_frame frame = {0};
	uint64_t networks;

	traffic_fixture_init(&f);
	traffic_fixture_state(&f, 1);
	test_view.environment.width = 120;
	test_view.environment.height = 40;
	ui_context.page = UI_PAGE_COUNTRY;
	table_page_render(&f, UI_PAGE_COUNTRY, plain, sizeof(plain));
	CHECK(strstr(plain, "N/A: address tracking incomplete") == NULL);
	ui_context.page = UI_PAGE_SOURCES;
	table_page_render(&f, UI_PAGE_SOURCES, plain, sizeof(plain));
	CHECK(strstr(plain, "N/A: address tracking incomplete") == NULL);
	f.diagnostics[4] = 1;
	ui_context.page = UI_PAGE_COUNTRY;
	table_page_render(&f, UI_PAGE_COUNTRY, plain, sizeof(plain));
	CHECK(strstr(plain, "N/A: address tracking incomplete; Reqs/addr "
			     "unavailable") != NULL);
	ui_context.page = UI_PAGE_SOURCES;
	table_page_render(&f, UI_PAGE_SOURCES, plain, sizeof(plain));
	CHECK_STR(plain, "address tracking incomplete; rows ");
	f.diagnostics[4] = 0;
	ui_context.page = UI_PAGE_NETWORKS;
	ui_context.aliases_enabled = 0;
	ui_context_prepare_networks(&ui_context, &f.snapshot, &networks);
	test_render.frame = &frame;
	test_sync();
	test_networks(&test_render, &f.snapshot, f.snapshot.requests, 0, 1);
	check_frame(&frame, plain, sizeof(plain));
	free(frame.data);
	CHECK(strstr(plain, "n: tidied names off") == NULL &&
	    strstr(plain, "Registry name") != NULL &&
	    strstr(plain, "Network tracking ran out of memory") != NULL);
	ui_context.aliases_enabled = 1;
	test_view.environment.width = 80;
	test_view.environment.height = 24;
	ui_context.page = UI_PAGE_COUNTRY;
}

/* Exact, different counts in every cross cell; each table's totals agree. */
static void
all_tables_stats(struct phase4_stats *stats)
{
	int m, s, v;

	memset(stats, 0, sizeof(*stats));
	for (v = 1; v < NTP_VERSION_MAX; v++)
		for (m = 1; m <= 5; m++) {
			stats->cross.version_mode[v][m] =
			    (uint64_t)(1000000 + 1000 * v + m);
			stats->data += stats->cross.version_mode[v][m];
		}
	for (s = 0; s < 17; s++) {
		for (m = 1; m <= 5; m++) {
			stats->cross.stratum_mode[s][m] =
			    (uint64_t)(2000000 + 1000 * s + m);
			stats->data_strata[s] +=
			    stats->cross.stratum_mode[s][m];
		}
		for (v = 1; v < NTP_VERSION_MAX; v++)
			stats->cross.stratum_version[s][v] =
			    (uint64_t)(3000000 + 1000 * s + v);
	}
}

static void
all_tables_render(const struct phase4_stats *stats, int width, int height,
    int complete, char *plain, size_t size)
{
	struct live_frame frame = {0};

	test_view.environment.width = width;
	test_view.environment.height = height;
	test_render.frame = &frame;
	test_sync();
	render_live_ntp_page(&test_render, stats, 0, 0, complete);
	check_frame(&frame, plain, size);
	free(frame.data);
}

/* The Nth " | " panel of LINE, its fields split in FIELDS. */
static int
all_tables_panel(const char *line, int panel, char fields[8][32])
{
	char copy[1024], *p = copy, *end, *token, *save;
	int n = 0;

	strlcpy(copy, line, sizeof(copy));
	copy[strcspn(copy, "\n")] = '\0';
	while (panel-- > 0) {
		CHECK((p = strstr(p, " | ")) != NULL);
		p += 3;
	}
	if ((end = strstr(p, " | ")) != NULL)
		*end = '\0';
	for (token = strtok_r(p, " ", &save); token != NULL && n < 8;
	    token = strtok_r(NULL, " ", &save))
		strlcpy(fields[n++], token, sizeof(fields[0]));
	return n;
}

static const char *
all_tables_row(const char *plain, const char *start)
{
	const char *p = plain;

	for (; p != NULL && *p != '\0'; p = strchr(p, '\n'), p = p ? p + 1 : p)
		if (strncmp(p, start, strlen(start)) == 0)
			return p;
	CHECK(0);
	return NULL;
}

/* One cell of a row, parsed from the screen, against the snapshot. */
static void
all_tables_check_row(const char *line, int panel, const char *label,
    const uint64_t *values, int columns, uint64_t *sum)
{
	char fields[8][32];
	int c;

	CHECK(all_tables_panel(line, panel, fields) == columns + 1);
	CHECK(strcmp(fields[0], label) == 0);
	for (c = 0; c < columns; c++) {
		CHECK(ui_test_grouped_integer(fields[c + 1]) == values[c]);
		*sum += values[c];
	}
}

/* One combination table's header, which leaves out what data cannot reach. */
static void
all_tables_check_header(const char *line, int panel, const char *want)
{
	char fields[8][32], got[64] = "";
	int c, n = all_tables_panel(line, panel, fields);

	for (c = 0; c < n; c++) {
		strlcat(got, c ? " " : "", sizeof(got));
		strlcat(got, fields[c], sizeof(got));
	}
	CHECK(strcmp(got, want) == 0);
}

static void
all_tables_check_headers(const char *plain)
{
	const char *top = all_tables_row(plain, "Version ");
	const char *bottom = all_tables_row(plain, "Stratum ");

	all_tables_check_header(top, 2, "Ver m1 m2 m3 m4 m5");
	all_tables_check_header(bottom, 1, "Str m1 m2 m3 m4 m5");
	all_tables_check_header(bottom, 2, "Str v1 v2 v3 v4");
}

/* Every cell of every table, in the right panel, row and column. */
static void
all_tables_check_cells(const struct phase4_stats *stats, const char *plain)
{
	const char *line = all_tables_row(plain, "Version ");
	char label[8], fields[8][32];
	const char *stratum;
	int v, s;

	for (v = 1; v < NTP_VERSION_MAX; v++) {
		uint64_t sum = 0;
		line = strchr(line, '\n') + 1;
		snprintf(label, sizeof(label), "v%d", v);
		all_tables_check_row(line, 2, label,
		    &stats->cross.version_mode[v][1], 5, &sum);
		all_tables_panel(line, 0, fields);
		CHECK(ui_test_grouped_integer(fields[2]) == sum);
	}
	stratum = all_tables_row(plain, "Stratum ");
	for (s = 0; s < 17; s++) {
		uint64_t sum = 0, other = 0;
		stratum = strchr(stratum, '\n') + 1;
		snprintf(label, sizeof(label), "s%d", s);
		all_tables_check_row(stratum, 1, label,
		    &stats->cross.stratum_mode[s][1], 5, &sum);
		all_tables_check_row(stratum, 2, label,
		    &stats->cross.stratum_version[s][1], 4, &other);
		CHECK(strncmp(stratum, label, strlen(label)) == 0);
		CHECK(sum == stats->data_strata[s]);
	}
}

/* The smallest width that shows every table, at this height. */
static int
all_tables_first_width(const struct phase4_stats *stats, int height,
    char *plain, size_t size)
{
	int width;

	for (width = 100; width < 400; width++) {
		all_tables_render(stats, width, height, 1, plain, size);
		if (strstr(plain, "STRATUM x VERSION") != NULL)
			return width;
	}
	CHECK(0);
	return 0;
}

/* The longest page, at the smallest size: nothing scrolls or is hidden. */
static void
test_protocol_all_boundary(struct phase4_stats *stats, char *plain, size_t size)
{
	int width = all_tables_first_width(stats, 49, plain, size);

	CHECK(strstr(plain, "omitted") == NULL);
	/* Legends count: none is cut at the smallest width. */
	CHECK(strstr(plain, "mode 0 is reserved") != NULL &&
	    strstr(plain, "packets with stratum 0-16") != NULL &&
	    strstr(plain, "Share = part of counted packets") != NULL);
	all_tables_render(stats, width, 49, 0, plain, size);
	CHECK(strstr(plain, "N/A: address tracking incomplete") != NULL &&
	    strstr(plain, "STRATUM x VERSION") != NULL);
	CHECK(strstr(plain, "; arrows scroll") == NULL);
	all_tables_render(stats, width - 1, 49, 1, plain, size);
	CHECK(strstr(plain, "x MODE") == NULL);
	all_tables_render(stats, width, 48, 1, plain, size);
	CHECK(strstr(plain, "x MODE") == NULL);
	/* The widest terminal cuts nothing, and keeps the tables together. */
	all_tables_render(stats, 900, 49, 1, plain, size);
	all_tables_check_cells(stats, plain);
	CHECK(strcspn(all_tables_row(plain, "VERSION "), "\n") < 400);
}

/* Today's layouts below the limit; v and d take over above it. */
static void
test_protocol_all_keys(const struct phase4_stats *stats, char *plain,
    size_t size)
{
	all_tables_render(stats, 160, 45, 1, plain, size);
	CHECK(strstr(plain, "x MODE") == NULL &&
	    strstr(plain, " | MODE") != NULL);
	all_tables_render(stats, 80, 24, 1, plain, size);
	CHECK(strstr(plain, "x MODE") == NULL);
	ui_context.ntp_view = 2;
	all_tables_render(stats, 237, 62, 1, plain, size);
	CHECK(strstr(plain, "STRATUM x VERSION") == NULL &&
	    strstr(plain, "DATA only: stratum x mode") != NULL &&
	    strstr(plain, "m0") != NULL);
	ui_context.ntp_view = 0;
	ui_context.ntp_detail_visible = 1;
	all_tables_render(stats, 237, 62, 1, plain, size);
	CHECK(strstr(plain, "x MODE") == NULL &&
	    strstr(plain, "Protocol detail") != NULL);
	ui_context.ntp_detail_visible = 0;
	ui_context.ntp_row_offset = 0;
}

static void
test_protocol_all_tables(void)
{
	static char plain[65536];
	static struct phase4_stats stats, huge;
	int c, s;

	ui_context.page = UI_PAGE_PROTOCOL;
	all_tables_stats(&stats);
	all_tables_render(&stats, 237, 62, 1, plain, sizeof(plain));
	CHECK(strstr(plain, "VERSION x MODE") != NULL &&
	    strstr(plain, "STRATUM x MODE") != NULL &&
	    strstr(plain, "STRATUM x VERSION") != NULL &&
	    strstr(plain, "| MODE") != NULL);
	CHECK(strstr(plain, "Columns omitted") == NULL);
	all_tables_check_headers(plain);
	all_tables_check_cells(&stats, plain);
	test_protocol_all_boundary(&stats, plain, sizeof(plain));
	test_protocol_all_keys(&stats, plain, sizeof(plain));
	/* Counts too long to fit: the layouts before it, still exact. */
	huge = stats;
	for (s = 0; s < 17; s++)
		for (c = 1; c < NTP_VERSION_MAX; c++)
			huge.cross.stratum_mode[s][c] =
			    huge.cross.stratum_version[s][c] = UINT64_MAX;
	all_tables_render(&huge, 237, 62, 1, plain, sizeof(plain));
	CHECK(strstr(plain, "x MODE") == NULL);
	test_view.environment.width = 80;
	test_view.environment.height = 24;
	ui_context.page = UI_PAGE_COUNTRY;
}

int
main(void)
{
	test_fixture_init();
	test_tabs_stay();
	test_chrome();
	test_header_widths();
	test_capabilities_help();
	test_original_and_cells();
	test_country_page();
	test_sources_page();
	test_rates_view();
	test_loss_marker();
	test_country_display_names();
	test_page2();
	test_page3();
	test_protocol_all_tables();
	test_tables_come_first();
	test_identity_columns();
	test_table_notes();
	test_help_styling();
	test_page4();
	test_page4_scroll_coverage();
	test_narrow_review_regressions();
	ui_context_destroy(&ui_context);
	puts("ntpgeo standalone UI layout tests passed");
	return 0;
}
