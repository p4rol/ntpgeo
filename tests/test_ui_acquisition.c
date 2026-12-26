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

/* Exercise the real renderer without opening capture, databases, or workers. */
#include "../src/coordinator.h"
#include "ui_application_fixture.h"
#include "check.h"
/*
 * A frame line starting with label (after leading spaces) that also
 * contains both values: table spacing varies with the numbers.
 */
static int __attribute__((unused))
row_has(const char *frame, const char *label, const char *a, const char *b)
{
	for (const char *line = frame, *end; (end = strchr(line, '\n')) != NULL;
	    line = end + 1) {
		const char *start = line;
		while (*start == ' ')
			start++;
		if (strncmp(start, label, strlen(label)) != 0)
			continue;
		const char *hit_a = strstr(start, a), *hit_b = strstr(start, b);
		if (hit_a != NULL && hit_a < end && hit_b != NULL &&
		    hit_b < end)
			return 1;
	}
	return 0;
}

static void decode_rendered_frame(void);
static unsigned int terminal_ioctl_calls, isatty_calls;
static unsigned short test_terminal_width = 120, test_terminal_height = 40;
static char rendered_frame[65536];
static size_t rendered_length;
static unsigned int bpf_calls, bpf_drop;
static int bpf_unavailable;

int
health_test_ioctl(int fd, unsigned long request, ...)
{
	va_list ap;
	struct winsize *ws;
	CHECK(terminal.stdout_tty && fd == STDOUT_FILENO &&
	    request == TIOCGWINSZ);
	terminal_ioctl_calls++;
	va_start(ap, request);
	ws = va_arg(ap, struct winsize *);
	va_end(ap);
	memset(ws, 0, sizeof(*ws));
	ws->ws_col = test_terminal_width;
	ws->ws_row = test_terminal_height;
	return 0;
}

/* coordinator.o is linked: its isatty(3) comes here (--wrap). */
int __wrap_isatty(int);
int health_test_isatty(int);
int
__wrap_isatty(int fd)
{
	return health_test_isatty(fd);
}

int
health_test_isatty(int fd)
{
	(void)fd;
	isatty_calls++;
	return 0;
}

ssize_t
health_test_write(int fd, const void *data, size_t length)
{
	CHECK(fd == STDOUT_FILENO);
	CHECK(length < sizeof(rendered_frame) - rendered_length);
	memcpy(rendered_frame + rendered_length, data, length);
	rendered_length += length;
	rendered_frame[rendered_length] = '\0';
	return (ssize_t)length;
}

int
health_test_pcap_stats(pcap_t *handle, struct pcap_stat *stats)
{
	CHECK(handle == capture_state.io.handle);
	bpf_calls++;
	if (bpf_unavailable)
		return -1;
	memset(stats, 0, sizeof(*stats));
	stats->ps_recv = 123456;
	stats->ps_drop = bpf_drop;
	return 0;
}

/* The terminal module is linked, not included: route its calls here too. */
ssize_t __wrap_write(int, const void *, size_t);
int __wrap_ioctl(int, unsigned long, ...);
ssize_t
__wrap_write(int fd, const void *data, size_t length)
{
	return health_test_write(fd, data, length);
}

int
__wrap_ioctl(int fd, unsigned long request, ...)
{
	va_list ap;
	void *argument;
	va_start(ap, request);
	argument = va_arg(ap, void *);
	va_end(ap);
	return health_test_ioctl(fd, request, argument);
}

static void
check_validation_telemetry(void)
{
	int i;
	size_t offset;
	struct live_frame frame = {0};
	terminal.width = 120;
	terminal.height = 60;
	ui_context.page = UI_PAGE_HEALTH;
	options.output_mode = OUTPUT_PLAIN;
	terminal.plain = options.output_mode == OUTPUT_PLAIN;
	ui_context.health_detail_visible = 1;
	ui_context.health_row_offset = 0;
	accounting.packet_counts.seen = accounting.packet_counts.recognized =
	    20;
	accounting.packet_counts.data = accounting.packets_accounted =
	    accounting.packets_ipv4 = accounting.live_tracked_packets = 10;
	accounting.packet_counts.control = 2;
	accounting.packet_counts.private_msgs = 3;
	accounting.packet_counts.invalid = 4;
	accounting.packet_counts.truncated = 1;
	accounting.packet_counts.ntp_version = 2;
	accounting.packet_counts.ntp_mode = 3;
	accounting.packet_counts.requests = 7;
	accounting.live_mem[0].total = 10;
	accounting.packet_counts.modes[3] = 10;
	accounting.packet_counts.modes[6] = 2;
	accounting.packet_counts.modes[7] = 3;
	accounting.packet_counts.versions[4] = 15;
	accounting.packet_counts.strata[1] = 10;
	uint64_t before_gaps[8], after_gaps[8];
	accounting_discrepancies(&accounting, before_gaps);
	for (i = 0; i < 8; i++)
		CHECK(before_gaps[i] == 0);
	int found_valid = 0, found_invalid = 0, found_truncated = 0,
	    found_version = 0, found_mode = 0;
	for (offset = 0; offset < 110; offset += 10) {
		memset(&frame, 0, sizeof(frame));
		ui_context.health_row_offset = offset;
		test_render.frame = &frame;
		test_application_sync();
		test_application_health(&test_render);
		found_valid |= row_has(frame.data, "Valid ", " 15 ", "75.0%");
		found_invalid |=
		    row_has(frame.data, "Invalid ", " 4 ", "20.0%");
		found_truncated |=
		    row_has(frame.data, "Truncated ", " 1 ", "5.0%");
		found_version |=
		    row_has(frame.data, "Version invalid ", " 2 ", "10.0%");
		found_mode |=
		    row_has(frame.data, "Mode invalid ", " 3 ", "15.0%");
		accounting_discrepancies(&accounting, after_gaps);
		CHECK(
		    memcmp(before_gaps, after_gaps, sizeof(before_gaps)) == 0);
		CHECK(accounting.packet_counts.seen == 20 &&
		    accounting.packet_counts.recognized == 20 &&
		    accounting.packet_counts.invalid == 4 &&
		    accounting.packet_counts.ntp_mode == 3 &&
		    accounting.packet_counts.ntp_version == 2);
		free(frame.data);
	}
	CHECK(found_valid && found_invalid && found_truncated &&
	    found_version && found_mode);
	memset(&frame, 0, sizeof(frame));
	accounting.packet_counts.seen++;
	accounting.live_tracked_packets--;
	accounting_discrepancies(&accounting, before_gaps);
	CHECK(before_gaps[0] == 1 && before_gaps[5] == 1);
	/* The summary names the checks that are not zero. */
	ui_context.health_row_offset = 0;
	ui_context.health_detail_visible = 0;
	test_render.frame = &frame;
	test_application_sync();
	test_application_health(&test_render);
	CHECK(strstr(frame.data, "seen gap 1") != NULL &&
	    strstr(frame.data, "address gap 1") != NULL);
	CHECK(strstr(frame.data, "UDP 123 gap") == NULL &&
	    strstr(frame.data, "all clear") == NULL);
	CHECK_STR(frame.data, "Status    LOSS/FAILURE");
	accounting_discrepancies(&accounting, after_gaps);
	CHECK(memcmp(before_gaps, after_gaps, sizeof(before_gaps)) == 0);
	test_render.frame = NULL;
	free(frame.data);
	accounting.packet_counts.seen = accounting.packet_counts.recognized =
	    accounting.packet_counts.data = accounting.packets_accounted =
		accounting.packets_ipv4 = 0;
	accounting.live_tracked_packets = accounting.packet_counts.control =
	    accounting.packet_counts.private_msgs =
		accounting.packet_counts.invalid =
		    accounting.packet_counts.truncated =
			accounting.packet_counts.requests = 0;
	accounting.packet_counts.ntp_version =
	    accounting.packet_counts.ntp_mode = 0;
	memset(accounting.live_mem, 0, sizeof(accounting.live_mem));
	memset(accounting.packet_counts.modes, 0,
	    sizeof(accounting.packet_counts.modes));
	memset(accounting.packet_counts.versions, 0,
	    sizeof(accounting.packet_counts.versions));
	memset(accounting.packet_counts.strata, 0,
	    sizeof(accounting.packet_counts.strata));
	ui_context.health_detail_visible = 0;
	ui_context.health_row_offset = 0;
}

static void
check_health_predicate_and_highwater(void)
{
	int state;
	const int widths[] = {80, 100, 120, 160, 200},
		  heights[] = {24, 30, 40, 45, 60};
	time_t saved_completed = analysis_state.analysis_last_completed;
	double saved_highwater = analysis_age_highwater;
	analysis_state.analysis_last_completed = time(NULL) - 9;
	/* Existing maximum must never drift down. */
	analysis_age_highwater = 1000.0;
	for (state = 0; state < 4; state++) {
		const char *expected;
		int size;
		bpf_unavailable = state == 0;
		bpf_drop = state == 2 ? 4 : 0;
		capture_state.stats_last_bpf_drop =
		    /* Counter reset => baseline delta 0. */
		    state == 3 ? 10 : 0;
		expected = state == 0 ? "Status    WAITING/UNKNOWN" :
		    state == 2        ? "Status    LOSS/FAILURE" :
					"Status    OK";
		for (size = 0; size < 5; size++) {
			int detail;
			terminal.width = widths[size];
			terminal.height = heights[size];
			for (detail = 0; detail < 2; detail++) {
				unsigned int calls;
				struct live_frame frame = {0};
				struct phase4_stats phase_before =
				    accounting.live_phase4;
				struct source_store store_before =
				    accounting.live_source_store;
				struct capture_schedule schedule_before =
				    capture_schedule;
				uint64_t before[8], after[8];
				accounting_discrepancies(&accounting, before);
				calls = bpf_calls;
				ui_context.health_detail_visible = detail;
				ui_context.health_row_offset = 0;
				ui_context.page = UI_PAGE_HEALTH;
				options.output_mode = OUTPUT_PLAIN;
				terminal.plain =
				    options.output_mode == OUTPUT_PLAIN;
				capture_state.io.handle = (pcap_t *)&frame;
				capture_state.io.stats_override =
				    health_test_pcap_stats;
				test_render.frame = &frame;
				test_application_sync();
				test_application_health(&test_render);
				CHECK(bpf_calls == calls + 1 &&
				    analysis_age_highwater == 1000.0);
				CHECK(strstr(frame.data, expected) != NULL);
				accounting_discrepancies(&accounting, after);
				CHECK(
				    memcmp(before, after, sizeof(before)) == 0);
				CHECK(memcmp(&accounting.live_phase4,
					   &phase_before,
					   sizeof(phase_before)) == 0);
				CHECK(memcmp(&accounting.live_source_store,
					   &store_before,
					   sizeof(store_before)) == 0);
				CHECK(
				    memcmp(&capture_schedule, &schedule_before,
					sizeof(schedule_before)) == 0);
				live_frame_finish(&test_render, &frame);
				test_render.frame = NULL;
				capture_state.io.handle = NULL;
				capture_state.io.stats_override = NULL;
				free(frame.data);
			}
		}
	}
	/*
	 * Zero callbacks/UDP123 are a known zero denominator, not a healthy
	 * score. The original highwater operation still runs while analysis is
	 * unavailable.
	 */
	analysis_state.analysis_last_completed = 0;
	analysis_age_highwater = 0;
	bpf_unavailable = 1;
	bpf_drop = 0;
	{
		struct live_frame frame = {0};
		ui_context.health_detail_visible = 1;
		ui_context.health_row_offset = 0;
		capture_state.io.handle = (pcap_t *)&frame;
		capture_state.io.stats_override = health_test_pcap_stats;
		test_render.frame = &frame;
		test_application_sync();
		test_application_health(&test_render);
		CHECK(analysis_age_highwater == 0 &&
		    strstr(frame.data, "Status    WAITING/UNKNOWN") != NULL);
		CHECK(row_has(frame.data, "Valid ", " 0 ", "N/A"));
		free(frame.data);
		capture_state.io.handle = NULL;
		capture_state.io.stats_override = NULL;
		test_render.frame = NULL;
	}
	analysis_state.analysis_last_completed = saved_completed;
	analysis_age_highwater = saved_highwater;
	bpf_unavailable = bpf_drop = 0;
	capture_state.stats_last_bpf_drop = 0;
	ui_context.health_detail_visible = 0;
	ui_context.health_row_offset = 0;
}

static void
check_terminal_access(void)
{
	int stdin_tty;
	const enum output_mode modes[] = {OUTPUT_PLAIN, OUTPUT_AUTO,
	    OUTPUT_FULL, OUTPUT_COMPACT};
	unsigned int previous_calls;
	terminal.stdout_tty = 0;
	for (stdin_tty = 0; stdin_tty <= 1; stdin_tty++) {
		size_t m;
		terminal.stdin_tty = stdin_tty;
		for (m = 0; m < sizeof(modes) / sizeof(modes[0]); m++) {
			int page;
			options.output_mode = modes[m];
			terminal.plain = options.output_mode == OUTPUT_PLAIN;
			CHECK(live_terminal_setup(&terminal) == 0);
			for (page = 1; page <= UI_PAGE_COUNT; page++) {
				ui_context.page = page;
				terminal.width = 120;
				terminal.height = 60;
				terminal.size_initialized = 0;
				terminal.resize_requested = 1;
				rendered_length = 0;
				live_redraw();
				CHECK(terminal.width == 80 &&
				    terminal.height == 24);
				CHECK(terminal.size_initialized &&
				    !terminal.resize_requested);
				CHECK(rendered_length > 0);
				CHECK(strchr(rendered_frame, '\033') == NULL);
			}
		}
	}
	CHECK(terminal_ioctl_calls == 0 && isatty_calls == 0);
	/*
	 * Auto must honor redirected stdout even if dimensions are already
	 * cached.
	 */
	options.output_mode = OUTPUT_AUTO;
	terminal.plain = options.output_mode == OUTPUT_PLAIN;
	ui_context.page = UI_PAGE_COUNTRY;
	terminal.width = 120;
	terminal.height = 60;
	rendered_length = 0;
	live_redraw();
	CHECK_STR(rendered_frame, "| Country ranking\n");

	/*
	 * A terminal stdout still sizes and clears frames with redirected
	 * stdin.
	 */
	terminal.stdin_tty = 0;
	terminal.stdout_tty = 1;
	CHECK(live_terminal_setup(&terminal) == 0);
	terminal.size_initialized = 0;
	rendered_length = 0;
	live_redraw();
	CHECK(terminal_ioctl_calls == 1 && isatty_calls == 0);
	CHECK(terminal.width == 120 && terminal.height == 40);
	CHECK(strstr(rendered_frame, "\033[2J\033[H") == rendered_frame);
	test_terminal_width = 1;
	test_terminal_height = 1;
	terminal.resize_requested = 1;
	live_terminal_update_size(&terminal);
	CHECK(terminal.width == 120 && terminal.height == 40);
	test_terminal_width = 120;
	test_terminal_height = 40;
	previous_calls = terminal_ioctl_calls;
	terminal.resize_requested = 1;
	rendered_length = 0;
	live_redraw();
	CHECK(terminal_ioctl_calls == previous_calls + 1 &&
	    !terminal.resize_requested);
	/*
	 * Plain output bypasses keyboard setup even when both cached flags are
	 * true.
	 */
	terminal.stdin_tty = 1;
	options.output_mode = OUTPUT_PLAIN;
	terminal.plain = options.output_mode == OUTPUT_PLAIN;
	CHECK(live_terminal_setup(&terminal) == 0);
	CHECK(isatty_calls == 0);
}

static void
check_summary_viewport(void)
{
	int page;
	int i;
	int capped;
	struct analysis_result snapshot = {0};
	struct live_source *source_rows;
	const char *line, *end;
	int lines;
	source_rows = calloc(LIVE_SOURCE_CACHE_MAX, sizeof(*source_rows));
	CHECK(source_rows != NULL);
	for (i = 0; i < LIVE_SOURCE_CACHE_MAX; i++) {
		source_rows[i].family = AF_INET;
		source_rows[i].addr4.s_addr =
		    htonl(0xc0000200U | (uint32_t)(i % 255 + 1));
		strlcpy(source_rows[i].country, "US",
		    sizeof(source_rows[i].country));
		source_rows[i].asn_org = "Test source";
		source_rows[i].packets = 100;
	}
	for (i = 0; i < 10; i++) {
		accounting.live_mem[i].code[0] = 'A';
		accounting.live_mem[i].code[1] = (char)('A' + i);
		accounting.live_mem[i].total = 100;
	}
	accounting.packets_accounted = 1000;
	snapshot.requests = 1000;
	snapshot.mode3_requests = 500;
	snapshot.start_ns = 1000000000ULL;
	snapshot.asof_ns = 2000000000ULL;
	memcpy(snapshot.countries, accounting.live_mem,
	    sizeof(snapshot.countries));
	for (i = 0; i < 10; i++) {
		snapshot.country_stats[i].sources = 1;
		snapshot.country_stats[i].requests_mode3 = 50;
	}
	snapshot.sources = source_rows;
	analysis_state.published_analysis = &snapshot;
	terminal.stdout_tty = 1;
	options.output_mode = OUTPUT_AUTO;
	terminal.plain = options.output_mode == OUTPUT_PLAIN;
	for (capped = 0; capped <= 1; capped++) {
		snapshot.source_count = capped ? LIVE_SOURCE_CACHE_MAX : 10;
		accounting.live_source_store.count =
		    snapshot.source_count + (size_t)capped;
		snapshot.source_total = accounting.live_source_store.count;
		for (page = UI_PAGE_COUNTRY; page <= UI_PAGE_SOURCES;
		    page += UI_PAGE_SOURCES - UI_PAGE_COUNTRY) {
			ui_context.page = page;
			test_terminal_width = 80;
			test_terminal_height = 24;
			terminal.resize_requested = 1;
			rendered_length = 0;
			live_redraw();
			CHECK(terminal.width == 80 && terminal.height == 24 &&
			    !terminal.resize_requested);
			CHECK(strstr(rendered_frame, "\033[2J\033[H") ==
			    rendered_frame);
			decode_rendered_frame();
			char header[64];
			snprintf(header, sizeof(header), "ntpgeo %s | runtime ",
			    coordinator_version);
			CHECK(
			    strstr(rendered_frame, header) == rendered_frame);
			if (page == UI_PAGE_COUNTRY) {
				CHECK(strstr(rendered_frame,
					   " | Country ranking\n") != NULL);
				CHECK_STR(rendered_frame, "AA");
			} else {
				CHECK(strstr(rendered_frame,
					   " | Busiest source addresses\n") !=
				    NULL);
				if (capped)
					CHECK(strstr(rendered_frame,
						   "Listed (") == NULL);
				else
					CHECK(strstr(rendered_frame,
						   "192.0.2.1") != NULL);
			}
			lines = 0;
			for (line = rendered_frame;
			    (end = strchr(line, '\n')) != NULL;
			    line = end + 1) {
				CHECK(end - line <= terminal.width);
				lines++;
			}
			CHECK(lines < 24);
		}
	}
	/*
	 * A wide terminal shows every country column and the source ranking in
	 * full.
	 */
	snapshot.source_count = 10;
	accounting.live_source_store.count = 10;
	snapshot.source_total = 10;
	test_terminal_width = 120;
	test_terminal_height = 40;
	terminal.resize_requested = 1;
	for (page = UI_PAGE_COUNTRY; page <= UI_PAGE_SOURCES;
	    page += UI_PAGE_SOURCES - UI_PAGE_COUNTRY) {
		ui_context.page = page;
		terminal.resize_requested = 1;
		rendered_length = 0;
		live_redraw();
		decode_rendered_frame();
		if (page == UI_PAGE_COUNTRY)
			CHECK_STR(rendered_frame, "Reqs/addr");
		else
			CHECK(strstr(rendered_frame, "192.0.2.10") != NULL &&
			    strstr(rendered_frame, "Last seen") != NULL);
		lines = 0;
		for (line = rendered_frame; (end = strchr(line, '\n')) != NULL;
		    line = end + 1) {
			CHECK(end - line <= terminal.width);
			lines++;
		}
		CHECK(lines < 40);
	}
	ui_context.page = UI_PAGE_COUNTRY;
	analysis_state.published_analysis = NULL;
	accounting.live_source_store.count = 0;
	accounting.packets_accounted = 0;
	memset(accounting.live_mem, 0, sizeof(accounting.live_mem));
	free(source_rows);
}

static void
decode_rendered_frame(void)
{
	const char *src;
	char *dst = rendered_frame;
	for (src = rendered_frame; *src != '\0'; src++) {
		if (*src == '\033') {
			CHECK(src[1] == '[');
			src += 2;
			if (*src == '2' && src[1] == 'J')
				src++;
			else
				while (
				    (*src >= '0' && *src <= '9') || *src == ';')
					src++;
			CHECK(*src == 'm' || *src == 'H' || *src == 'J');
		} else
			*dst++ = *src;
	}
	*dst = '\0';
	rendered_length = (size_t)(dst - rendered_frame);
}

int
main(void)
{
	CHECK(setenv("TERM", "xterm", 1) == 0);
	capture_state.io.selectable_fd = 1;
	capture_state.io.dlt = DLT_EN10MB;
	capture_state.io.filter_installed = 1;
	capture_state.io.effective_buffer = 2097152;
	capture_state.io.wait_timeout_ms = 100;
	capture_state.io.stats_override = health_test_pcap_stats;
	capture_state.dispatches = 123456;
	capture_state.full_batches = 123;
	capture_state.max_gap_ns = 62000000;
	capture_state.batch_ms = 2;
	capture_state.max_duration_ns = 3000000;
	capture_state.lag_ms = 4;
	capture_state.max_lag_ms = 5;
	check_validation_telemetry();
	check_health_predicate_and_highwater();
	check_terminal_access();
	check_summary_viewport();
	puts("ntpgeo health layout tests passed");
	return 0;
}
