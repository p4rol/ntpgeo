#include <assert.h>

/* Exercise the real renderer without opening capture, databases, or workers. */
#define main ntpgeo_cli_main
#define pcap_stats health_test_pcap_stats
#define ioctl health_test_ioctl
#define isatty health_test_isatty
#define write health_test_write
#include "../ntpgeo.c"
#undef write
#undef isatty
#undef ioctl
#undef pcap_stats
#undef main

static unsigned int terminal_ioctl_calls, isatty_calls;
static unsigned short test_terminal_width = 120, test_terminal_height = 40;
static char rendered_frame[65536];
static size_t rendered_length;
static unsigned int bpf_calls, bpf_drop;
static int bpf_unavailable;

/* Width assertions use visible text, not bytes in trusted SGR/clear controls. */
static void
decode_rendered_frame(void)
{
	char *dst = rendered_frame;
	for (const char *src = rendered_frame; *src != '\0'; src++) {
		if (*src == '\033') {
			assert(src[1] == '[');
			src += 2;
			if (*src == '2' && src[1] == 'J') src++;
			else while ((*src >= '0' && *src <= '9') || *src == ';') src++;
			assert(*src == 'm' || *src == 'H' || *src == 'J');
		} else *dst++ = *src;
	}
	*dst = '\0';
	rendered_length = (size_t)(dst - rendered_frame);
}

int
health_test_ioctl(int fd, unsigned long request, ...)
{
	va_list ap;
	struct winsize *ws;
	assert(live_stdout_tty && fd == STDOUT_FILENO && request == TIOCGWINSZ);
	terminal_ioctl_calls++;
	va_start(ap, request);
	ws = va_arg(ap, struct winsize *);
	va_end(ap);
	memset(ws, 0, sizeof(*ws));
	ws->ws_col = test_terminal_width;
	ws->ws_row = test_terminal_height;
	return 0;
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
	assert(fd == STDOUT_FILENO);
	assert(length < sizeof(rendered_frame) - rendered_length);
	memcpy(rendered_frame + rendered_length, data, length);
	rendered_length += length;
	rendered_frame[rendered_length] = '\0';
	return (ssize_t)length;
}

int
health_test_pcap_stats(pcap_t *handle, struct pcap_stat *stats)
{
	assert(handle == capture_io.handle);
	bpf_calls++;
	if (bpf_unavailable) return -1;
	memset(stats, 0, sizeof(*stats));
	stats->ps_recv = 123456;
	stats->ps_drop = bpf_drop;
	return 0;
}

static void
check_layout(int height, int width)
{
	struct live_frame frame = {0};
	const char *line, *end;
	int lines = 0;
	terminal_height = height;
	terminal_width = width;
	output_mode = OUTPUT_PLAIN;
	live_page = 4;
	health_detail_visible = 0; health_row_offset = 0;
	active_live_frame = &frame;
	capture_io.handle = (pcap_t *)&frame;
	capture_io.stats_override = health_test_pcap_stats;
	render_live_health_page();
	live_frame_finish(&frame);
	active_live_frame = NULL;
	capture_io.handle = NULL;
	capture_io.stats_override = NULL;
	assert(!frame.failed && frame.data != NULL);
	assert(strstr(frame.data, "ntpgeo " VERSION " | local ") == frame.data);
	assert(strstr(frame.data, "Page 4/5 | Capture health") != NULL);
	assert(strstr(frame.data, "1-5 Pages  Tab Next  ? Help  q Quit") != NULL);
	assert(strstr(frame.data, "Health: WAITING/UNKNOWN") != NULL);
	assert(strstr(frame.data, "IPv6 decoder=enabled DLT=1 BPF=udp dst 123 observed data=0") != NULL);
	assert(strstr(frame.data, "Accounting failures 0") != NULL);
	assert(strstr(frame.data, "DB write failures 0") != NULL);
	assert(strstr(frame.data, "Reconciliation gaps: seen=0 UDP123=0 data=0") != NULL);
	assert(strstr(frame.data, "Accounting gaps: country=0 family=0 source=0") != NULL);
	assert(strstr(frame.data, "Table gaps: mode/version=0 data-strata=0") != NULL);
	assert(strstr(frame.data, "RAW_BPF_DROPS 0 | raw recv 123,456 | baseline delta 0") != NULL);
	assert(strstr(frame.data, "NTP loss fraction N/A") != NULL);
	assert(strstr(frame.data, "packet discarded") == NULL);
	for (line = frame.data; (end = strchr(line, '\n')) != NULL; line = end + 1) {
		assert(end - line <= width);
		lines++;
	}
	assert(lines == height - 1); /* Three header rows, footer, final safety row. */
	assert(strstr(frame.data, "PERFORMANCE") != NULL && strstr(frame.data, "Completion age (wall)") != NULL);
	assert(strstr(frame.data, "Dispatch time") != NULL && strstr(frame.data, "2ms") != NULL && strstr(frame.data, "3ms") != NULL);
	assert(strstr(frame.data, "Retained sources") != NULL && strstr(frame.data, "Allocated blocks") != NULL);
	free(frame.data);
}

static void
check_validation_telemetry(void)
{
	struct live_frame frame = {0};
	terminal_width = 120;
	terminal_height = 60;
	live_page = 4;
	output_mode = OUTPUT_PLAIN;
	health_detail_visible = 1; health_row_offset = 0;
	packets_seen = packets_ntp = 20;
	ntp_data = packets_accounted = packets_ipv4 = live_tracked_packets = 10;
	ntp_control = 2; ntp_private = 3; ntp_invalid = 4; ntp_truncated = 1;
	ntp_invalid_version = 2; ntp_invalid_mode = 3;
	ntp_requests = 7;
	live_mem[0].total = 10;
	ntp_modes[3] = 10; ntp_modes[6] = 2; ntp_modes[7] = 3;
	ntp_versions[4] = 15; ntp_strata[1] = 10;
	uint64_t before_gaps[8], after_gaps[8];
	accounting_discrepancies(before_gaps);
	for (int i = 0; i < 8; i++) assert(before_gaps[i] == 0);
	int found_valid = 0, found_invalid = 0, found_truncated = 0, found_version = 0, found_mode = 0;
	for (size_t offset = 0; offset < 110; offset += 10) {
		memset(&frame, 0, sizeof(frame)); health_row_offset = offset; active_live_frame = &frame;
		render_live_health_page();
		found_valid |= strstr(frame.data, "Valid headers: 15 | Share 75.0%") != NULL;
		found_invalid |= strstr(frame.data, "Total invalid: 4 | Share 20.0%") != NULL;
		found_truncated |= strstr(frame.data, "Truncated: 1 | Share 5.0%") != NULL;
		found_version |= strstr(frame.data, "Version invalid 2 | Share 10.0%") != NULL;
		found_mode |= strstr(frame.data, "Mode invalid 3 | Share 15.0%") != NULL;
		accounting_discrepancies(after_gaps); assert(memcmp(before_gaps, after_gaps, sizeof(before_gaps)) == 0);
		assert(packets_seen == 20 && packets_ntp == 20 && ntp_invalid == 4 && ntp_invalid_mode == 3 && ntp_invalid_version == 2);
		free(frame.data);
	}
	assert(found_valid && found_invalid && found_truncated && found_version && found_mode);
	memset(&frame, 0, sizeof(frame));
	packets_seen++;
	live_tracked_packets--;
	accounting_discrepancies(before_gaps);
	assert(before_gaps[0] == 1 && before_gaps[5] == 1);
	health_row_offset = 0;
	active_live_frame = &frame;
	render_live_health_page();
	assert(strstr(frame.data, "Reconciliation gaps: seen=1 UDP123=0 data=0") != NULL);
	assert(strstr(frame.data, "Accounting gaps: country=0 family=0 source=1") != NULL);
	assert(strstr(frame.data, "Health: LOSS/FAILURE") != NULL);
	accounting_discrepancies(after_gaps); assert(memcmp(before_gaps, after_gaps, sizeof(before_gaps)) == 0);
	active_live_frame = NULL;
	free(frame.data);
	packets_seen = packets_ntp = ntp_data = packets_accounted = packets_ipv4 = 0;
	live_tracked_packets = ntp_control = ntp_private = ntp_invalid = ntp_truncated = ntp_requests = 0;
	ntp_invalid_version = ntp_invalid_mode = 0;
	memset(live_mem, 0, sizeof(live_mem));
	memset(ntp_modes, 0, sizeof(ntp_modes));
	memset(ntp_versions, 0, sizeof(ntp_versions));
	memset(ntp_strata, 0, sizeof(ntp_strata));
	health_detail_visible = 0; health_row_offset = 0;
}

static void
check_health_predicate_and_highwater(void)
{
	const int widths[] = {80,100,120,160,200}, heights[] = {24,30,40,45,60};
	time_t saved_completed = analysis_last_completed;
	double saved_highwater = analysis_age_highwater;
	analysis_last_completed = time(NULL) - 9;
	analysis_age_highwater = 1000.0; /* Existing maximum must never drift down. */
	for (int state = 0; state < 4; state++) {
		bpf_unavailable = state == 0; bpf_drop = state == 2 ? 4 : 0;
		stats_last_bpf_drop = state == 3 ? 10 : 0; /* Counter reset => baseline delta 0. */
		const char *expected = state == 0 ? "Health: WAITING/UNKNOWN" : state == 2 ? "Health: LOSS/FAILURE" : "Health: OK";
		for (int size = 0; size < 5; size++) {
			terminal_width = widths[size]; terminal_height = heights[size];
			for (int detail = 0; detail < 2; detail++) {
				struct live_frame frame = {0}; struct phase4_stats phase_before = live_phase4;
				struct source_store store_before = live_source_store;
				struct capture_schedule schedule_before = capture_schedule;
				uint64_t before[8], after[8]; accounting_discrepancies(before);
				unsigned int calls = bpf_calls;
				health_detail_visible = detail; health_row_offset = 0; live_page = 4; output_mode = OUTPUT_PLAIN;
						capture_io.handle = (pcap_t *)&frame; capture_io.stats_override = health_test_pcap_stats; active_live_frame = &frame;
				render_live_health_page();
				assert(bpf_calls == calls + 1 && analysis_age_highwater == 1000.0);
				assert(strstr(frame.data, expected) != NULL);
				accounting_discrepancies(after); assert(memcmp(before, after, sizeof(before)) == 0);
				assert(memcmp(&live_phase4, &phase_before, sizeof(phase_before)) == 0);
				assert(memcmp(&live_source_store, &store_before, sizeof(store_before)) == 0);
				assert(memcmp(&capture_schedule, &schedule_before, sizeof(schedule_before)) == 0);
						live_frame_finish(&frame); active_live_frame = NULL; capture_io.handle = NULL; capture_io.stats_override = NULL; free(frame.data);
			}
		}
	}
	/* Zero callbacks/UDP123 are a known zero denominator, not a healthy score.
	 * The original highwater operation still runs while analysis is unavailable. */
	analysis_last_completed = 0; analysis_age_highwater = 0; bpf_unavailable = 1; bpf_drop = 0;
	{
		struct live_frame frame = {0}; health_detail_visible = 1; health_row_offset = 0;
				capture_io.handle = (pcap_t *)&frame; capture_io.stats_override = health_test_pcap_stats; active_live_frame = &frame; render_live_health_page();
		assert(analysis_age_highwater == 0 && strstr(frame.data, "Health: WAITING/UNKNOWN") != NULL);
		assert(strstr(frame.data, "Valid headers: 0 | Share N/A") != NULL);
				free(frame.data); capture_io.handle = NULL; capture_io.stats_override = NULL; active_live_frame = NULL;
	}
	analysis_last_completed = saved_completed; analysis_age_highwater = saved_highwater;
	bpf_unavailable = bpf_drop = 0; stats_last_bpf_drop = 0; health_detail_visible = 0; health_row_offset = 0;
}

static void
check_terminal_access(void)
{
	const enum output_mode modes[] = {OUTPUT_PLAIN, OUTPUT_AUTO, OUTPUT_FULL, OUTPUT_COMPACT};
	unsigned int previous_calls;
	live_stdout_tty = 0;
	for (int stdin_tty = 0; stdin_tty <= 1; stdin_tty++) {
		live_stdin_tty = stdin_tty;
		for (size_t m = 0; m < sizeof(modes) / sizeof(modes[0]); m++) {
			output_mode = modes[m];
			assert(live_terminal_setup() == 0);
			for (int page = 1; page <= 5; page++) {
				live_page = page;
				terminal_width = 120;
				terminal_height = 60;
				terminal_size_initialized = 0;
				resize_requested = 1;
				rendered_length = 0;
				print_live_countries();
				assert(terminal_width == 80 && terminal_height == 24);
				assert(terminal_size_initialized && !resize_requested);
				assert(rendered_length > 0);
				assert(strchr(rendered_frame, '\033') == NULL);
			}
		}
	}
	assert(terminal_ioctl_calls == 0 && isatty_calls == 0);
	/* Auto must honor redirected stdout even if dimensions are already cached. */
	output_mode = OUTPUT_AUTO;
	live_page = 1;
	terminal_width = 120;
	terminal_height = 60;
	rendered_length = 0;
	print_live_countries();
	assert(strstr(rendered_frame, "Country ranking\n") != NULL);

	/* A terminal stdout still sizes and clears frames with redirected stdin. */
	live_stdin_tty = 0;
	live_stdout_tty = 1;
	assert(live_terminal_setup() == 0);
	terminal_size_initialized = 0;
	rendered_length = 0;
	print_live_countries();
	assert(terminal_ioctl_calls == 1 && isatty_calls == 0);
	assert(terminal_width == 120 && terminal_height == 40);
	assert(strstr(rendered_frame, "\033[2J\033[H") == rendered_frame);
	test_terminal_width = 1; test_terminal_height = 1; resize_requested = 1;
	update_terminal_size();
	assert(terminal_width == 120 && terminal_height == 40);
	test_terminal_width = 120; test_terminal_height = 40;
	previous_calls = terminal_ioctl_calls;
	resize_requested = 1;
	rendered_length = 0;
	print_live_countries();
	assert(terminal_ioctl_calls == previous_calls + 1 && !resize_requested);
	/* Plain output bypasses keyboard setup even when both cached flags are true. */
	live_stdin_tty = 1;
	output_mode = OUTPUT_PLAIN;
	assert(live_terminal_setup() == 0);
	assert(isatty_calls == 0);
}

static void
check_rates_view(void)
{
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
	for (int i = 0; i < OBS_WINDOWS; i++) {
		snapshot.active_windows[i] = 100;
		snapshot.new_windows[i] = 10;
	}
	terminal_width = 80; terminal_height = 24; live_page = 1;
	output_mode = OUTPUT_PLAIN;
	active_live_frame = &frame;
	render_live_rates_page(&snapshot);
	live_frame_finish(&frame);
	active_live_frame = NULL;
	assert(!frame.failed);
	assert(strstr(frame.data, "Current (completed 1s) 2,500/s") != NULL);
	assert(strstr(frame.data, "15m average 2.5K/s") != NULL);
	assert(strstr(frame.data, "Peak 1m 3.0K/s | at + 13m19s") != NULL);
	const char *young = strstr(frame.data, "60m");
	assert(young != NULL);
	const char *unavailable = strstr(young, "N/A"), *end_of_row = strchr(young, '\n');
	assert(unavailable != NULL && end_of_row != NULL && unavailable < end_of_row);
	int lines = 0;
	for (const char *line = frame.data, *end; (end = strchr(line, '\n')) != NULL; line = end + 1) {
		assert(end - line <= 80); lines++;
	}
	assert(lines == 23);
	free(frame.data);
	live_key('r'); assert(traffic_rates_view);
	live_key('r'); assert(!traffic_rates_view);
	live_key('r'); live_key('v'); assert(!traffic_rates_view);
	country_view = 0;
}

static void
check_summary_viewport(void)
{
	struct analysis_result snapshot = {0};
	struct live_source *source_rows;
	const char *line, *end, *country_heading;
	int lines;
	source_rows = calloc(LIVE_SOURCE_CACHE_MAX, sizeof(*source_rows));
	assert(source_rows != NULL);
	for (int i = 0; i < LIVE_SOURCE_CACHE_MAX; i++) {
		snprintf(source_rows[i].text, sizeof(source_rows[i].text), "192.0.2.%d", i % 255 + 1);
		strlcpy(source_rows[i].country, "US", sizeof(source_rows[i].country));
		strlcpy(source_rows[i].asn_org, "Test source", sizeof(source_rows[i].asn_org));
		source_rows[i].packets = 100;
	}
	for (int i = 0; i < 10; i++) {
		live_mem[i].code[0] = 'A';
		live_mem[i].code[1] = (char)('A' + i);
		live_mem[i].total = 100;
	}
	packets_accounted = 1000;
	snapshot.requests = 1000;
	snapshot.mode3_requests = 500;
	snapshot.start_ns = 1000000000ULL;
	snapshot.asof_ns = 2000000000ULL;
	memcpy(snapshot.countries, live_mem, sizeof(snapshot.countries));
	for (int i = 0; i < 10; i++) {
		snapshot.country_stats[i].sources = 1;
		snapshot.country_stats[i].requests_mode3 = 50;
	}
	snapshot.sources = source_rows;
	published_analysis = &snapshot;
	live_stdout_tty = 1;
	live_page = 1;
	output_mode = OUTPUT_AUTO;
	for (int capped = 0; capped <= 1; capped++) {
		snapshot.source_count = capped ? LIVE_SOURCE_CACHE_MAX : 10;
		live_source_count = snapshot.source_count + (size_t)capped;
		snapshot.source_total = live_source_count;
		test_terminal_width = 80;
		test_terminal_height = 24;
		resize_requested = 1;
		rendered_length = 0;
		print_live_countries();
		assert(terminal_width == 80 && terminal_height == 24 && !resize_requested);
		assert(strstr(rendered_frame, "\033[2J\033[H") == rendered_frame);
		decode_rendered_frame();
		assert(strstr(rendered_frame, "ntpgeo " VERSION " | local ") == rendered_frame);
		assert(strstr(rendered_frame, "Page 1/5 | Traffic/source summary") != NULL);
		assert(strstr(rendered_frame, "Country ranking\n") != NULL);
		assert(strstr(rendered_frame, "Top source addresses\n") != NULL);
		assert(strstr(rendered_frame, "AA") != NULL);
		if (capped)
			assert(strstr(rendered_frame, "Partial source cache 1,024 | retained 1,025") != NULL);
		else
			assert(strstr(rendered_frame, "192.0.2.1") != NULL);
		lines = 0;
		for (line = rendered_frame; (end = strchr(line, '\n')) != NULL; line = end + 1) {
			assert(end - line <= terminal_width);
			lines++;
		}
		assert(lines < 24);
	}
	/* Wide mode keeps the side-by-side table and the same populated row budget. */
	snapshot.source_count = 10;
	live_source_count = 10;
	snapshot.source_total = 10;
	test_terminal_width = 120;
	test_terminal_height = 40;
	resize_requested = 1;
	rendered_length = 0;
	print_live_countries();
	decode_rendered_frame();
	country_heading = strstr(rendered_frame, "Country ranking");
	assert(country_heading != NULL);
	end = strchr(country_heading, '\n');
	assert(end != NULL);
	line = strstr(country_heading, "Top source addresses");
	assert(line != NULL && line < end);
	assert(strstr(rendered_frame, "192.0.2.10") != NULL);
	lines = 0;
	for (line = rendered_frame; (end = strchr(line, '\n')) != NULL; line = end + 1) {
		assert(end - line <= terminal_width);
		lines++;
	}
	assert(lines < 40);
	assert(strstr(rendered_frame, "M3/src") != NULL);
	published_analysis = NULL;
	cached_sources = NULL;
	cached_source_capacity = 0;
	cached_source_count = 0;
	live_source_count = 0;
	packets_accounted = 0;
	memset(live_mem, 0, sizeof(live_mem));
	free(source_rows);
}

int
main(void)
{
	assert(setenv("TERM", "xterm", 1) == 0);
	capture_io.selectable_fd = 1;
	capture_io.dlt = DLT_EN10MB;
	capture_io.filter_installed = 1;
	capture_io.effective_buffer = 2097152;
	capture_io.wait_timeout_ms = 100;
	capture_io.stats_override = health_test_pcap_stats;
	capture_dispatches = 123456;
	capture_full_batches = 123;
	capture_max_gap_ns = 62000000;
	capture_batch_ms = 2;
	capture_max_duration_ns = 3000000;
	capture_lag_ms = 4;
	capture_max_lag_ms = 5;
	check_layout(24, 80);
	check_layout(40, 120);
	check_layout(44, 120);
	check_layout(40, 80);
	check_layout(45, 120);
	check_layout(60, 120);
	check_validation_telemetry();
	check_health_predicate_and_highwater();
	check_terminal_access();
	check_summary_viewport();
	check_rates_view();
	puts("ntpgeo health layout tests passed");
	return 0;
}
