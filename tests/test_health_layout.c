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
	assert(handle == pcap_handle);
	memset(stats, 0, sizeof(*stats));
	stats->ps_recv = 123456;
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
	active_live_frame = &frame;
	pcap_handle = (pcap_t *)&frame;
	render_live_health_page();
	active_live_frame = NULL;
	pcap_handle = NULL;
	assert(!frame.failed && frame.data != NULL);
	assert(strstr(frame.data, "Page 4/5 | Capture health") == frame.data);
	assert(strstr(frame.data, "Uptime:") != NULL);
	assert(strstr(frame.data, "monotonic") != NULL);
	assert(strstr(frame.data, "IPv6 decoder=enabled DLT=1 BPF=udp dst 123 observed data=0") != NULL);
	assert(strstr(frame.data, "Valid headers:") != NULL);
	assert(strstr(frame.data, "Total invalid:") != NULL);
	assert(strstr(frame.data, "Truncated:") != NULL);
	assert(strstr(frame.data, "Requests (mode 3)") != NULL);
	assert(strstr(frame.data, "Reconciliation gaps: seen=0 UDP123=0 data=0") != NULL);
	assert(strstr(frame.data, "Accounting gaps: country=0 family=0 source=0") != NULL);
	assert(strstr(frame.data, "Table gaps: mode/version=0 data-strata=0") != NULL);
	assert(strstr(frame.data, "BPF capture health") != NULL);
	assert(strstr(frame.data, "\n\nBPF capture health") != NULL);
	assert(strstr(frame.data, "packet discarded") == NULL);
	for (line = frame.data; (end = strchr(line, '\n')) != NULL; line = end + 1) {
		assert(end - line <= width);
		lines++;
	}
	assert(lines <= height - 3);
	assert(strstr(frame.data, "Analysis: age") != NULL);
	if (height >= 40 && width == 120) {
		assert(strstr(frame.data, "Source growth: backlog=0 units=0/64 chunk(last/max)=0.000/0.000ms") != NULL);
		assert(strstr(frame.data, "buf(req/eff)=16777216/2097152B wait=100ms") != NULL);
		assert(strstr(frame.data, "Dispatch=123456 full=123 gap(max)=62.000ms") != NULL);
		assert(strstr(frame.data, "dur(last/max)=2/3.000ms lag(last/max)=4.000/5.000ms") != NULL);
		assert(strstr(frame.data, "NTP validation reasons (% of UDP123; categories overlap)") != NULL);
	}
	if (height >= 60) {
		assert(strstr(frame.data, "ASN/source diagnostics") != NULL);
		assert(strstr(frame.data, "\n\nNTP validation reasons") != NULL);
		assert(strstr(frame.data, "\n\nParser stage reasons") != NULL);
		assert(strstr(frame.data, "\n\nASN/source diagnostics") != NULL);
		assert(strstr(frame.data, "IPv4 non-UDP") != NULL);
		assert(strstr(frame.data, "ignored, not malformed") != NULL);
	}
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
	packets_seen = packets_ntp = 20;
	ntp_data = packets_accounted = packets_ipv4 = live_tracked_packets = 10;
	ntp_control = 2; ntp_private = 3; ntp_invalid = 4; ntp_truncated = 1;
	ntp_invalid_version = 2; ntp_invalid_mode = 3;
	ntp_requests = 7;
	live_mem[0].total = 10;
	ntp_modes[3] = 10; ntp_modes[6] = 2; ntp_modes[7] = 3;
	ntp_versions[4] = 15; ntp_strata[1] = 10;
	active_live_frame = &frame;
	render_live_health_page();
	assert(strstr(frame.data, "Valid headers: 15 (75.00% of UDP123)") != NULL);
	assert(strstr(frame.data, "Total invalid: 4 (20.00% of UDP123)") != NULL);
	assert(strstr(frame.data, "Truncated: 1 (5.00% of UDP123)") != NULL);
	assert(strstr(frame.data, "Reconciliation gaps: seen=0 UDP123=0 data=0") != NULL);
	assert(strstr(frame.data, "10.00%  versions outside 1-4") != NULL);
	assert(strstr(frame.data, "15.00%  reserved mode 0") != NULL);
	free(frame.data);
	memset(&frame, 0, sizeof(frame));
	packets_seen++;
	live_tracked_packets--;
	active_live_frame = &frame;
	render_live_health_page();
	assert(strstr(frame.data, "Reconciliation gaps: seen=1 UDP123=0 data=0") != NULL);
	assert(strstr(frame.data, "Accounting gaps: country=0 family=0 source=1") != NULL);
	assert(strstr(frame.data, "health=LOSS/FAILURE") != NULL);
	active_live_frame = NULL;
	free(frame.data);
	packets_seen = packets_ntp = ntp_data = packets_accounted = packets_ipv4 = 0;
	live_tracked_packets = ntp_control = ntp_private = ntp_invalid = ntp_truncated = ntp_requests = 0;
	ntp_invalid_version = ntp_invalid_mode = 0;
	memset(live_mem, 0, sizeof(live_mem));
	memset(ntp_modes, 0, sizeof(ntp_modes));
	memset(ntp_versions, 0, sizeof(ntp_versions));
	memset(ntp_strata, 0, sizeof(ntp_strata));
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
	assert(strstr(rendered_frame, "\033[H\033[J") == rendered_frame);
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
	active_live_frame = NULL;
	assert(!frame.failed);
	assert(strstr(frame.data, "Current (last completed second)      2500/sec") != NULL);
	assert(strstr(frame.data, "15m average                          2500.00/sec") != NULL);
	assert(strstr(frame.data, "3000.00/sec at +799.0s") != NULL);
	assert(strstr(frame.data, "60m          N/A (young session)") != NULL);
	int lines = 0;
	for (const char *line = frame.data, *end; (end = strchr(line, '\n')) != NULL; line = end + 1) {
		assert(end - line <= 80); lines++;
	}
	assert(lines <= 21);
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
		assert(strstr(rendered_frame, "\033[H\033[JPage 1/5 | Traffic/source summary") == rendered_frame);
		assert(strstr(rendered_frame, "Country ranking\n") != NULL);
		assert(strstr(rendered_frame, "Top source addresses\n") != NULL);
		assert(strstr(rendered_frame, "AA") != NULL);
		if (capped)
			assert(strstr(rendered_frame, "source cache limited to 1024 rows") != NULL);
		else
			assert(strstr(rendered_frame, "192.0.2.1") != NULL);
		lines = 0;
		for (line = rendered_frame; (end = strchr(line, '\n')) != NULL; line = end + 1)
			lines++;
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
	country_heading = strstr(rendered_frame, "Country ranking");
	assert(country_heading != NULL);
	end = strchr(country_heading, '\n');
	assert(end != NULL);
	line = strstr(country_heading, "Top source addresses");
	assert(line != NULL && line < end);
	assert(strstr(rendered_frame, "192.0.2.10") != NULL);
	lines = 0;
	for (line = rendered_frame; (end = strchr(line, '\n')) != NULL; line = end + 1)
		lines++;
	assert(lines < 40);
	assert(strstr(rendered_frame, "M3/src") != NULL);
	assert(strstr(rendered_frame, "Snapshot +1.000s") != NULL);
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
	capture_selectable_fd = 1;
	capture_dlt = DLT_EN10MB;
	capture_filter_installed = 1;
	capture_effective_buffer = 2097152;
	capture_wait_timeout_ms = 100;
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
	check_terminal_access();
	check_summary_viewport();
	check_rates_view();
	puts("ntpgeo health layout tests passed");
	return 0;
}
