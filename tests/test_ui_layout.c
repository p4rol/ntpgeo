#include <assert.h>

/* Only UI compositions/input/transport helpers run. No statistics acquisition,
 * capture, database, source-store service, or worker is invoked by this fixture.
 */
#define main ntpgeo_application_main
#define read ui_test_read
#define write ui_test_write
#define fcntl ui_test_fcntl
#define tcgetattr ui_test_tcgetattr
#define tcsetattr ui_test_tcsetattr
#define clock_gettime ui_test_clock_gettime
#define poll ui_test_poll
#include "../ntpgeo.c"
#undef poll
#undef clock_gettime
#undef tcsetattr
#undef tcgetattr
#undef fcntl
#undef write
#undef read
#undef main

_Static_assert(sizeof(struct live_source) == 744, "source footprint changed");
_Static_assert(sizeof(struct live_asn) == 296, "ASN footprint changed");
_Static_assert(sizeof(struct phase4_stats) == 2704, "protocol footprint changed");
_Static_assert(sizeof(struct analysis_result) == 47632, "snapshot footprint changed");

static unsigned char input[12000];
static size_t input_length, input_position, read_chunk = sizeof(input);
static uint64_t clock_ns = 1000000000ULL;
static struct termios original_termios, current_termios;
static int fd_flags, stdout_fd_flags, getfl_failure, setfl_failure, getterm_failure, setterm_failure;
static unsigned int getfl_calls, setfl_calls, getterm_calls, setterm_calls;
static char output[65536];
static size_t output_length, write_chunk = sizeof(output);
static int write_interrupt;
static size_t write_allowance = SIZE_MAX;
static int write_failure, write_zero;
static short poll_output_events, poll_capture_events;
static int poll_interrupt, poll_stdout_seen, poll_timeout_seen;

int
ui_test_poll(struct pollfd *descriptors, nfds_t count, int timeout)
{
	int ready = 0;
	poll_stdout_seen = 0; poll_timeout_seen = timeout;
	for (nfds_t i = 0; i < count; i++) {
		if (descriptors[i].fd == STDOUT_FILENO) {
			assert(descriptors[i].events == POLLOUT);
			poll_stdout_seen++;
			descriptors[i].revents = poll_output_events;
		} else {
			assert(descriptors[i].fd == capture_io.selectable_fd);
			descriptors[i].revents = poll_capture_events;
		}
		if (descriptors[i].revents != 0) ready++;
	}
	if (poll_interrupt) { poll_interrupt = 0; errno = EINTR; return -1; }
	return ready;
}

int
ui_test_clock_gettime(clockid_t id, struct timespec *ts)
{
	assert(id == CLOCK_MONOTONIC);
	ts->tv_sec = (time_t)(clock_ns / 1000000000ULL);
	ts->tv_nsec = (long)(clock_ns % 1000000000ULL);
	return 0;
}

ssize_t
ui_test_read(int fd, void *buffer, size_t size)
{
	size_t length = input_length - input_position;
	assert(fd == STDIN_FILENO || fd == STDOUT_FILENO);
	if (length == 0) { errno = EAGAIN; return -1; }
	if (length > size) length = size;
	if (length > read_chunk) length = read_chunk;
	memcpy(buffer, input + input_position, length);
	input_position += length;
	return (ssize_t)length;
}

ssize_t
ui_test_write(int fd, const void *buffer, size_t size)
{
	assert(fd == STDOUT_FILENO);
	if (write_interrupt) { write_interrupt = 0; errno = EINTR; return -1; }
	if (write_failure) { errno = EPIPE; return -1; }
	if (write_zero) return 0;
	if (write_allowance == 0) { errno = EAGAIN; return -1; }
	if (size > write_chunk) size = write_chunk;
	if (size > write_allowance) size = write_allowance;
	assert(size < sizeof(output) - output_length);
	memcpy(output + output_length, buffer, size);
	output_length += size;
	write_allowance -= size;
	output[output_length] = '\0';
	return (ssize_t)size;
}

int
ui_test_fcntl(int fd, int command, ...)
{
	va_list ap;
	assert(fd == STDIN_FILENO || fd == STDOUT_FILENO);
	if (command == F_GETFL) {
		getfl_calls++;
		if (getfl_failure) { errno = EIO; return -1; }
		return fd == STDIN_FILENO ? fd_flags : stdout_fd_flags;
	}
	assert(command == F_SETFL);
	setfl_calls++;
	if (setfl_failure) { setfl_failure--; errno = EIO; return -1; }
	va_start(ap, command);
	if (fd == STDIN_FILENO) fd_flags = va_arg(ap, int);
	else stdout_fd_flags = va_arg(ap, int);
	va_end(ap);
	return 0;
}

int
ui_test_tcgetattr(int fd, struct termios *attributes)
{
	assert(fd == STDIN_FILENO);
	getterm_calls++;
	if (getterm_failure) { errno = EIO; return -1; }
	*attributes = current_termios;
	return 0;
}

int
ui_test_tcsetattr(int fd, int action, const struct termios *attributes)
{
	assert(fd == STDIN_FILENO && action == TCSAFLUSH);
	setterm_calls++;
	if (setterm_failure) { setterm_failure--; errno = EIO; return -1; }
	current_termios = *attributes;
	return 0;
}

/* Decode only the emitted trusted vocabulary, not arbitrary terminal escapes.
 * All SGR must close before newline; visible bytes/cells are checked separately.
 */
static int
decode_frame(char *plain, size_t size, const char *styled, int width)
{
	size_t used = 0;
	int cells = 0, rows = 0, sgr = 0;
	for (const char *p = styled; *p != '\0'; p++) {
		if (*p == '\033') {
			assert(p[1] == '[');
			p += 2;
			if (*p == 'H' || *p == 'J' || (*p == '2' && p[1] == 'J')) {
				if (*p == '2') p++;
				assert(rows == 0 && cells == 0);
				continue;
			}
			const char *begin = p;
			while ((*p >= '0' && *p <= '9') || *p == ';') p++;
			assert(*p == 'm' && p > begin);
			assert((p - begin == 1 && (*begin == '0' || *begin == '1')) ||
			    (p - begin == 2 && begin[0] == '3' && begin[1] >= '1' && begin[1] <= '3') ||
			    (p - begin == 4 && (memcmp(begin, "1;36", 4) == 0 ||
			        memcmp(begin, "4;36", 4) == 0)));
			sgr = p - begin == 1 && *begin == '0' ? 0 : 1;
			continue;
		}
		assert(used + 1 < size);
		plain[used++] = *p;
		if (*p == '\n') {
			assert(!sgr && cells <= width);
			rows++;
			cells = 0;
		} else {
			assert((unsigned char)*p >= 0x20 && (unsigned char)*p <= 0x7e);
			cells++;
		}
	}
	assert(!sgr && cells == 0);
	plain[used] = '\0';
	return rows;
}

static void
test_chrome(void)
{
	static const int dimensions[][2] = {{80,24}, {100,30}, {120,40}, {160,45}, {200,60}};
	static const char *const names[] = {"Traffic", "Networks", "Protocol", "Health", "Population"};
	struct analysis_result snapshot = {0}, before;
	struct live_source source = {0}, source_before;
	struct live_asn asn = {0}, asn_before;
	struct capture_schedule schedule_before;
	char plain[65536], selected[32];
	snapshot.sources = &source; snapshot.source_count = 1;
	snapshot.asns = &asn; snapshot.asn_count = 1;
	snapshot.requests = UINT64_MAX; snapshot.mode3_requests = 123;
	strlcpy(asn.org, "Org\033]0;bad\a\303\251", sizeof(asn.org));
	strlcpy(source.asn_org, asn.org, sizeof(source.asn_org));
	before = snapshot; source_before = source; asn_before = asn;
	published_analysis = &snapshot;
	capture_schedule.instant_qps = 123.75;
	schedule_before = capture_schedule;
	assert(setenv("TERM", "xterm-256color", 1) == 0);
	assert(unsetenv("NO_COLOR") == 0);
	live_stdout_tty = 1; output_mode = OUTPUT_AUTO; live_monochrome = live_help_visible = 0;
	for (size_t d = 0; d < sizeof(dimensions) / sizeof(dimensions[0]); d++) {
		terminal_width = dimensions[d][0]; terminal_height = dimensions[d][1];
		for (int page = 1; page <= 5; page++) {
			struct live_frame frame = {0};
			live_page = page; active_live_frame = &frame;
			live_page_header(names[page - 1], 0, 90061, 1);
			live_frame_printf("Organization: %s\n", asn.org);
			live_frame_printf("Embedded\nnewline\r\t\233 and \033[31m style\n");
			for (int row = 0; row < 100; row++) live_frame_printf("Fixture body row %d\n", row);
			live_frame_finish(&frame); active_live_frame = NULL;
			assert(!frame.failed && frame.data != NULL);
			assert(decode_frame(plain, sizeof(plain), frame.data, terminal_width) == terminal_height - 1);
			assert(strstr(plain, "ntpgeo " VERSION " | local ") == plain);
			assert(strstr(plain, "runtime 25:01:01\n") != NULL);
			assert(strstr(plain, "Organization: Org?]0;bad???\n") != NULL);
			assert(strstr(plain, "Embedded?newline??? and ?[31m style\n") != NULL);
			snprintf(selected, sizeof(selected), "[%d %s]", page, names[page - 1]);
			assert(strstr(plain, selected) != NULL);
			assert(strstr(plain, "1-5 Pages  Tab Next  ? Help  q Quit") != NULL);
			assert(strstr(frame.data, "\033[1;36m") != NULL);
			assert(strstr(frame.data, "\033]") == NULL);
			assert(strstr(frame.data, "\033[31m") == NULL);
			output_length = 0; write_chunk = 7; write_interrupt = 1;
			assert(live_frame_write(&frame) == 0);
			struct pollfd descriptor;
			while (live_output_pollfd(&descriptor)) {
				assert(descriptor.fd == STDOUT_FILENO && descriptor.events == POLLOUT);
				assert(live_output_dispatch(POLLOUT) >= 0);
			}
			assert(output_length == frame.length && memcmp(output, frame.data, frame.length) == 0);
			if (page <= 2) for (int tick = 0; tick < 20; tick++) {
				output_length = 0; write_chunk = sizeof(output);
				write_allowance = frame.length / 2;
				assert(live_frame_write(&frame) == 0);
				assert(output_length > 0 && output_length < frame.length);
				assert(live_output_pollfd(&descriptor));
				assert(live_output_dispatch(0) == 0);
				assert(output_length == frame.length / 2);
				write_allowance = SIZE_MAX;
				/* POLLOUT completes the current frame without another render. */
				assert(live_output_dispatch(POLLOUT) == 0);
				assert(!live_output_pollfd(&descriptor));
				assert(output_length == frame.length && memcmp(output, frame.data, frame.length) == 0);
			}
			free(frame.data);
		}
	}
	assert(memcmp(&snapshot, &before, sizeof(snapshot)) == 0);
	assert(memcmp(&source, &source_before, sizeof(source)) == 0);
	assert(memcmp(&asn, &asn_before, sizeof(asn)) == 0);
	assert(memcmp(&capture_schedule, &schedule_before, sizeof(capture_schedule)) == 0);
	published_analysis = NULL;
}

static void
test_output_disconnect(void)
{
	struct live_frame frame = {.data = "test", .length = 4};
	struct pollfd descriptor;
	static const short events[] = {POLLERR, POLLHUP, POLLNVAL};
	diagnostic_init(&diagnostic_events);
	for (size_t i = 0; i < 5; i++) {
		ui_output_destroy(&live_output); ui_output_init(&live_output);
		live_output_disabled = 0;
		assert(ui_output_submit(&live_output, frame.data, frame.length) == 0);
		if (i >= 3) { write_failure = i == 3; write_zero = i == 4; }
		assert(live_output_dispatch((short)(i < 3 ? events[i] : POLLOUT)) == -1);
		assert(live_output_disabled && !live_output_pollfd(&descriptor));
		assert(!ui_output_pending(&live_output) && live_output.write_failures == 1);
		assert(live_frame_write(&frame) == -1);
		assert(live_output_dispatch(POLLOUT) == -1);
		assert(live_output.write_failures == 1);
		write_failure = write_zero = 0;
	}
	assert(diagnostic_events.count == 5);
	diagnostic_destroy(&diagnostic_events);
	ui_output_destroy(&live_output); ui_output_init(&live_output);
	live_output_disabled = 0;
}

static void
test_capture_output_poll(void)
{
	struct live_frame frame = {.data = "\033[2J\033[HROW\nFOOTER\n"};
	struct capture_schedule before;
	int original_capture_fd = capture_io.selectable_fd;
	frame.length = strlen(frame.data);
	diagnostic_init(&diagnostic_events);
	ui_output_destroy(&live_output); ui_output_init(&live_output);
	live_output_disabled = live_tty_enabled = stop_requested = 0;
	live_redraw_requested = resize_requested = 0;
	capture_io.selectable_fd = 99;
	capture_schedule_init(&capture_schedule, clock_ns, 0);
	capture_schedule.service_deadline = clock_ns + CAPTURE_SERVICE_NS;
	capture_schedule.redraw_deadline = clock_ns + RATE_SAMPLE_NS;
	before = capture_schedule;
	poll_capture_events = POLLIN; poll_output_events = POLLOUT;
	output_length = 0; write_chunk = sizeof(output); write_allowance = 4;
	assert(live_frame_write(&frame) == 0 && output_length == 4);
	write_allowance = SIZE_MAX;
	/* Exercise the same readiness step used by run_capture(), before redraw. */
	assert(capture_poll_ready(1) == 1 && poll_stdout_seen == 1);
	assert(!ui_output_pending(&live_output) && output_length == frame.length);
	assert(memcmp(output, frame.data, frame.length) == 0);
	assert(memcmp(&before, &capture_schedule, sizeof(before)) == 0);
	assert(capture_poll_ready(1) == 1 && poll_stdout_seen == 0);
	output_length = 0; write_allowance = 4;
	assert(live_frame_write(&frame) == 0);
	write_allowance = SIZE_MAX; poll_interrupt = 1;
	assert(capture_poll_ready(1) == 0 && output_length == 4);
	assert(ui_output_pending(&live_output)); /* Discard stale stdout revents after EINTR. */
	assert(capture_poll_ready(1) == 1 && output_length == frame.length);
	output_length = 0; write_allowance = 4;
	assert(live_frame_write(&frame) == 0);
	poll_output_events = POLLHUP;
	assert(capture_poll_ready(1) == 1 && live_output_disabled);
	assert(!ui_output_pending(&live_output) && diagnostic_events.count == 1);
	live_redraw_requested = resize_requested = 1;
	capture_schedule.redraw_deadline = 0;
	poll_capture_events = 0;
	assert(capture_poll_ready(1) == 0 && poll_stdout_seen == 0 && poll_timeout_seen > 0);
	assert(output_length == 4 && diagnostic_events.count == 1);
	assert(live_frame_write(&frame) == -1);
	assert(capture_poll_ready(1) == 0 && diagnostic_events.count == 1);
	write_allowance = SIZE_MAX;
	capture_io.selectable_fd = original_capture_fd;
	live_output_disabled = live_redraw_requested = resize_requested = 0;
	diagnostic_destroy(&diagnostic_events);
}

static void
test_capabilities_help(void)
{
	char plain[65536];
	terminal_width = 80; terminal_height = 24;
	for (int mode = 0; mode <= 6; mode++) {
		live_stdout_tty = mode == 2 ? 0 : 1;
		output_mode = mode == 1 ? OUTPUT_PLAIN : OUTPUT_AUTO;
		live_monochrome = mode == 6;
		assert(setenv("TERM", mode == 3 ? "dumb" : "xterm", 1) == 0);
		assert(unsetenv("NO_COLOR") == 0);
		if (mode == 4 || mode == 5) assert(setenv("NO_COLOR", mode == 4 ? "" : "1", 1) == 0);
		for (int page = 1; page <= 5; page++) {
			struct live_frame frame = {0};
			live_page = page; live_help_visible = 1; active_live_frame = &frame;
			live_help_page(); live_frame_finish(&frame); active_live_frame = NULL;
			assert(!frame.failed);
			assert(decode_frame(plain, sizeof(plain), frame.data, 80) == 23);
			assert(strstr(plain, "Page ") != NULL && strstr(plain, "/5 | Help\n") != NULL);
			assert(strstr(plain, "Use 1-5 to open a page.") != NULL);
			assert(strstr(plain, "1-5 Pages  Tab Next  ? Help  q Quit") != NULL);
			assert(strstr(frame.data, "\033[1;36m") != NULL ? mode == 0 : mode != 0);
			if (mode >= 1 && mode <= 3) assert(strchr(frame.data, '\033') == NULL);
			if (page == 1) assert(strstr(plain, "Traffic shows the NTP requests") != NULL);
			if (page == 2) assert(strstr(plain, "Networks groups traffic by autonomous system number") != NULL);
			if (page == 3) assert(strstr(plain, "Protocol describes the NTP versions") != NULL);
			if (page == 4) assert(strstr(plain, "Health reports whether capture") != NULL);
			if (page == 5) assert(strstr(plain, "Population describes retained source addresses") != NULL);
			free(frame.data);
		}
	}
	live_help_visible = live_monochrome = 0;
	live_stdout_tty = 1; output_mode = OUTPUT_AUTO;
	assert(unsetenv("NO_COLOR") == 0 && setenv("TERM", "xterm", 1) == 0);
	assert(ui_presentation_row_style(4, "Health: OK") == UI_STYLE_HEALTHY);
	assert(ui_presentation_row_style(4, "Health: WAITING/UNKNOWN") == UI_STYLE_WARNING);
	assert(ui_presentation_row_style(4, "Health: LOSS/FAILURE") == UI_STYLE_FAILURE);
	assert(ui_presentation_row_style(2, "Health: OK") == UI_STYLE_NONE);
	assert(ui_presentation_row_style(4, "Organization: health=OK;") == UI_STYLE_NONE);
	assert(ui_presentation_row_style(2, "Rank ASN Country Network") == UI_STYLE_HEADING);
	assert(ui_presentation_row_style(2, "  Rank ASN Country Network") == UI_STYLE_HEADING);
	assert(ui_presentation_row_style(3, "Version Headers Data pkts Tracked pkts Sources Pkts/src Data%") == UI_STYLE_HEADING);
	assert(ui_presentation_row_style(3, "Mode Headers Header%") == UI_STYLE_HEADING);
	assert(ui_presentation_row_style(4, "Metric Current Peak") == UI_STYLE_HEADING);
	assert(ui_presentation_row_style(5, "Window Active New Returning") == UI_STYLE_HEADING);
	assert(ui_presentation_row_style(5, "Mode3 bucket Sources Src%") == UI_STYLE_HEADING);
	assert(ui_presentation_row_style(5, "Accepted interval range Count") == UI_STYLE_HEADING);
	for (int state = 0; state < 3; state++) {
		static const char *const labels[] = {"OK", "WAITING/UNKNOWN", "LOSS/FAILURE"};
		static const char *const sgr[] = {"\033[32m", "\033[33m", "\033[31m"};
		struct live_frame frame = {0};
		live_page = 4; active_live_frame = &frame;
		live_page_header("Capture health", 0, 0, 0);
			live_frame_printf("Health: %s\n", labels[state]);
		live_frame_finish(&frame); active_live_frame = NULL;
		assert(strstr(frame.data, sgr[state]) != NULL);
		assert(decode_frame(plain, sizeof(plain), frame.data, 80) == 23);
		free(frame.data);
	}
}

static void
feed(const char *keys, size_t length)
{
	assert(length <= sizeof(input));
	memcpy(input, keys, length);
	input_length = length; input_position = 0;
}

static void
test_keys(void)
{
	struct capture_schedule before = capture_schedule;
	struct analysis_result snapshot = {0}, snapshot_before;
	published_analysis = &snapshot; snapshot_before = snapshot;
	live_tty_enabled = 1; live_page = 1;
	live_help_visible = live_monochrome = 0;
	memset(&live_key_decoder, 0, sizeof(live_key_decoder));
	memset(input, '\t', 4201); memcpy(input + 4201, "C5", 2);
	input_length = 4203; input_position = 0;
	live_keyboard_poll(); assert(input_position == 4096 && live_page == 2 && !live_monochrome);
	live_keyboard_poll(); assert(input_position == input_length && live_page == 5 && live_monochrome);
	feed("1?", 2); live_keyboard_poll(); assert(live_page == 1 && live_help_visible);
	static const char arrow[] = "\033[1;5C";
	for (size_t i = 0; i < sizeof(arrow) - 1; i++) {
		feed(arrow + i, 1); clock_ns += 10000000ULL; live_keyboard_poll();
		assert(live_help_visible == (i + 1 == sizeof(arrow) - 1));
	}
	assert(live_page == 2);
	feed("\033O", 2); live_keyboard_poll(); assert(live_page == 2 && !live_help_visible);
	feed("D", 1); live_keyboard_poll(); assert(live_page == 1 && live_help_visible);
	feed("\033[Z", 3); live_keyboard_poll(); assert(live_page == 5);
	feed("\033[C\033OD", 6); read_chunk = 1; live_keyboard_poll(); read_chunk = sizeof(input);
	assert(live_page == 5 && live_help_visible);
	feed("\033", 1); live_keyboard_poll(); assert(!live_help_visible);
	feed("", 0); clock_ns += 100000000ULL; live_keyboard_poll(); assert(!live_help_visible);
	feed("?\033[", 3); live_keyboard_poll(); assert(!live_help_visible);
	feed("", 0); clock_ns += 150000000ULL; live_keyboard_poll();
	feed("2", 1); live_keyboard_poll(); assert(live_page == 2 && !live_help_visible);
	feed("??", 2); live_keyboard_poll(); assert(!live_help_visible);
	feed("\033X5", 3); live_keyboard_poll(); assert(live_page == 5);
	live_page = 1; country_view = traffic_rates_view = 0;
	live_key('r'); assert(traffic_rates_view); live_key('v'); assert(!traffic_rates_view && country_view == 1);
	live_key('v'); assert(country_view == 2); live_key('v'); assert(country_view == 0);
	live_page = 2; asn_view = 0;
	live_key('v'); assert(asn_view == 1); live_key('v'); live_key('v'); assert(asn_view == 0);
	cached_asn_count = 100; asn_detail_visible = 0; asn_row_offset = 5;
	feed("\033[A", 3); live_keyboard_poll(); assert(asn_row_offset == 4);
	feed("\033[B", 3); live_keyboard_poll(); assert(asn_row_offset == 5);
	feed("\033[5~", 4); live_keyboard_poll(); assert(asn_row_offset == 0);
	feed("\033[6~", 4); live_keyboard_poll(); assert(asn_row_offset > 0);
	cached_asn_count = 0;
	live_page = 1; traffic_rates_view = country_view = traffic_detail_view = 0;
	traffic_row_count = 100; traffic_row_offset = 5;
	feed("\033[A", 3); live_keyboard_poll(); assert(traffic_row_offset == 4);
	feed("\033[B", 3); live_keyboard_poll(); assert(traffic_row_offset == 5);
	feed("\033[5~", 4); live_keyboard_poll(); assert(traffic_row_offset == 0);
	feed("\033[6~", 4); live_keyboard_poll(); assert(traffic_row_offset > 0);
	traffic_row_count = 0;
	live_page = 2;
	static const unsigned char sorts[] = {'s', 'P', 'S', 'a', 'r'};
	static const enum asn_sort_mode modes[] = {ASN_SORT_SOURCES, ASN_SORT_PACKETS,
	    ASN_SORT_SHARE, ASN_SORT_ACTIVE5, ASN_SORT_PACKET_SOURCE};
	for (size_t i = 0; i < sizeof(sorts); i++) {
		cached_asn_count = 10; top_cache_time = 123;
		live_key(sorts[i]); assert(asn_sort_mode == modes[i] && !cached_asn_count && !top_cache_time);
	}
	live_page = 3; ntp_view = 0;
	for (int i = 1; i <= 4; i++) { live_key('v'); assert(ntp_view == i % 4); }
	live_page = 5; population_bucket_view = population_poll_view = population_model_view = 0;
	live_key('b'); assert(population_bucket_view);
	live_key('p'); assert(!population_bucket_view && population_poll_view == 1);
	live_key('p'); assert(population_poll_view == 2); live_key('p'); assert(!population_poll_view);
	live_key('m'); assert(population_model_view); live_key('b'); assert(!population_model_view);
	stop_requested = 0; live_help_visible = 1;
	feed("\033[q", 3); live_keyboard_poll(); assert(stop_requested);
	stop_requested = 0; feed("\003", 1); live_keyboard_poll(); assert(stop_requested);
	stop_requested = 0; live_help_visible = live_monochrome = 0;
	live_tty_enabled = 0;
	assert(memcmp(&capture_schedule, &before, sizeof(before)) == 0);
	assert(memcmp(&snapshot, &snapshot_before, sizeof(snapshot)) == 0);
	published_analysis = NULL;
}

static void
test_terminal_restore(void)
{
	memset(&original_termios, 0, sizeof(original_termios));
	original_termios.c_iflag = ICRNL;
	original_termios.c_oflag = OPOST | ONLCR;
	original_termios.c_lflag = ISIG | ICANON | ECHO;
	original_termios.c_cflag = CS8;
	live_stdin_tty = live_stdout_tty = 1; output_mode = OUTPUT_AUTO;
	assert(setenv("TERM", "xterm", 1) == 0);
	for (int nonblock = 0; nonblock <= 1; nonblock++) {
		int original_flags = O_RDONLY | O_APPEND | (nonblock ? O_NONBLOCK : 0);
		current_termios = original_termios; fd_flags = stdout_fd_flags = original_flags;
		getfl_calls = setfl_calls = getterm_calls = setterm_calls = 0;
		assert(live_terminal_setup() == 0 && live_tty_saved && live_tty_enabled);
		assert(fd_flags == (original_flags | O_NONBLOCK));
		assert(current_termios.c_oflag == original_termios.c_oflag);
		assert(live_terminal_setup() == 0 && getfl_calls == 2 && getterm_calls == 1);
		live_terminal_restore();
		assert(!live_tty_saved && !live_tty_enabled && fd_flags == original_flags && stdout_fd_flags == original_flags);
		assert(memcmp(&current_termios, &original_termios, sizeof(current_termios)) == 0);
		unsigned int restores = setfl_calls;
		live_terminal_restore(); assert(setfl_calls == restores);
	}
	for (int failure = 0; failure < 4; failure++) {
		current_termios = original_termios; fd_flags = stdout_fd_flags = O_RDONLY | O_APPEND;
		getterm_failure = failure == 0; getfl_failure = failure == 1;
		setterm_failure = failure == 2; setfl_failure = failure == 3;
		assert(live_terminal_setup() == -1 && !live_tty_saved && !live_tty_enabled);
		assert(fd_flags == (O_RDONLY | O_APPEND));
		assert(memcmp(&current_termios, &original_termios, sizeof(current_termios)) == 0);
		getterm_failure = getfl_failure = setterm_failure = setfl_failure = 0;
	}
	for (int mode = 0; mode < 4; mode++) {
		live_stdin_tty = mode != 0; live_stdout_tty = mode != 1;
		output_mode = mode == 2 ? OUTPUT_PLAIN : OUTPUT_AUTO;
		assert(setenv("TERM", mode == 3 ? "dumb" : "xterm", 1) == 0);
		unsigned int calls = getterm_calls;
		assert(live_terminal_setup() == 0 && !live_tty_enabled && getterm_calls == calls);
	}
}

static void
test_original_and_cells(void)
{
	char out[128], guarded[128], source[] = "Org\033\n\303\251\\";
	char before[sizeof(source)];
	memcpy(before, source, sizeof(source));
	const char *expected = "Org\\x1B\\x0A\\xC3\\xA9\\\\";
	assert(ui_format_original(out, sizeof(out), source) == strlen(expected));
	assert(strcmp(out, expected) == 0 && memcmp(source, before, sizeof(source)) == 0);
	assert(ui_format_original(NULL, 0, source) == strlen(expected));
	for (size_t size = 1; size <= strlen(expected) + 2; size++) {
		memset(guarded, 'X', sizeof(guarded));
		assert(ui_format_original(guarded + 1, size, source) == strlen(expected));
		assert(guarded[0] == 'X' && guarded[size + 1] == 'X');
		assert(strlen(guarded + 1) < size);
		if (size > strlen(expected)) assert(strcmp(guarded + 1, expected) == 0);
		else if (size > 1) assert(guarded[strlen(guarded + 1)] == '.');
	}
	assert(ui_format_original(out, 5, "ABCD") == 4 && strcmp(out, "ABCD") == 0);
	assert(ui_format_original(out, 8, "A\033BCD") == 8 && strcmp(out, "A...") == 0);
	assert(ui_format_field(out, sizeof(out), "Exact", 5, 0) == 5 && strcmp(out, "Exact") == 0);
	assert(ui_format_field(out, sizeof(out), "Important Org", 8, 0) == 8 && strcmp(out, "Impor...") == 0);
	assert(ui_format_sanitize(out, sizeof(out), source) == strlen(source));
	assert(strcmp(out, "Org????\\") == 0);
}

static void
test_page1(void)
{
	static const int dimensions[][2] = {{80,24}, {100,30}, {120,40}, {160,45}, {200,60}};
	static const char ipv6[] = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
	struct analysis_result snapshot = {0}, before;
	struct live_source sources[3] = {{0}}, sources_before[3];
	struct live_asn asns[3] = {{0}}, asns_before[3];
	struct row countries[3] = {{0}}, countries_before[3];
	struct capture_schedule schedule_before;
	char plain[65536], cells[6][128];
	uint64_t diagnostics[10] = {0};
	assert(strcmp(ui_country_name("US"), "United States") == 0);
	assert(strcmp(ui_country_name("DE"), "Germany") == 0);
	assert(strcmp(ui_country_name("AZ"), "Azerbaijan") == 0);
	assert(strcmp(ui_country_name("YE"), "Yemen") == 0);
	assert(strcmp(ui_country_name("MM"), "Myanmar") == 0);
	assert(strcmp(ui_country_name("SN"), "Senegal") == 0);
	assert(strcmp(ui_country_name("ZM"), "Zambia") == 0);
	assert(strcmp(ui_country_name("TJ"), "Tajikistan") == 0);
	assert(strcmp(ui_country_name("KH"), "Cambodia") == 0);
	assert(strcmp(ui_country_name("SY"), "Syria") == 0);
	assert(strcmp(ui_country_name("LA"), "Laos") == 0);
	assert(strcmp(ui_country_name("LK"), "Sri Lanka") == 0);
	assert(strcmp(ui_country_name("NP"), "Nepal") == 0);
	assert(strcmp(ui_country_name("VI"), "U.S. Virgin Islands") == 0);
	assert(strcmp(ui_country_name("MO"), "Macau") == 0);
	assert(strcmp(ui_country_name("AL"), "Albania") == 0);
	assert(strcmp(ui_country_name("AM"), "Armenia") == 0);
	assert(strcmp(ui_country_name("BA"), "Bosnia and Herzegovina") == 0);
	assert(strcmp(ui_country_name("BN"), "Brunei") == 0);
	assert(strcmp(ui_country_name("CR"), "Costa Rica") == 0);
	assert(strcmp(ui_country_name("CY"), "Cyprus") == 0);
	assert(strcmp(ui_country_name("DO"), "Dominican Republic") == 0);
	assert(strcmp(ui_country_name("EC"), "Ecuador") == 0);
	assert(strcmp(ui_country_name("ET"), "Ethiopia") == 0);
	assert(strcmp(ui_country_name("GE"), "Georgia") == 0);
	assert(strcmp(ui_country_name("KG"), "Kyrgyzstan") == 0);
	assert(strcmp(ui_country_name("MC"), "Monaco") == 0);
	assert(strcmp(ui_country_name("MN"), "Mongolia") == 0);
	assert(strcmp(ui_country_name("SD"), "Sudan") == 0);
	assert(strcmp(ui_country_name("SK"), "Slovakia") == 0);
	assert(strcmp(ui_country_name("UZ"), "Uzbekistan") == 0);
	assert(strcmp(ui_country_name("VU"), "Vanuatu") == 0);
	assert(strcmp(ui_country_name("AF"), "Afghanistan") == 0);
	assert(strcmp(ui_country_name("BO"), "Bolivia") == 0);
	assert(strcmp(ui_country_name("GT"), "Guatemala") == 0);
	assert(strcmp(ui_country_name("HN"), "Honduras") == 0);
	assert(strcmp(ui_country_name("PS"), "Palestine") == 0);
	assert(strcmp(ui_country_name("SI"), "Slovenia") == 0);
	assert(strcmp(ui_country_name("TZ"), "Tanzania") == 0);
	assert(strcmp(ui_country_name("UG"), "Uganda") == 0);
	assert(strcmp(ui_country_name("AD"), "Andorra") == 0);
	assert(strcmp(ui_country_name("SS"), "South Sudan") == 0);
	assert(strcmp(ui_country_name("VG"), "British Virgin Islands") == 0);
	assert(strcmp(ui_country_name("ZW"), "Zimbabwe") == 0);
	assert(strcmp(ui_country_name("IY"), "IY") == 0);
	assert(strcmp(ui_country_name("ZZ"), "ZZ") == 0);
	assert(strcmp(ui_country_name("??"), "Unknown") == 0);
	snapshot.sources = sources; snapshot.asns = asns;
	snapshot.start_ns = 1000000000ULL; snapshot.asof_ns = 1001000000000ULL;
	snapshot.rates[0].current_count = 2500; snapshot.rates[0].total = 500000;
	snapshot.rates[0].counts[0] = 150000; snapshot.rates[0].counts[1] = 750000;
	snapshot.rates[0].peak_minute = 180000; snapshot.rates[0].peak_tick = 800;
	clock_ns = snapshot.asof_ns + 100000000ULL;
	capture_schedule.instant_qps = 12345.6;
	schedule_before = capture_schedule;
	strlcpy(sources[0].text, ipv6, sizeof(sources[0].text));
	strlcpy(sources[1].text, "192.0.2.123", sizeof(sources[1].text));
	strlcpy(sources[2].text, "2001:db8::1", sizeof(sources[2].text));
	const char *codes[] = {"US", "DE", "ZZ"};
	for (int i = 0; i < 3; i++) {
		strlcpy(sources[i].country, codes[i], sizeof(sources[i].country));
		strlcpy(sources[i].asn_org, "Org\033]0;unsafe\a\303\251\\raw", sizeof(sources[i].asn_org));
		sources[i].asn = i == 0 ? 64500 : i == 1 ? UINT32_MAX : 0;
		asns[i].asn = sources[i].asn;
		strlcpy(asns[i].org, sources[i].asn_org, sizeof(asns[i].org));
		strlcpy(countries[i].country, codes[i], CODELEN);
		strlcpy(snapshot.countries[i].code, codes[i], CODELEN);
	}
	sources[2].asn_org[0] = asns[2].org[0] = '\0';
	for (int state = 0; state < 3; state++) {
		snapshot.rates[0].current_count = state == 0 ? 0 : 2500;
		snapshot.rates[0].total = state == 0 ? 0 : 500000;
		snapshot.rates[0].counts[0] = state == 0 ? 0 : 150000;
		snapshot.rates[0].counts[1] = state == 0 ? 0 : 750000;
		snapshot.rates[0].peak_minute = state == 0 ? 0 : 180000;
		snapshot.rates[0].peak_tick = state == 0 ? 0 : 800;
		snapshot.requests = state == 2 ? UINT64_MAX : state == 1 ? 1000000 : 0;
		snapshot.mode3_requests = state == 2 ? UINT64_MAX : state == 1 ? 500000 : 0;
		snapshot.source_count = snapshot.asn_count = state == 0 ? 0 : 3;
		snapshot.source_total = state == 2 ? UINT64_MAX : snapshot.source_count;
		snapshot.country_count = state == 0 ? 0 : 3;
		snapshot.country_top2 = snapshot.country_top5 = snapshot.requests;
		diagnostics[3] = snapshot.source_total; diagnostics[4] = state == 2 ? 7 : 0;
		for (int i = 0; i < 3; i++) {
			countries[i].count = state == 2 ? UINT64_MAX : state == 0 ? 0 : 1000;
			countries[i].sources = state == 2 ? UINT64_MAX : state == 0 ? 0 : 2;
			countries[i].requests_mode3 = state == 2 ? UINT64_MAX : state == 0 ? 0 : 10;
			countries[i].pct = snapshot.requests ? ((double)countries[i].count * 100.0) / (double)snapshot.requests : 0.0;
			sources[i].packets = countries[i].count;
			snapshot.countries[i].total = countries[i].count;
			for (int v = 1; v < NTP_VERSION_MAX; v++) {
				snapshot.country_stats[i].versions.packets[v] = countries[i].count;
				snapshot.country_stats[i].versions.sources[v] = countries[i].sources;
			}
			snapshot.country_stats[i].validation.outcomes[0] = countries[i].count;
			snapshot.country_stats[i].validation.outcomes[3] = state == 2 ? UINT64_MAX : state == 0 ? 0 : 3;
		}
		memcpy(&before, &snapshot, sizeof(before));
		memcpy(sources_before, sources, sizeof(sources)); memcpy(asns_before, asns, sizeof(asns));
		memcpy(countries_before, countries, sizeof(countries));
		for (size_t d = 0; d < sizeof(dimensions) / sizeof(dimensions[0]); d++) {
			terminal_width = dimensions[d][0]; terminal_height = dimensions[d][1];
			for (int mono = 0; mono < 2; mono++) {
				live_page = 1; output_mode = OUTPUT_AUTO; live_stdout_tty = 1; live_monochrome = mono;
				for (int detail = 0; detail < 4; detail++) {
					struct live_frame frame = {0};
					traffic_detail_view = detail; traffic_detail_offset = 0; active_live_frame = &frame;
					render_page1_primary(&snapshot, countries, state == 0 ? 0 : 3,
					    sources, (int)snapshot.source_count, snapshot.requests, snapshot.mode3_requests,
					    1000.0, capture_schedule.instant_qps, terminal_width >= 110, diagnostics);
					/* Do not let the terminal finalizer hide row-budget mistakes. */
					assert(page1_rows(&frame) <= terminal_height - 2);
					for (const char *line = frame.data, *end; (end = strchr(line, '\n')) != NULL; line = end + 1)
						assert(end - line <= terminal_width);
					live_frame_finish(&frame); active_live_frame = NULL;
					assert(!frame.failed && decode_frame(plain, sizeof(plain), frame.data, terminal_width) == terminal_height - 1);
					assert(strstr(plain, "d ") != NULL);
					if (detail == 0) {
						assert(strstr(plain, "REQUESTS (UDP123) ") != NULL && strstr(plain, "SOURCES (retained) ") != NULL);
						assert(strstr(plain, state == 0 ? "RATE (last 1s) 0.0/s" : "RATE (last 1s) 2.5K/s") != NULL);
						assert(strstr(plain, state == 0 ? "RATE (session avg) 0.0/s" : "RATE (session avg) 500.0/s") != NULL);
						assert(strstr(plain, "DATA rate (last 1s) 12.3K/s") != NULL);
						assert(strstr(plain, "Countries omitted ") != NULL && strstr(plain, "Source rows omitted ") != NULL);
						if (state != 0) assert(strstr(plain, ipv6) != NULL);
						if (state == 2) {
							assert(strstr(plain, "18,446,744,073,709,551,615") != NULL);
							assert(strstr(plain, "Partial source snapshot 3 | retained 18,446,744,073,709,551,615") != NULL);
							assert(strstr(plain, "allocation loss") != NULL);
						}
					} else if (detail == 1) {
						assert(strstr(plain, "GeoIP unknown LOOKUP diagnostic") != NULL);
						assert(strstr(plain, "ASN malformed database rows") != NULL);
						assert(strstr(plain, "Country top2 data ") != NULL);
					} else if (detail == 2 && state != 0) {
						assert(strstr(plain, ipv6) != NULL);
						assert(strstr(plain, "\\x1B]0;unsafe\\x07\\xC3\\xA9\\\\raw") != NULL);
					} else if (detail == 3 && state != 0) assert(strstr(plain, "United States") != NULL);
					free(frame.data);
				}
			}
			for (int view = 1; view <= 3; view++) {
				struct live_frame frame = {0};
				traffic_detail_view = 0; traffic_detail_offset = 0; active_live_frame = &frame;
				if (view == 3) render_live_rates_page(&snapshot);
				else { country_view = view; render_country_alternate(&snapshot); }
				assert(page1_rows(&frame) <= terminal_height - 2);
				for (const char *line = frame.data, *end; (end = strchr(line, '\n')) != NULL; line = end + 1)
					assert(end - line <= terminal_width);
				live_frame_finish(&frame); active_live_frame = NULL;
				assert(!frame.failed && decode_frame(plain, sizeof(plain), frame.data, terminal_width) == terminal_height - 1);
				assert(strstr(plain, "Rows ") != NULL);
				free(frame.data);
			}
		}
		assert(memcmp(&snapshot, &before, sizeof(before)) == 0);
		assert(memcmp(sources, sources_before, sizeof(sources)) == 0);
		assert(memcmp(asns, asns_before, sizeof(asns)) == 0);
		assert(memcmp(countries, countries_before, sizeof(countries)) == 0);
		assert(memcmp(&capture_schedule, &schedule_before, sizeof(schedule_before)) == 0);
	}
	terminal_width = 80; terminal_height = 24; live_monochrome = 0; live_page = 1;
	for (size_t index = 1; index < 3; index++) {
		struct live_frame frame = {0};
		traffic_detail_view = 2; traffic_detail_offset = index; active_live_frame = &frame;
		render_page1_primary(&snapshot, countries, 3, sources, 3, snapshot.requests,
		    snapshot.mode3_requests, 1000.0, capture_schedule.instant_qps, 0, diagnostics);
		live_frame_finish(&frame); active_live_frame = NULL;
		assert(decode_frame(plain, sizeof(plain), frame.data, 80) == 23);
		assert(strstr(plain, index == 1 ? "ASN 4294967295" : "ASN unknown") != NULL);
		if (index == 2) assert(strstr(plain, "Organization unavailable: empty stored text.") != NULL);
		free(frame.data);
	}
	/* Every activity window stays accessible when full-width counters require
	 * folded rows; brackets scroll presentation only, not the snapshot. */
	for (int i = 0; i < OBS_WINDOWS; i++) {
		snapshot.active_windows[i] = UINT64_MAX;
		snapshot.new_windows[i] = UINT64_C(9223372036854775807);
	}
	snapshot.asof_ns = 4001000000000ULL; clock_ns = snapshot.asof_ns + 100000000ULL;
	memcpy(&before, &snapshot, sizeof(before));
	{
		struct live_frame frame = {0};
		traffic_detail_view = 0; traffic_detail_offset = SIZE_MAX; active_live_frame = &frame;
		render_live_rates_page(&snapshot); live_frame_finish(&frame); active_live_frame = NULL;
		assert(decode_frame(plain, sizeof(plain), frame.data, 80) == 23);
		assert(strstr(plain, "60m") != NULL && strstr(plain, "18,446,744,073,709,551,615") != NULL);
		assert(strstr(plain, "9,223,372,036,854,775,807") != NULL && strstr(plain, "Returning") != NULL);
		assert(strstr(plain, "Returning 9,223,372,036,854,775,808") != NULL);
		assert(memcmp(&snapshot, &before, sizeof(before)) == 0);
		free(frame.data);
	}
	{
		struct live_frame frame = {0};
		uint64_t empty[10] = {0};
		traffic_detail_offset = 0; active_live_frame = &frame;
		render_page1_primary(NULL, NULL, 0, NULL, 0, 0, 0, 0.0, 0.0, 0, empty);
		live_frame_finish(&frame); active_live_frame = NULL;
		assert(decode_frame(plain, sizeof(plain), frame.data, 80) == 23);
		assert(strstr(plain, "RATE (last 1s) N/A") != NULL && strstr(plain, "RATE (session avg) N/A") != NULL);
		assert(strstr(plain, "Source rows N/A: awaiting immutable snapshot") != NULL);
		free(frame.data);
	}
	/* Address clipping is marked only when other columns really cannot yield
	 * sufficient cells; exact numeric fields still fit in this narrow viewport. */
	{
		struct live_frame frame = {0};
		terminal_width = 40; terminal_height = 40; active_live_frame = &frame;
		render_page1_primary(&snapshot, countries, 3, sources, 3, snapshot.requests,
		    snapshot.mode3_requests, 1000.0, capture_schedule.instant_qps, 0, diagnostics);
		live_frame_finish(&frame); active_live_frame = NULL;
		assert(decode_frame(plain, sizeof(plain), frame.data, 40) == 39);
		assert(strstr(plain, "ffff:ffff:...") != NULL);
		assert(strstr(plain, "18,446,744,073,709,551,615") != NULL);
		free(frame.data); terminal_width = 80; terminal_height = 24;
	}
	page1_country_cells(&countries[0], 0, 1, cells); assert(strcmp(cells[4], "N/A") == 0);
	page1_source_cells(&sources[2], snapshot.requests, cells); assert(strcmp(cells[2], "unknown") == 0);
	traffic_detail_view = 0; traffic_detail_offset = 0; country_view = traffic_rates_view = 0;
	live_monochrome = 0; live_page = 1;
	live_key('d'); assert(traffic_detail_view == 1); live_key('d'); assert(traffic_detail_view == 2);
	live_key(']'); assert(traffic_detail_offset == 1); live_key('['); assert(traffic_detail_offset == 0);
	live_key('d'); assert(traffic_detail_view == 3); live_key('d'); assert(traffic_detail_view == 0);
	live_key('d'); live_key('r'); assert(traffic_detail_view == 0 && traffic_rates_view);
	live_key(']'); assert(traffic_detail_offset == 1); live_key('v'); assert(!traffic_rates_view && country_view == 1 && !traffic_detail_offset);
	country_view = traffic_rates_view = traffic_detail_view = 0;
}

static void
test_country_display_names(void)
{
	static const char *const codes[] = {"NO", "JO", "TN", "LB", "IQ", "QA", "BH", "BT", "OM", "CN"};
	static const char *const names[] = {"Norway", "Jordan", "Tunisia", "Lebanon", "Iraq", "Qatar", "Bahrain", "Bhutan", "Oman", "China"};
	for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); i++)
		assert(strcmp(ui_country_name(codes[i]), names[i]) == 0);
	struct analysis_result snapshot = {0}, before;
	struct row rows[2] = {{0}}, rows_before[2];
	uint64_t diagnostics[10] = {0};
	char plain[65536];
	strlcpy(rows[0].country, "NO", CODELEN); strlcpy(rows[1].country, "CN", CODELEN);
	for (int i = 0; i < 2; i++) rows[i].count = rows[i].sources = rows[i].requests_mode3 = UINT64_MAX;
	snapshot.start_ns = 1000000000ULL; snapshot.asof_ns = 1001000000000ULL;
	snapshot.requests = UINT64_MAX;
	memcpy(&before, &snapshot, sizeof(before)); memcpy(rows_before, rows, sizeof(rows));
	live_page = 1; traffic_detail_view = traffic_rates_view = country_view = 0;
	traffic_row_offset = 0;
	output_mode = OUTPUT_PLAIN; live_stdout_tty = 0;
	for (int narrow = 0; narrow < 2; narrow++) {
		struct live_frame frame = {0}; terminal_width = narrow ? 30 : 120; terminal_height = 40;
		active_live_frame = &frame;
		render_page1_primary(&snapshot, rows, 2, NULL, 0, snapshot.requests, 0, 1000.0, 0, !narrow, diagnostics);
		live_frame_finish(&frame); active_live_frame = NULL;
		assert(decode_frame(plain, sizeof(plain), frame.data, terminal_width) == 39);
		if (!narrow) assert(strstr(plain, "Norway") != NULL && strstr(plain, "China") != NULL);
		else {
			assert(strstr(plain, "Norway") != NULL && strstr(plain, "China") != NULL);
			assert(strstr(plain, "Lower-priority columns omitted") != NULL);
		}
		free(frame.data);
	}
	/* When summary rows cannot fit, country details must still expose both identities. */
	for (size_t i = 0; i < 2; i++) {
		struct live_frame frame = {0};
		traffic_detail_view = 3; traffic_detail_offset = i; traffic_detail_scroll = 0;
		active_live_frame = &frame;
		render_page1_primary(&snapshot, rows, 2, NULL, 0, snapshot.requests, 0, 1000.0, 0, 0, diagnostics);
		live_frame_finish(&frame); active_live_frame = NULL;
		assert(decode_frame(plain, sizeof(plain), frame.data, terminal_width) == 39);
		assert(strstr(plain, i == 0 ? "Norway" : "China") != NULL);
		assert(strstr(plain, "18,446,744,073,709,551,615") != NULL);
		free(frame.data);
	}
	traffic_detail_view = 0; traffic_detail_offset = traffic_detail_scroll = 0;
	assert(memcmp(&snapshot, &before, sizeof(snapshot)) == 0 && memcmp(rows, rows_before, sizeof(rows)) == 0);
}

static void
test_page2(void)
{
	static const int sizes[][2] = {{80,24}, {100,30}, {120,40}, {160,45}, {200,60}};
	static const uint32_t ids[] = {64498, 64505, 64504, 64503, 64497, 64496, 64499, UINT32_MAX};
	static const enum asn_sort_mode sorts[] = {ASN_SORT_SOURCES, ASN_SORT_PACKETS,
	    ASN_SORT_SHARE, ASN_SORT_ACTIVE5, ASN_SORT_PACKET_SOURCE};
	struct analysis_result snapshot = {0}, before;
	struct live_asn asns[8] = {{0}}, asns_before[8], cache_before[8];
	struct live_source source = {0}, source_before;
	struct capture_schedule schedule_before = capture_schedule;
	char plain[65536], cells[9][128], escaped[1024], joined[1024];
	uint64_t total = 0;
	snapshot.asns = asns; snapshot.sources = &source;
	snapshot.start_ns = 1000000000ULL; snapshot.asof_ns = 1001000000000ULL;
	snapshot.asn_count = snapshot.asn_total = 8;
	snapshot.asn_unknown = 1234; snapshot.asn_malformed_rows = 3; snapshot.asn_unrouted_rows = 4;
	for (int i = 0; i < 8; i++) {
		asns[i].asn = ids[i]; strlcpy(asns[i].country, i == 7 ? "DE" : "NO", sizeof(asns[i].country));
		snprintf(asns[i].org, sizeof(asns[i].org), "Stored organization %u", ids[i]);
	}
	for (int i = 0; i < 120; i += 2) { asns[0].org[i] = (char)0xc3; asns[0].org[i + 1] = (char)0xa9; }
	memcpy(asns[0].org + 120, "\033[31m\\", 6); asns[0].org[126] = '\0';
	strlcpy(asns[2].country, "MIXED", sizeof(asns[2].country)); asns[2].multi_country = 1;
	strlcpy(asns[3].org, "Org\033]0;unsafe\a\377", sizeof(asns[3].org));
	asns[4].org[0] = '\0';
	assert(strcmp(ui_asn_display_name(64498, "Stored", 1), "Zeta Online") == 0);
	assert(strcmp(ui_asn_display_name(64505, "Stored", 1), "Sigma Link") == 0);
	assert(strcmp(ui_asn_display_name(64504, "Stored", 1), "Omega Networks") == 0);
	assert(strcmp(ui_asn_display_name(64503, "Stored", 1), "Fibrelink") == 0);
	assert(strcmp(ui_asn_display_name(64497, "Stored", 1), "Quantumnet") == 0);
	assert(strcmp(ui_asn_display_name(64496, "Stored", 1), "Bluenet") == 0);
	assert(strcmp(ui_asn_display_name(64499, "Stored", 1), "Arc/Zenith") == 0);
	assert(strcmp(ui_asn_display_name(64498, "Stored", 0), "Stored") == 0);
	assert(strcmp(ui_asn_display_name(UINT32_MAX, "Original", 1), "Original") == 0);
	assert(strcmp(ui_asn_display_name(0, "", 1), "unknown") == 0);
	live_page = 2; output_mode = OUTPUT_AUTO; live_stdout_tty = 1;
	assert(setenv("TERM", "xterm", 1) == 0 && unsetenv("NO_COLOR") == 0);
	for (int extreme = 0; extreme < 2; extreme++) {
		snapshot.requests = extreme ? UINT64_MAX : 1000000000;
		snapshot.asn_concentration[0] = 100000;
		snapshot.asn_concentration[1] = snapshot.asn_concentration[2] = snapshot.requests;
		for (int i = 0; i < 8; i++) {
			asns[i].sources = extreme ? UINT64_MAX - (uint64_t)i : (uint64_t)(i + 1) * 1000;
			asns[i].active5 = extreme ? UINT64_C(10000000000000000000) - (uint64_t)i : (uint64_t)(8 - i) * 100;
			asns[i].packets = extreme ? UINT64_MAX - (uint64_t)i : i == 7 ? 1 : (uint64_t)(i + 1) * 10000;
			for (int v = 1; v < NTP_VERSION_MAX; v++) {
				asns[i].versions.packets[v] = asns[i].packets;
				asns[i].versions.sources[v] = asns[i].sources;
			}
			asns[i].validation.outcomes[0] = asns[i].packets;
			asns[i].validation.outcomes[3] = 1;
		}
		asns[5].sources = asns[5].active5 = asns[5].packets = 0;
		memset(&asns[5].versions, 0, sizeof(asns[5].versions));
		asns[5].validation.outcomes[0] = 0;
		memcpy(&before, &snapshot, sizeof(before)); memcpy(asns_before, asns, sizeof(asns));
		memcpy(&source_before, &source, sizeof(source));
		for (size_t sort = 0; sort < sizeof(sorts) / sizeof(sorts[0]); sort++) {
			asn_sort_mode = sorts[sort]; refresh_live_asn_cache(&snapshot, &total);
			assert(total == snapshot.requests && cached_asn_count == 8);
			for (int i = 1; i < 8; i++) assert(cmp_asn_desc(&cached_asns[i - 1], &cached_asns[i]) <= 0);
			memcpy(cache_before, cached_asns, sizeof(cache_before));
			for (size_t size = 0; size < sizeof(sizes) / sizeof(sizes[0]); size++) {
				terminal_width = sizes[size][0]; terminal_height = sizes[size][1];
				for (int names = 0; names < 2; names++) {
					asn_aliases = names;
					for (int view = 0; view < 3; view++) {
						struct live_frame frame = {0};
						asn_view = view; asn_detail_visible = 0; asn_row_offset = asn_detail_scroll = 0;
						live_monochrome = names == 0; active_live_frame = &frame;
						render_page2(&snapshot, total, snapshot.asn_unknown, snapshot.asn_tracking_alloc_failures);
						assert(page1_rows(&frame) <= terminal_height - 2);
						for (const char *line = frame.data, *end; (end = strchr(line, '\n')) != NULL; line = end + 1)
							assert(end - line <= terminal_width);
						if (view == 0) {
							assert(frame.sort_length != 0 && frame.sort_start + frame.sort_length <= (size_t)terminal_width);
							assert(strstr(frame.data, "NETWORK TRAFFIC") != NULL);
							assert(strstr(frame.data, "descending") != NULL);
						}
						live_frame_finish(&frame); active_live_frame = NULL;
						assert(!frame.failed && decode_frame(plain, sizeof(plain), frame.data, terminal_width) == terminal_height - 1);
						if (view == 2) assert(strstr(plain, "UNATTR") != NULL && strstr(plain, "Invalid%") != NULL);
						if (view == 0 && names && sort == 0)
							assert(strstr(frame.data, "\033[1;36mSources*\033[0m") != NULL);
						free(frame.data);
					}
					for (size_t row = 0; row < 8; row++) {
						struct live_frame frame = {0};
						asn_detail_visible = 1; asn_row_offset = row; asn_detail_scroll = 0; active_live_frame = &frame;
						render_page2(&snapshot, total, snapshot.asn_unknown, snapshot.asn_tracking_alloc_failures);
						assert(page1_rows(&frame) <= terminal_height - 2);
						live_frame_finish(&frame); active_live_frame = NULL;
						assert(decode_frame(plain, sizeof(plain), frame.data, terminal_width) == terminal_height - 1);
						assert(strstr(plain, "Original organization") != NULL);
						if (cached_asns[row].asn == UINT32_MAX) assert(strstr(plain, "ASN 4294967295") != NULL);
						if (cached_asns[row].sources == 0) assert(strstr(plain, "Pkt/src N/A") != NULL);
						if (cached_asns[row].multi_country) assert(strstr(plain, "Range CC MIXED") != NULL);
						free(frame.data);
					}
				}
			}
			assert(memcmp(cached_asns, cache_before, sizeof(cache_before)) == 0);
		}
		assert(memcmp(&snapshot, &before, sizeof(before)) == 0 && memcmp(asns, asns_before, sizeof(asns)) == 0);
		assert(memcmp(&source, &source_before, sizeof(source)) == 0);
		assert(memcmp(&capture_schedule, &schedule_before, sizeof(schedule_before)) == 0);
	}
	terminal_width = 80; terminal_height = 24;
	{
		struct live_frame frame = {0}; active_live_frame = &frame;
		page2_original(asns[0].org); active_live_frame = NULL;
		joined[0] = '\0';
		for (char *line = frame.data, *end; (end = strchr(line, '\n')) != NULL; line = end + 1) {
			*end = '\0'; if (strncmp(line, "  ", 2) == 0) strlcat(joined, line + 2, sizeof(joined));
		}
		ui_format_original(escaped, sizeof(escaped), asns[0].org);
		assert(strcmp(joined, escaped) == 0 && strlen(escaped) > 480);
		free(frame.data);
	}
	{
		struct live_frame frame = {0};
		asn_detail_visible = 1; asn_detail_scroll = SIZE_MAX; asn_row_offset = 0; active_live_frame = &frame;
		render_page2(&snapshot, total, snapshot.asn_unknown, 0); live_frame_finish(&frame); active_live_frame = NULL;
		assert(decode_frame(plain, sizeof(plain), frame.data, 80) == 23);
		assert(strstr(plain, "Malformed rows 3") != NULL && strstr(plain, "Detail lines ") != NULL);
		free(frame.data);
	}
	page2_cells(&asns[7], 7, 1000000000, cells); /* Formatting availability is explicit. */
	asns[7].packets = 1; page2_cells(&asns[7], 7, 1000000000, cells); assert(strcmp(cells[8], "<0.01%") == 0);
	page2_cells(&asns[5], 5, 0, cells); assert(strcmp(cells[7], "N/A") == 0 && strcmp(cells[8], "N/A") == 0);
	for (int kind = 0; kind < 4; kind++) {
		struct live_frame frame = {0}; struct analysis_result empty = {0};
		asn_detail_visible = asn_view = 0; asn_row_offset = 0;
		if (kind == 2) { empty.asn_total = 10; }
		if (kind == 3) { empty.asns = asns; empty.asn_count = empty.asn_total = 8; empty.requests = total; }
		refresh_live_asn_cache(kind == 0 ? NULL : &empty, &total);
		if (kind == 3) cached_asn_count = 0; /* Isolated display-cache allocation failure fixture. */
		active_live_frame = &frame; render_page2(kind == 0 ? NULL : &empty, total, 0, 0);
		assert(page1_rows(&frame) <= 22); live_frame_finish(&frame); active_live_frame = NULL;
		assert(decode_frame(plain, sizeof(plain), frame.data, 80) == 23);
		assert(strstr(plain, kind == 0 ? "waiting for immutable ASN snapshot" :
		    kind == 2 ? "Partial ASN snapshot 0 | retained 10" : kind == 3 ? "ASN display cache unavailable" : "No cached ASN rows") != NULL);
		free(frame.data);
	}
	asn_aliases = 1; asn_detail_visible = asn_view = 0; asn_row_offset = asn_detail_scroll = 0;
	live_key('n'); assert(!asn_aliases); live_key('n'); assert(asn_aliases);
	live_key('d'); assert(asn_detail_visible); live_key(']'); assert(asn_row_offset == 1);
	live_key('}'); assert(asn_detail_scroll == 1); live_key('{'); assert(!asn_detail_scroll);
	live_key('v'); assert(asn_view == 1 && !asn_detail_visible && !asn_row_offset);
	live_key('v'); live_key('v'); assert(asn_view == 0);
	free(cached_asns); cached_asns = NULL; cached_asn_count = 0; cached_asn_capacity = 0;
	asn_detail_visible = asn_view = 0; asn_aliases = 1; asn_row_offset = asn_detail_scroll = 0; live_monochrome = 0;
}

static void
test_page3(void)
{
	static const int sizes[][2] = {{80,24}, {100,30}, {120,40}, {160,45}, {200,60}};
	struct analysis_result snapshot = {0}, before;
	struct live_source sources[2] = {{0}}, sources_before[2];
	struct live_asn asns[2] = {{0}}, asns_before[2];
	struct mem_country countries_before[NCOUNTRY];
	struct capture_schedule schedule_before = capture_schedule;
	char plain[65536], expected[64];
	snapshot.sources = sources; snapshot.source_count = 2;
	snapshot.asns = asns; snapshot.asn_count = 2;
	assert(strcmp(ntp_mode_labels[0], "reserved") == 0);
	assert(strcmp(ntp_mode_labels[1], "symmetric-active") == 0);
	assert(strcmp(ntp_mode_labels[2], "symmetric-passive") == 0);
	assert(strcmp(ntp_mode_labels[3], "client") == 0 && strcmp(ntp_mode_labels[4], "server") == 0);
	assert(strcmp(ntp_mode_labels[5], "broadcast") == 0 && strcmp(ntp_mode_labels[6], "control") == 0 && strcmp(ntp_mode_labels[7], "private") == 0);
	live_page = 3; live_stdout_tty = 1; output_mode = OUTPUT_AUTO;
	assert(setenv("TERM", "xterm", 1) == 0 && unsetenv("NO_COLOR") == 0);
	for (int state = 0; state < 3; state++) {
		struct phase4_stats *stats = &snapshot.phase4;
		memset(stats, 0, sizeof(*stats));
		if (state != 0) {
			stats->seen = state == 2 ? UINT64_MAX : 10000;
			stats->recognized = state == 2 ? UINT64_MAX : 9000;
			stats->data = state == 2 ? UINT64_MAX : 7000;
			stats->control = 1200; stats->private = 700;
			stats->accounted = state == 2 ? UINT64_MAX : 6999;
			stats->invalid = 60; stats->truncated = 40; stats->mode3 = 6000;
			stats->ipv4 = 6000; stats->ipv6 = 999;
			for (int v = 1; v < NTP_VERSION_MAX; v++) {
				stats->header_versions[v] = state == 2 ? UINT64_MAX : (uint64_t)v * 100;
				stats->population.distinct[v] = state == 2 ? UINT64_MAX : (uint64_t)v + 10;
				stats->population.tracked_packets[v] = state == 2 ? UINT64_MAX : (uint64_t)v * 20;
				stats->population.only[v] = (uint64_t)v;
			}
			stats->population.mixed = 7;
			for (int m = 1; m < NTP_MODE_MAX; m++) stats->header_modes[m] = state == 2 ? UINT64_MAX : (uint64_t)m * 10;
			for (int s = 0; s < 17; s++) stats->data_strata[s] = state == 2 ? UINT64_MAX : (uint64_t)s + 1;
			for (int v = 1; v < NTP_VERSION_MAX; v++)
				for (int m = 1; m <= 5; m++) stats->cross.version_mode[v][m] = state == 2 ? UINT64_MAX : (uint64_t)(100 * v + m);
			for (int s = 0; s < 17; s++) {
				for (int m = 1; m <= 5; m++) stats->cross.stratum_mode[s][m] = state == 2 ? UINT64_MAX : (uint64_t)(100 * s + m);
				for (int v = 1; v < NTP_VERSION_MAX; v++) stats->cross.stratum_version[s][v] = state == 2 ? UINT64_MAX : (uint64_t)(100 * s + v);
			}
		}
		memcpy(&before, &snapshot, sizeof(before)); memcpy(sources_before, sources, sizeof(sources));
		memcpy(asns_before, asns, sizeof(asns)); memcpy(countries_before, snapshot.countries, sizeof(countries_before));
		for (size_t size = 0; size < sizeof(sizes) / sizeof(sizes[0]); size++) {
			terminal_width = sizes[size][0]; terminal_height = sizes[size][1];
			for (int mono = 0; mono < 2; mono++) {
				live_monochrome = mono;
				for (int view = 0; view < 4; view++) {
					ntp_view = view; ntp_detail_visible = 0; ntp_row_offset = ntp_col_offset = 0;
					int columns = view == 0 ? 1 : view == 3 ? NTP_VERSION_MAX : NTP_MODE_MAX;
					for (int col = 0; col < columns; col++) {
						struct live_frame frame = {0}; ntp_col_offset = (size_t)col; active_live_frame = &frame;
						render_live_ntp_page(stats, 1001000000000ULL, 1000000000ULL, 1);
						assert(page1_rows(&frame) <= terminal_height - 2);
						for (const char *line = frame.data, *end; (end = strchr(line, '\n')) != NULL; line = end + 1)
							assert(end - line <= terminal_width);
						live_frame_finish(&frame); active_live_frame = NULL;
						assert(!frame.failed && decode_frame(plain, sizeof(plain), frame.data, terminal_width) == terminal_height - 1);
						if (view == 0) {
							assert(strstr(plain, "NTP PROTOCOL OVERVIEW") != NULL && strstr(plain, "CAPTURE callbacks ") != NULL);
							assert(strstr(plain, "STRUCTURAL valid ") != NULL && strstr(plain, "DATA accounted ") != NULL);
							assert(strstr(plain, "VERSION") != NULL);
							if (size >= 3) { assert(strstr(plain, "MODE") != NULL && strstr(plain, "STRATUM") != NULL); }
						} else {
							assert(strstr(plain, "DATA only") != NULL && strstr(plain, "[/] columns") != NULL);
							int row = view == 1 ? 4 : 16;
							ui_format_count(expected, sizeof(expected), page3_matrix_value(stats, row, col));
							assert(strstr(plain, expected) != NULL);
							if (view >= 2) assert(strstr(plain, "s16") != NULL);
						}
						free(frame.data);
					}
				}
				{
					struct live_frame frame = {0}; ntp_view = 0; ntp_detail_visible = 1; ntp_row_offset = SIZE_MAX; active_live_frame = &frame;
					render_live_ntp_page(stats, 1001000000000ULL, 1000000000ULL, 1);
					assert(page1_rows(&frame) <= terminal_height - 2); live_frame_finish(&frame); active_live_frame = NULL;
					assert(decode_frame(plain, sizeof(plain), frame.data, terminal_width) == terminal_height - 1);
					assert(strstr(plain, "ASN UNATTR") != NULL && strstr(plain, "[/] scroll") != NULL);
					free(frame.data);
				}
			}
		}
		/* Validate the meaning of each field without relying on clipped text. */
		struct page3_table tables[3] = {{0}};
		uint64_t data[NTP_VERSION_MAX] = {0}, modes = 0, strata = 0;
		for (int v = 1; v < NTP_VERSION_MAX; v++) for (int m = 1; m <= 5; m++) data[v] += stats->cross.version_mode[v][m];
		for (int m = 1; m < NTP_MODE_MAX; m++) modes += stats->header_modes[m];
		for (int s = 0; s < 17; s++) strata += stats->data_strata[s];
		page3_tables(stats, data, modes, strata, tables);
		assert(strcmp(tables[1].cells[0][0], "m3 client") == 0 && strcmp(tables[1].cells[1][0], "m4 server") == 0);
		assert(strcmp(tables[1].cells[7][0], "m0 reserved") == 0);
		assert(strstr(tables[2].cells[0][0], "unspecified/KoD") != NULL && strstr(tables[2].cells[16][0], "unsynchronized") != NULL);
		if (state == 0) assert(strcmp(tables[0].cells[0][5], "N/A") == 0 && strcmp(tables[2].cells[0][2], "N/A") == 0);
		for (int v = 0; v < NTP_VERSION_MAX; v++) assert(stats->cross.version_mode[v][0] == 0 && stats->cross.version_mode[v][6] == 0 && stats->cross.version_mode[v][7] == 0);
		assert(memcmp(&snapshot, &before, sizeof(snapshot)) == 0);
		assert(memcmp(sources, sources_before, sizeof(sources)) == 0 && memcmp(asns, asns_before, sizeof(asns)) == 0);
		assert(memcmp(snapshot.countries, countries_before, sizeof(countries_before)) == 0);
		assert(memcmp(&capture_schedule, &schedule_before, sizeof(schedule_before)) == 0);
	}
	{
		struct live_frame frame = {0}; active_live_frame = &frame; ntp_view = 0; ntp_detail_visible = 0;
		render_live_ntp_page(NULL, 0, 0, 1); live_frame_finish(&frame); active_live_frame = NULL;
		assert(strstr(frame.data, "N/A: immutable protocol snapshot unavailable") != NULL); free(frame.data);
	}
	{
		struct phase4_stats control_only = {0};
		struct page3_table tables[3] = {{0}};
		uint64_t data[NTP_VERSION_MAX] = {0};
		control_only.control = 20; control_only.private = 30;
		control_only.header_versions[1] = 50;
		control_only.header_modes[6] = 20; control_only.header_modes[7] = 30;
		page3_tables(&control_only, data, 50, 0, tables);
		assert(strcmp(tables[0].cells[0][1], "50") == 0 && strcmp(tables[0].cells[0][2], "0") == 0);
		assert(strcmp(tables[0].cells[0][4], "0") == 0 && strcmp(tables[0].cells[0][5], "N/A") == 0);
		assert(strcmp(tables[0].cells[0][6], "N/A") == 0);
		assert(strcmp(tables[1].cells[5][0], "m6 control") == 0 && strcmp(tables[1].cells[5][2], "40.0%") == 0);
		assert(strcmp(tables[1].cells[6][0], "m7 private") == 0 && strcmp(tables[1].cells[6][2], "60.0%") == 0);
		control_only.header_modes[3] = control_only.data_strata[0] = data[1] = 1;
		control_only.data = 1000000000;
		page3_tables(&control_only, data, 1000000000, 1000000000, tables);
		assert(strcmp(tables[0].cells[0][6], "<0.01%") == 0);
		assert(strcmp(tables[1].cells[0][2], "<0.01%") == 0 && strcmp(tables[2].cells[0][2], "<0.01%") == 0);
	}
	ntp_view = 0; ntp_detail_visible = 0; ntp_row_offset = ntp_col_offset = 0;
	live_key(']'); assert(ntp_row_offset == 1 && ntp_col_offset == 0);
	live_key('v'); assert(ntp_view == 1 && !ntp_row_offset);
	live_key(']'); assert(ntp_col_offset == 1 && !ntp_row_offset);
	live_key('d'); assert(ntp_detail_visible); live_key(']'); assert(ntp_row_offset == 1);
	live_key('d'); assert(!ntp_detail_visible && !ntp_row_offset);
	live_key('v'); live_key('v'); live_key('v'); assert(ntp_view == 0);
	live_monochrome = 0; ntp_detail_visible = ntp_view = 0; ntp_row_offset = ntp_col_offset = 0;
}

static void
test_page4(void)
{
	static const int sizes[][2] = {{80,24}, {100,30}, {120,40}, {160,45}, {200,60}};
	struct ui_health_view view = {0}, before;
	struct analysis_result snapshot = {0}, snapshot_before;
	struct live_source source = {0}, source_before;
	struct live_asn asn = {0}, asn_before;
	struct capture_schedule schedule_before = capture_schedule;
	char plain[65536], time[64];
	snapshot.sources = &source; snapshot.asns = &asn;
	memcpy(&snapshot_before, &snapshot, sizeof(snapshot)); memcpy(&source_before, &source, sizeof(source)); memcpy(&asn_before, &asn, sizeof(asn));
	view.ipv6 = "enabled"; view.filter = "udp dst 123"; view.wait_mode = "poll+timer";
	view.dlt = 1; view.wait_ms = 100; view.uptime = 90061; view.bpf_recv = 123456;
	view.analysis_available = 1; view.analysis_age = 7; view.analysis_age_peak_s = 9;
	view.analysis_ms = 13.262; view.analysis_peak_ms = 1009.44;
	view.batch_ms = 2; view.duration_max_ns = 13262000; view.dispatches = 1;
	view.lag_ms = 0.001; view.lag_peak_ms = 4.000;
	view.flush_ms = 0; view.duration_peak = 104714; view.commits_ok = 1;
	view.blocks = 3; view.retained_sources = 1000; view.index_bytes = 1024; view.retired_bytes = 1536;
	live_page = 4; live_stdout_tty = 1; output_mode = OUTPUT_AUTO;
	assert(setenv("TERM", "xterm", 1) == 0 && unsetenv("NO_COLOR") == 0);
	for (int state = 0; state < 4; state++) {
		view.health = state == 0 ? "WAITING/UNKNOWN" : state >= 2 ? "LOSS/FAILURE" : "OK";
		view.bpf_available = state != 0; view.bpf_drop = state == 2 ? 400 : 0;
		if (state == 3) {
			view.retained_sources = view.index_bytes = view.retired_bytes = view.blocks = UINT64_MAX;
			view.seen = view.recognized = view.accounted = view.valid = view.invalid = UINT64_MAX;
			view.accounting_failed = view.source_failures = view.commits_failed = UINT64_MAX;
			view.protocol_reasons[0] = UINT64_MAX; view.parser_reasons[3] = UINT64_MAX;
		}
		memcpy(&before, &view, sizeof(view));
		for (size_t size = 0; size < sizeof(sizes) / sizeof(sizes[0]); size++) {
			terminal_width = sizes[size][0]; terminal_height = sizes[size][1];
			for (int mono = 0; mono < 2; mono++) {
				live_monochrome = mono;
				for (int detail = 0; detail < 2; detail++) {
					struct live_frame frame = {0}, body = {0};
					active_live_frame = &frame; health_detail_visible = detail; health_row_offset = 0;
					live_page_begin(detail ? "Capture health technical" : "Capture health");
					active_live_frame = &body; page4_start(&view); page4_finish(&view); page4_window(&frame, &body);
					assert(page1_rows(&frame) <= terminal_height - 2);
					for (const char *line = frame.data, *end; (end = strchr(line, '\n')) != NULL; line = end + 1)
						assert(end - line <= terminal_width);
					live_frame_finish(&frame); active_live_frame = NULL;
			assert(!frame.failed && decode_frame(plain, sizeof(plain), frame.data, terminal_width) == terminal_height - 1);
			assert(strstr(plain, "Health: ") != NULL);
					if (!detail && state != 3) {
						assert(strstr(plain, "RAW_BPF_DROPS") != NULL && strstr(plain, "NTP loss fraction N/A") != NULL);
						assert(strstr(plain, "Completion age (wall)") != NULL);
						assert(strstr(plain, "0ms (coarse)") != NULL && strstr(plain, "13.3ms") != NULL);
						assert(strstr(plain, "Retained sources 1,000") != NULL);
					}
					free(frame.data);
				}
			}
		}
		assert(memcmp(&view, &before, sizeof(view)) == 0);
	}
	terminal_width = 80; terminal_height = 24; health_detail_visible = 1; health_row_offset = SIZE_MAX;
	{
		struct live_frame frame = {0}, body = {0}; active_live_frame = &frame; live_page_begin("Capture health technical");
		active_live_frame = &body; page4_start(&view); page4_finish(&view); page4_window(&frame, &body);
		live_frame_finish(&frame); active_live_frame = NULL;
		assert(decode_frame(plain, sizeof(plain), frame.data, 80) == 23);
		assert(strstr(plain, "ASN unrouted") != NULL && strstr(plain, "[/] scroll") != NULL); free(frame.data);
	}
	page4_coarse_ms(time, sizeof(time), 0, 1); assert(strcmp(time, "0ms (coarse)") == 0);
	page4_coarse_ms(time, sizeof(time), 2, 1); assert(strcmp(time, "2ms") == 0);
	page4_coarse_ms(time, sizeof(time), 0, 0); assert(strcmp(time, "N/A") == 0);
	assert(ui_presentation_row_style(4, "RAW_BPF_DROPS 0 | raw recv 0") == UI_STYLE_HEALTHY);
	assert(ui_presentation_row_style(4, "RAW_BPF_DROPS 1 | raw recv 0") == UI_STYLE_FAILURE);
	assert(ui_presentation_row_style(4, "RAW_BPF_DROPS N/A") == UI_STYLE_WARNING);
	assert(ui_presentation_row_style(4, "Version invalid 10") == UI_STYLE_NONE);
	assert(memcmp(&snapshot, &snapshot_before, sizeof(snapshot)) == 0);
	assert(memcmp(&source, &source_before, sizeof(source)) == 0 && memcmp(&asn, &asn_before, sizeof(asn)) == 0);
	assert(memcmp(&capture_schedule, &schedule_before, sizeof(schedule_before)) == 0);
	health_detail_visible = 0; health_row_offset = 0; live_monochrome = 0;
	live_key('d'); assert(health_detail_visible); live_key(']'); assert(health_row_offset == 1);
	live_key('['); assert(!health_row_offset); live_key('d'); assert(!health_detail_visible && !health_row_offset);
}

static void
test_page4_scroll_coverage(void)
{
	static const int sizes[][2] = {{80,24}, {100,30}, {120,40}, {160,45}, {200,60}};
	struct ui_health_view view = {0}, before;
	struct capture_schedule schedule_before = capture_schedule;
	struct live_frame reference = {0};
	char plain[65536], number[64];
	view.health = "LOSS/FAILURE"; view.ipv6 = "enabled"; view.filter = "udp dst 123";
	view.wait_mode = "poll+timer"; view.dlt = 1; view.wait_ms = 100;
	view.bpf_available = view.analysis_available = 1;
	view.bpf_recv = view.bpf_drop = view.bpf_delta = UINT32_MAX;
	view.seen = view.recognized = view.retained_sources = view.blocks = UINT64_MAX;
	view.accounting_failed = view.source_failures = view.commits_failed = UINT64_MAX;
	view.protocol_reasons[0] = view.parser_reasons[0] = UINT64_MAX;
	view.dispatches = 1; view.batch_ms = view.flush_ms = 0;
	view.duration_max_ns = 13262; view.analysis_ms = 1009.44; view.analysis_age = 7;
	memcpy(&before, &view, sizeof(before));
	live_page = 4; live_stdout_tty = 1; output_mode = OUTPUT_AUTO; health_detail_visible = 1;
	for (size_t size = 0; size < sizeof(sizes) / sizeof(sizes[0]); size++) {
		terminal_width = sizes[size][0]; terminal_height = sizes[size][1];
		memset(&reference, 0, sizeof(reference)); active_live_frame = &reference;
		page4_start(&view); page4_finish(&view);
		static const char *const gap_labels[] = {"tabs", "population", "tracked", "country", "ASN"};
		page4_gap_rows(view.phase4_gaps, 5, "Phase4 gaps", gap_labels);
		active_live_frame = NULL;
		/* Every original diagnostic category/explanation is still in the body. */
		assert(strstr(reference.data, "All reconciliation gaps are absolute counts.") != NULL);
		assert(strstr(reference.data, "NTP validation reasons") != NULL && strstr(reference.data, "Parser stage reasons") != NULL);
		assert(strstr(reference.data, "ignored, not malformed") != NULL);
		assert(strstr(reference.data, "Valid ASN 0 ranges.") != NULL && strstr(reference.data, "Phase4 gaps") != NULL);
		assert(strstr(reference.data, "Units (bound 64)") != NULL && strstr(reference.data, "Callback units (bound 4)") != NULL);
		assert(strstr(reference.data, "BPF delta is since capture-stat baseline") != NULL);
		ui_format_count(number, sizeof(number), UINT32_MAX);
		assert(strstr(reference.data, number) != NULL);
		for (char *line = reference.data, *end; (end = strchr(line, '\n')) != NULL; line = end + 1) {
			assert(end - line <= terminal_width);
			/* Put each body row at the viewport start. The last page clamps;
			 * the sought row must still be present, including its exact numbers. */
			size_t offset = 0;
			for (char *p = reference.data; p < line; p++) if (*p == '\n') offset++;
			struct live_frame frame = {0}, body = {0};
			active_live_frame = &frame; live_page_begin("Capture health technical");
			live_frame_append(&body, reference.data, reference.length);
			health_row_offset = offset; page4_window(&frame, &body); live_frame_finish(&frame); active_live_frame = NULL;
			assert(!frame.failed && decode_frame(plain, sizeof(plain), frame.data, terminal_width) == terminal_height - 1);
			char saved = *end; *end = '\0'; assert(strstr(plain, line) != NULL); *end = saved;
			free(frame.data);
		}
		free(reference.data);
	}
	assert(memcmp(&view, &before, sizeof(view)) == 0);
	assert(memcmp(&capture_schedule, &schedule_before, sizeof(schedule_before)) == 0);
	health_detail_visible = 0; health_row_offset = 0; live_monochrome = 0;
}

static uint64_t
ui_test_grouped_integer(const char *text)
{
	uint64_t result = 0;
	for (const char *p = text; *p != '\0'; p++) {
		if (*p == ',') continue;
		assert(*p >= '0' && *p <= '9');
		unsigned int digit = (unsigned int)(*p - '0');
		assert(result <= (UINT64_MAX - digit) / 10);
		result = result * 10 + digit;
	}
	return result;
}

static void
test_narrow_review_regressions(void)
{
	static const int sizes[][2] = {{40,24}, {80,20}, {80,24}, {100,30}, {120,40}, {160,45}, {200,60}};
	struct analysis_result snapshot = {0}, before;
	struct live_source sources[2] = {{0}}, sources_before[2];
	struct live_asn asns[2] = {{0}}, asns_before[2];
	struct capture_schedule schedule_before = capture_schedule;
	struct phase4_stats protocol = {0}, protocol_before;
	uint64_t diagnostics[10] = {0};
	char plain[65536], expected[1024], recovered[1024], body_rows[64][256];
	snapshot.start_ns = 1000000000ULL; snapshot.asof_ns = 1001000000000ULL;
	snapshot.sources = sources; snapshot.source_count = snapshot.source_total = 2;
	snapshot.asns = asns; snapshot.asn_count = snapshot.asn_total = 2;
	snapshot.requests = 1; diagnostics[3] = 2;
	strlcpy(sources[0].text, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", sizeof(sources[0].text));
	strlcpy(sources[1].text, "2001:db8::1", sizeof(sources[1].text));
	memset(sources[0].asn_org, 0xff, sizeof(sources[0].asn_org) - 1);
	sources[0].asn_org[sizeof(sources[0].asn_org) - 2] = 'Z';
	sources[0].packets = 1; strlcpy(sources[0].country, "US", sizeof(sources[0].country));
	asns[0].asn = 64500; asns[1].asn = UINT32_MAX;
	for (int v = 1; v < NTP_VERSION_MAX; v++) {
		asns[0].versions.packets[v] = UINT64_MAX;
		asns[0].versions.sources[v] = v == 1 ? 1 : UINT64_MAX;
	}
	memcpy(&before, &snapshot, sizeof(before)); memcpy(sources_before, sources, sizeof(sources)); memcpy(asns_before, asns, sizeof(asns));
	assert(ui_format_original(expected, sizeof(expected), sources[0].asn_org) == 505);
	live_stdout_tty = 1; output_mode = OUTPUT_AUTO;
	assert(setenv("TERM", "xterm", 1) == 0 && unsetenv("NO_COLOR") == 0);
	for (size_t size = 0; size < sizeof(sizes) / sizeof(sizes[0]); size++) {
		terminal_width = sizes[size][0]; terminal_height = sizes[size][1];
		for (int mono = 0; mono < 2; mono++) {
			live_monochrome = mono; live_page = 1; traffic_detail_view = 2; traffic_detail_offset = traffic_detail_scroll = 0;
			memset(body_rows, 0, sizeof(body_rows)); size_t count = 0, last_start = 0;
			for (size_t requested = 0; requested < 64; requested++) {
				struct live_frame frame = {0}; active_live_frame = &frame; traffic_detail_scroll = requested;
				render_page1_primary(&snapshot, NULL, 0, sources, 2, 1, 1, 1000.0, 1.0, 0, diagnostics);
				assert(page1_rows(&frame) <= terminal_height - 2);
				last_start = traffic_detail_scroll; live_frame_finish(&frame); active_live_frame = NULL;
				assert(!frame.failed && decode_frame(plain, sizeof(plain), frame.data, terminal_width) == terminal_height - 1);
				assert(traffic_detail_offset == 0);
				char *line = plain;
				for (int header = 0; header < 3; header++) line = strchr(line, '\n') + 1;
				size_t slot = last_start;
				while (strncmp(line, "Rows ", 5) != 0) {
					char *end = strchr(line, '\n'); assert(end != NULL && slot < 64);
					*end = '\0';
					if (body_rows[slot][0] != '\0') assert(strcmp(body_rows[slot], line) == 0);
					else strlcpy(body_rows[slot], line, sizeof(body_rows[slot]));
					if (++slot > count) count = slot;
					line = end + 1;
				}
				free(frame.data); if (requested > last_start) break;
			}
			recovered[0] = '\0'; int organization = 0;
			for (size_t row = 0; row < count; row++) {
				if (strcmp(body_rows[row], "Organization (escaped original):") == 0) organization = 1;
				else if (organization && strncmp(body_rows[row], "  ", 2) == 0) strlcat(recovered, body_rows[row] + 2, sizeof(recovered));
			}
			assert(strcmp(recovered, expected) == 0 && strstr(recovered, "\\xFF\\xFFZ") != NULL);
			char original[128]; size_t used = 0;
			for (size_t p = 0; recovered[p] != '\0';) {
				if (recovered[p] == '\\') { assert(memcmp(recovered + p, "\\xFF", 4) == 0); original[used++] = (char)0xff; p += 4; }
				else original[used++] = recovered[p++];
			}
			original[used] = '\0'; assert(used == 127 && memcmp(original, sources[0].asn_org, sizeof(original)) == 0);
			recovered[0] = '\0'; int address = 0;
			for (size_t row = 0; row < count; row++) {
				if (strcmp(body_rows[row], "Address (escaped original):") == 0) address = 1;
				else if (address && strncmp(body_rows[row], "  ", 2) == 0) strlcat(recovered, body_rows[row] + 2, sizeof(recovered));
				else if (address) break;
			}
			assert(strcmp(recovered, sources[0].text) == 0);
			live_key('}'); assert(traffic_detail_offset == 0); live_key(']'); assert(traffic_detail_offset == 1 && traffic_detail_scroll == 0);
		}
	}
	for (int view = 1; view <= 3; view++) {
		memset(&protocol, 0, sizeof(protocol)); ntp_view = view;
		int rows = view == 1 ? NTP_VERSION_MAX : 17, columns = view == 3 ? NTP_VERSION_MAX : NTP_MODE_MAX;
		for (int row = 0; row < rows; row++) for (int col = 0; col < columns; col++) {
			uint64_t value = col % 2 == 0 ? UINT64_MAX - (uint64_t)(row * 10 + col) : (uint64_t)(100000000 + row * 10 + col);
			if (view == 1) protocol.cross.version_mode[row][col] = value;
			else if (view == 2) protocol.cross.stratum_mode[row][col] = value;
			else protocol.cross.stratum_version[row][col] = value;
		}
		if (view == 2) protocol.cross.stratum_mode[16][3] = 123456789;
		memcpy(&protocol_before, &protocol, sizeof(protocol));
		for (size_t size = 0; size < sizeof(sizes) / sizeof(sizes[0]); size++) {
			terminal_width = sizes[size][0]; terminal_height = sizes[size][1];
			unsigned char seen[17][8] = {{0}};
			live_page = 3; ntp_detail_visible = 0;
			for (int col = 0; col < columns; col++) for (int start = 0; start < rows; start++) {
				struct live_frame frame = {0}; ntp_row_offset = (size_t)start; ntp_col_offset = (size_t)col; active_live_frame = &frame;
				render_live_ntp_page(&protocol, snapshot.asof_ns, snapshot.start_ns, 1);
				assert(page1_rows(&frame) <= terminal_height - 2); live_frame_finish(&frame); active_live_frame = NULL;
				assert(decode_frame(plain, sizeof(plain), frame.data, terminal_width) == terminal_height - 1);
				int labels[8], nlabels = 0; char *line = plain, *end;
				for (int header = 0; header < 4; header++) line = strchr(line, '\n') + 1;
				end = strchr(line, '\n'); *end = '\0';
				char *save, *token = strtok_r(line, " ", &save); assert(token != NULL);
				while ((token = strtok_r(NULL, " ", &save)) != NULL) { assert(nlabels < 8); labels[nlabels++] = atoi(token + 1); }
				for (line = end + 1; (end = strchr(line, '\n')) != NULL; line = end + 1) {
					if (!((line[0] == 's' || line[0] == 'v') && line[1] >= '0' && line[1] <= '9')) continue;
					*end = '\0'; token = strtok_r(line, " ", &save); int row = atoi(token + 1); assert(row < rows);
					for (int slot = 0; slot < nlabels; slot++) { token = strtok_r(NULL, " ", &save); assert(token != NULL);
						assert(ui_test_grouped_integer(token) == page3_matrix_value(&protocol, row, labels[slot])); seen[row][labels[slot]] = 1; }
				}
				free(frame.data);
			}
			for (int row = 0; row < rows; row++) for (int col = 0; col < columns; col++) assert(seen[row][col]);
			ntp_col_offset = 3; ntp_row_offset = 0; live_key('}'); assert(ntp_row_offset == 1 && ntp_col_offset == 3);
			live_key(']'); assert(ntp_col_offset == 4 && ntp_row_offset == 1);
		}
		assert(memcmp(&protocol, &protocol_before, sizeof(protocol)) == 0);
	}
	terminal_width = 40; terminal_height = 24;
	for (int mode = 0; mode < 2; mode++) {
		int found = 0, ratio = 0; live_page = mode ? 2 : 1; asn_view = country_view = 1; asn_detail_visible = traffic_detail_view = 0;
		cached_asns = asns; cached_asn_count = 2; asn_row_offset = 0;
		if (!mode) { snapshot.country_stats[0].versions = asns[0].versions; strlcpy(snapshot.countries[0].code, "US", CODELEN); }
		for (size_t start = 0; start < 40; start++) {
			struct live_frame frame = {0}; active_live_frame = &frame; asn_detail_scroll = traffic_detail_offset = start;
			if (mode) page2_alternate(&snapshot); else render_country_alternate(&snapshot);
			const char *body_start = frame.data;
			for (int header = 0; header < 3; header++) body_start = strchr(body_start, '\n') + 1;
			for (const char *line = body_start, *end; (end = strchr(line, '\n')) != NULL; line = end + 1) {
				if (end - line > 40) fprintf(stderr, "version narrow mode=%d: %.*s\n", mode, (int)(end - line), line);
				assert(end - line <= 40);
			}
			live_frame_finish(&frame); active_live_frame = NULL; assert(decode_frame(plain, sizeof(plain), frame.data, 40) == 23);
			found |= strstr(plain, "18,446,744,073,709,551,615") != NULL; ratio |= strstr(plain, "Pkt/src 1.00") != NULL;
			assert(asn_row_offset == 0); free(frame.data);
		}
		assert(found && ratio);
	}
	cached_asns = NULL; cached_asn_count = 0;
	assert(ui_presentation_row_style(4, "RAW_BPF_DROPS 0") == UI_STYLE_HEALTHY);
	assert(ui_presentation_row_style(4, "RAW_BPF_DROPS 0 | raw recv 1") == UI_STYLE_HEALTHY);
	assert(ui_presentation_row_style(4, "RAW_BPF_DROPS 01") == UI_STYLE_FAILURE);
	assert(ui_presentation_row_style(4, "RAW_BPF_DROPS 1") == UI_STYLE_FAILURE);
	assert(ui_presentation_row_style(4, "RAW_BPF_DROPS N/A") == UI_STYLE_WARNING);
	/* Country version fixture above is the only deliberate test-input change. */
	snapshot.country_stats[0].versions = before.country_stats[0].versions;
	memcpy(snapshot.countries, before.countries, sizeof(snapshot.countries));
	assert(memcmp(&snapshot, &before, sizeof(snapshot)) == 0);
	assert(memcmp(sources, sources_before, sizeof(sources)) == 0 && memcmp(asns, asns_before, sizeof(asns)) == 0);
	assert(memcmp(&capture_schedule, &schedule_before, sizeof(schedule_before)) == 0);
	traffic_detail_view = country_view = asn_view = ntp_view = 0;
	traffic_detail_offset = traffic_detail_scroll = asn_row_offset = asn_detail_scroll = ntp_row_offset = ntp_col_offset = 0;
}

static void
test_page5(void)
{
	static const int sizes[][2] = {{80,24}, {100,30}, {120,40}, {160,45}, {200,60}};
	struct analysis_result snapshot = {0}, before;
	struct live_source sources[2] = {{0}}, sources_before[2];
	struct live_asn asns[2] = {{0}}, asns_before[2];
	struct mem_country countries_before[NCOUNTRY];
	struct capture_schedule schedule_before = capture_schedule;
	char plain[65536], bracket[64];
	snapshot.sources = sources; snapshot.asns = asns;
	live_page = 5; live_stdout_tty = 1; output_mode = OUTPUT_AUTO;
	assert(setenv("TERM", "xterm", 1) == 0 && unsetenv("NO_COLOR") == 0);
	for (int scenario = 0; scenario < 13; scenario++) {
		memset(&snapshot, 0, sizeof(snapshot)); snapshot.sources = sources; snapshot.asns = asns;
		snapshot.start_ns = 1000000000ULL; snapshot.asof_ns = 1801000000000ULL;
		clock_ns = snapshot.asof_ns + 200000000ULL;
		if (scenario >= 2) {
			snapshot.source_total = 100; snapshot.source_count = snapshot.asn_count = 2;
			snapshot.mode3_requests = 960; snapshot.requests = 2000;
			snapshot.source_concentration_mask = 63; snapshot.source_concentration_ready = 1;
			for (int k = 0; k < 6; k++) snapshot.source_concentration[k] = (uint64_t)(k + 1) * 100;
			for (int i = 0; i < OBS_WINDOWS; i++) {
				snapshot.active_windows[i] = 80; snapshot.new_windows[i] = 10; snapshot.departed_windows[i] = 5;
			}
			snapshot.request_buckets[2] = 100; snapshot.bucket_requests[2] = 960; snapshot.bucket_packets[2] = 1200;
			snapshot.lifetime[5] = 100;
			snapshot.intervals = 300; snapshot.hist[7] = 300; snapshot.interval_sum = 240000.0;
			snapshot.polling.client_sources = 100; snapshot.polling.observations = 960;
			snapshot.polling.observed_asof_ns = snapshot.asof_ns; snapshot.polling.inferred_asof_ns = snapshot.asof_ns;
			for (int c = 0; c < POLL_COHORTS; c++) {
				snapshot.polling.votes[c][4] = 40; snapshot.polling.requests[c] = 900; snapshot.polling.intervals[c] = 200;
				snapshot.polling.common[c][2] = 40;
			}
		}
		if (scenario == 2) { snapshot.asof_ns = 31000000000ULL; clock_ns = snapshot.asof_ns; snapshot.polling.observed_asof_ns = snapshot.asof_ns; }
		if (scenario == 4) { snapshot.polling.pending = 12; snapshot.polling.rescan = 1; snapshot.polling.overflows = 3000; }
		if (scenario == 5) clock_ns = snapshot.asof_ns + 6000000000ULL;
		if (scenario == 6) { snapshot.source_tracking_alloc_failures = 1; snapshot.source_concentration_mask = 0; }
		if (scenario == 7) snapshot.polling.gap_epoch = 1;
		if (scenario == 8) snapshot.polling.low_confidence[ASSOCIATION_COHORT] = 1;
		if (scenario == 9) {
			memset(snapshot.polling.votes, 0, sizeof(snapshot.polling.votes));
			snapshot.polling.votes[ASSOCIATION_COHORT][POLL_BINS - 1] = 40;
		}
		if (scenario == 10) {
			snapshot.source_total = snapshot.mode3_requests = snapshot.requests = UINT64_MAX;
			for (int i = 0; i < OBS_WINDOWS; i++) {
				snapshot.active_windows[i] = UINT64_MAX; snapshot.new_windows[i] = UINT64_C(9223372036854775807);
				snapshot.departed_windows[i] = 1;
			}
			snapshot.polling.requests[ASSOCIATION_COHORT] = UINT64_MAX;
		}
		if (scenario >= 11) {
			snapshot.source_limit_rejections = 1;
			if (scenario == 12) snapshot.source_tracking_alloc_failures = 1;
			snapshot.source_concentration_mask = 0;
		}
		memcpy(&before, &snapshot, sizeof(before)); memcpy(sources_before, sources, sizeof(sources));
		memcpy(asns_before, asns, sizeof(asns)); memcpy(countries_before, snapshot.countries, sizeof(countries_before));
		struct association_result result_before = association_evaluate(&snapshot.polling, snapshot.start_ns, snapshot.asof_ns, clock_ns, !analysis_sources_complete(&snapshot));
		for (size_t size = 0; size < sizeof(sizes) / sizeof(sizes[0]); size++) {
			terminal_width = sizes[size][0]; terminal_height = sizes[size][1];
			for (int view = 0; view < 5; view++) {
				population_bucket_view = view == 1; population_poll_view = view == 2 ? 1 : view == 3 ? 2 : 0; population_model_view = view == 4;
				for (int detail = 0; detail < 2; detail++) {
					struct live_frame frame = {0}; active_live_frame = &frame;
					population_detail_visible = detail; population_row_offset = 0; live_monochrome = detail;
					render_live_population_page(scenario == 0 ? NULL : &snapshot);
					assert(page1_rows(&frame) <= terminal_height - 2);
					for (const char *line = frame.data, *end; (end = strchr(line, '\n')) != NULL; line = end + 1)
						assert(end - line <= terminal_width);
					live_frame_finish(&frame); active_live_frame = NULL;
					assert(!frame.failed && decode_frame(plain, sizeof(plain), frame.data, terminal_width) == terminal_height - 1);
					if (scenario == 0) assert(strstr(plain, "N/A:") != NULL);
					else if (view == 0) {
						assert(strstr(plain, "SOURCE POPULATION") != NULL);
						assert(strstr(plain, analysis_sources_complete(&snapshot) ? "SESSION unique IPs" : "SESSION retained subset") != NULL);
						assert(strstr(plain, "MODE3 requests") != NULL);
						if (scenario == 2 && !detail) assert(strstr(plain, "N/A(young)") != NULL);
					}
					if (view == 4 && scenario != 0) {
						assert(strstr(plain, "Confidence: not quantified") != NULL);
						if (result_before.status != ASSOCIATION_READY) assert(strstr(plain, association_reasons[result_before.status]) != NULL);
						else { page5_association_format_range(bracket, sizeof(bracket), &result_before.scenarios[1]); assert(strstr(plain, bracket) != NULL); }
					}
					if (scenario == 4 && view != 4) assert(strstr(plain, "PARTIAL/stale") != NULL);
					free(frame.data);
				}
			}
		}
		struct association_result result_after = association_evaluate(&snapshot.polling, snapshot.start_ns, snapshot.asof_ns, clock_ns, !analysis_sources_complete(&snapshot));
		assert(memcmp(&result_before, &result_after, sizeof(result_before)) == 0);
		assert(memcmp(&snapshot, &before, sizeof(snapshot)) == 0);
		assert(memcmp(sources, sources_before, sizeof(sources)) == 0 && memcmp(asns, asns_before, sizeof(asns)) == 0);
		assert(memcmp(snapshot.countries, countries_before, sizeof(countries_before)) == 0);
		assert(memcmp(&capture_schedule, &schedule_before, sizeof(schedule_before)) == 0);
	}
	snapshot.source_limit_rejections = snapshot.source_tracking_alloc_failures = 0;
	terminal_width = 80; terminal_height = 24; population_model_view = population_bucket_view = 0;
	population_poll_view = 1; population_detail_visible = 1;
	{
		struct live_frame frame = {0}; population_row_offset = 0; active_live_frame = &frame;
		render_live_population_page(&snapshot); active_live_frame = NULL;
		assert(strstr(frame.data, "[512,1024)s") != NULL); /* Original bucket, never a mean masquerading as median. */
		assert(strstr(frame.data, "Observed packet mean") != NULL && strstr(frame.data, "13m20s") != NULL);
		free(frame.data);
	}
	population_poll_view = 2;
	{
		struct live_frame frame = {0}; population_row_offset = 0; active_live_frame = &frame;
		render_live_population_page(&snapshot); active_live_frame = NULL;
		assert(strstr(frame.data, "one median-bucket vote") != NULL && strstr(frame.data, "Mean N/A") != NULL);
		free(frame.data);
	}
	population_poll_view = population_bucket_view = population_model_view = population_detail_visible = 0; population_row_offset = 0;
	live_page = 5; live_key('d'); assert(population_detail_visible); live_key(']'); assert(population_row_offset == 1);
	live_key('p'); assert(!population_detail_visible && !population_row_offset && population_poll_view == 1);
	live_key('p'); live_key('p'); assert(population_poll_view == 0);
	live_key('b'); assert(population_bucket_view); live_key('m'); assert(population_model_view && !population_bucket_view);
	live_key('m'); assert(!population_model_view); live_monochrome = 0;
}

int
main(void)
{
	char *term = getenv("TERM") == NULL ? NULL : strdup(getenv("TERM"));
	char *no_color = getenv("NO_COLOR") == NULL ? NULL : strdup(getenv("NO_COLOR"));
	test_chrome();
	test_capabilities_help();
	test_keys();
	test_terminal_restore();
	test_original_and_cells();
	test_page1();
	test_country_display_names();
	test_page2();
	test_page3();
	test_page4();
	test_page4_scroll_coverage();
	test_page5();
	test_narrow_review_regressions();
	test_output_disconnect();
	test_capture_output_poll();
	if (term != NULL) { assert(setenv("TERM", term, 1) == 0); free(term); }
	else assert(unsetenv("TERM") == 0);
	if (no_color != NULL) { assert(setenv("NO_COLOR", no_color, 1) == 0); free(no_color); }
	else assert(unsetenv("NO_COLOR") == 0);
	puts("ntpgeo UI layout tests passed: five sizes/pages, immutable views, production POLLOUT retries, EINTR and disconnect");
	return 0;
}
