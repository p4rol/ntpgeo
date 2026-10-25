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
test_frame_transport(void)
{
	static const int sizes[][2] = {{80,24}, {100,30}, {120,40}, {160,45}, {200,60}, {237,62}};
	char bytes[32768];
	for (size_t size = 0; size < sizeof(sizes) / sizeof(sizes[0]); size++) {
		size_t length = 7;
		memcpy(bytes, "\033[2J\033[H", length);
		for (int row = 0; row < sizes[size][1] - 1; row++) {
			memset(bytes + length, row == 0 ? 'H' : row == sizes[size][1] - 2 ? 'F' : 'x', (size_t)sizes[size][0]);
			length += (size_t)sizes[size][0]; bytes[length++] = '\n';
		}
		struct live_frame frame = {.data = bytes, .length = length};
		output_length = 0; write_chunk = 7; write_interrupt = 1; write_allowance = SIZE_MAX;
		assert(live_frame_write(&frame) == 0);
		struct pollfd descriptor;
		while (live_output_pollfd(&descriptor)) {
			assert(descriptor.fd == STDOUT_FILENO && descriptor.events == POLLOUT);
			assert(live_output_dispatch(POLLOUT) >= 0);
		}
		assert(output_length == frame.length && memcmp(output, frame.data, frame.length) == 0);
		for (int tick = 0; tick < 20; tick++) {
			output_length = 0; write_chunk = sizeof(output); write_allowance = frame.length / 2;
			assert(live_frame_write(&frame) == 0);
			assert(output_length > 0 && output_length < frame.length);
			assert(live_output_pollfd(&descriptor));
			assert(live_output_dispatch(0) == 0 && output_length == frame.length / 2);
			write_allowance = SIZE_MAX;
			assert(live_output_dispatch(POLLOUT) == 0 && !live_output_pollfd(&descriptor));
			assert(output_length == frame.length && memcmp(output, frame.data, frame.length) == 0);
		}
	}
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
	live_tty_enabled = 1; ui_context.page = 1;
	ui_context.help_visible = ui_context.monochrome = 0;
	memset(&live_key_decoder, 0, sizeof(live_key_decoder));
	memset(input, '\t', 4201); memcpy(input + 4201, "C5", 2);
	input_length = 4203; input_position = 0;
	live_keyboard_poll(); assert(input_position == 4096 && ui_context.page == 2 && !ui_context.monochrome);
	live_keyboard_poll(); assert(input_position == input_length && ui_context.page == 5 && ui_context.monochrome);
	feed("1?", 2); live_keyboard_poll(); assert(ui_context.page == 1 && ui_context.help_visible);
	static const char arrow[] = "\033[1;5C";
	for (size_t i = 0; i < sizeof(arrow) - 1; i++) {
		feed(arrow + i, 1); clock_ns += 10000000ULL; live_keyboard_poll();
		assert(ui_context.help_visible == (i + 1 == sizeof(arrow) - 1));
	}
	assert(ui_context.page == 2);
	feed("\033O", 2); live_keyboard_poll(); assert(ui_context.page == 2 && !ui_context.help_visible);
	feed("D", 1); live_keyboard_poll(); assert(ui_context.page == 1 && ui_context.help_visible);
	feed("\033[Z", 3); live_keyboard_poll(); assert(ui_context.page == 5);
	feed("\033[C\033OD", 6); read_chunk = 1; live_keyboard_poll(); read_chunk = sizeof(input);
	assert(ui_context.page == 5 && ui_context.help_visible);
	feed("\033", 1); live_keyboard_poll(); assert(!ui_context.help_visible);
	feed("", 0); clock_ns += 100000000ULL; live_keyboard_poll(); assert(!ui_context.help_visible);
	feed("?\033[", 3); live_keyboard_poll(); assert(!ui_context.help_visible);
	feed("", 0); clock_ns += 150000000ULL; live_keyboard_poll();
	feed("2", 1); live_keyboard_poll(); assert(ui_context.page == 2 && !ui_context.help_visible);
	feed("??", 2); live_keyboard_poll(); assert(!ui_context.help_visible);
	feed("\033X5", 3); live_keyboard_poll(); assert(ui_context.page == 5);
	ui_context.page = 1; ui_context.country_view = ui_context.traffic_rates_view = 0;
	live_key('r'); assert(ui_context.traffic_rates_view); live_key('v'); assert(!ui_context.traffic_rates_view && ui_context.country_view == 1);
	live_key('v'); assert(ui_context.country_view == 2); live_key('v'); assert(ui_context.country_view == 0);
	ui_context.page = 2; ui_context.asn_view = 0;
	live_key('v'); assert(ui_context.asn_view == 1); live_key('v'); live_key('v'); assert(ui_context.asn_view == 0);
	ui_context.sort_cache_count = 100; ui_context.asn_detail_visible = 0; ui_context.asn_row_offset = 5;
	feed("\033[A", 3); live_keyboard_poll(); assert(ui_context.asn_row_offset == 4);
	feed("\033[B", 3); live_keyboard_poll(); assert(ui_context.asn_row_offset == 5);
	feed("\033[5~", 4); live_keyboard_poll(); assert(ui_context.asn_row_offset == 0);
	feed("\033[6~", 4); live_keyboard_poll(); assert(ui_context.asn_row_offset > 0);
	ui_context.sort_cache_count = 0;
	ui_context.page = 1; ui_context.traffic_rates_view = ui_context.country_view = ui_context.traffic_detail_view = 0;
	ui_context.traffic_row_count = 100; ui_context.traffic_row_offset = 5;
	feed("\033[A", 3); live_keyboard_poll(); assert(ui_context.traffic_row_offset == 4);
	feed("\033[B", 3); live_keyboard_poll(); assert(ui_context.traffic_row_offset == 5);
	feed("\033[5~", 4); live_keyboard_poll(); assert(ui_context.traffic_row_offset == 0);
	feed("\033[6~", 4); live_keyboard_poll(); assert(ui_context.traffic_row_offset > 0);
	ui_context.traffic_row_count = 0;
	ui_context.page = 2;
	static const unsigned char sorts[] = {'s', 'P', 'S', 'a', 'r'};
	static const enum asn_sort_mode modes[] = {ASN_SORT_SOURCES, ASN_SORT_PACKETS,
	    ASN_SORT_SHARE, ASN_SORT_ACTIVE5, ASN_SORT_PACKET_SOURCE};
	for (size_t i = 0; i < sizeof(sorts); i++) {
		uint64_t generation = ui_context.cache_generation;
		ui_context.sort_cache_count = 10;
		live_key(sorts[i]); assert(ui_context.sort_mode == modes[i] && !ui_context.sort_cache_count && ui_context.cache_generation == generation + 1);
	}
	ui_context.page = 3; ui_context.ntp_view = 0;
	for (int i = 1; i <= 4; i++) { live_key('v'); assert(ui_context.ntp_view == i % 4); }
	ui_context.page = 5; ui_context.population_bucket_view = ui_context.population_poll_view = ui_context.population_model_view = 0;
	live_key('b'); assert(ui_context.population_bucket_view);
	live_key('p'); assert(!ui_context.population_bucket_view && ui_context.population_poll_view == 1);
	live_key('p'); assert(ui_context.population_poll_view == 2); live_key('p'); assert(!ui_context.population_poll_view);
	live_key('m'); assert(ui_context.population_model_view); live_key('b'); assert(!ui_context.population_model_view);
	stop_requested = 0; ui_context.help_visible = 1;
	feed("\033[q", 3); live_keyboard_poll(); assert(stop_requested);
	stop_requested = 0; feed("\003", 1); live_keyboard_poll(); assert(stop_requested);
	stop_requested = 0; ui_context.help_visible = ui_context.monochrome = 0;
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
	live_stdin_tty = live_stdout_tty = 1; options.output_mode = OUTPUT_AUTO;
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
		options.output_mode = mode == 2 ? OUTPUT_PLAIN : OUTPUT_AUTO;
		assert(setenv("TERM", mode == 3 ? "dumb" : "xterm", 1) == 0);
		unsigned int calls = getterm_calls;
		assert(live_terminal_setup() == 0 && !live_tty_enabled && getterm_calls == calls);
	}
}

int
main(void)
{
	test_keys();
	test_terminal_restore();
	test_frame_transport();
	test_output_disconnect();
	test_capture_output_poll();
	puts("ntpgeo production UI I/O tests passed");
	return 0;
}
