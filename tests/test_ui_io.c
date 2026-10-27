#include <assert.h>

/*
 * The capture loop's readiness step (capture_poll_ready): capture input and
 * pending live output share one poll. Moves with the capture session.
 */
#include "../coordinator.h"

static uint64_t clock_ns = 1000000000ULL;
static char output[65536];
static size_t output_length, write_chunk = sizeof(output);
static int write_interrupt;
static size_t write_allowance = SIZE_MAX;
static int write_failure, write_zero;
static short poll_output_events, poll_capture_events;
static int poll_interrupt, poll_stdout_seen, poll_timeout_seen;

/* coordinator.o is linked: its poll(2) comes here (--wrap). */
int __wrap_poll(struct pollfd *, nfds_t, int);
int ui_test_poll(struct pollfd *, nfds_t, int);
int
__wrap_poll(struct pollfd *descriptors, nfds_t count, int timeout)
{
	return ui_test_poll(descriptors, count, timeout);
}

int
ui_test_poll(struct pollfd *descriptors, nfds_t count, int timeout)
{
	nfds_t i;
	int ready = 0;
	poll_stdout_seen = 0;
	poll_timeout_seen = timeout;
	for (i = 0; i < count; i++) {
		if (descriptors[i].fd == STDOUT_FILENO) {
			assert(descriptors[i].events == POLLOUT);
			poll_stdout_seen++;
			descriptors[i].revents = poll_output_events;
		} else {
			assert(descriptors[i].fd ==
			    capture_state.io.selectable_fd);
			descriptors[i].revents = poll_capture_events;
		}
		if (descriptors[i].revents != 0)
			ready++;
	}
	if (poll_interrupt) {
		poll_interrupt = 0;
		errno = EINTR;
		return -1;
	}
	return ready;
}

/* The terminal module is linked, not included: its writes come here too. */
ssize_t __wrap_write(int, const void *, size_t);
ssize_t ui_test_write(int, const void *, size_t);
ssize_t
__wrap_write(int fd, const void *buffer, size_t size)
{
	return ui_test_write(fd, buffer, size);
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
ui_test_write(int fd, const void *buffer, size_t size)
{
	assert(fd == STDOUT_FILENO);
	if (write_interrupt) {
		write_interrupt = 0;
		errno = EINTR;
		return -1;
	}
	if (write_failure) {
		errno = EPIPE;
		return -1;
	}
	if (write_zero)
		return 0;
	if (write_allowance == 0) {
		errno = EAGAIN;
		return -1;
	}
	if (size > write_chunk)
		size = write_chunk;
	if (size > write_allowance)
		size = write_allowance;
	assert(size < sizeof(output) - output_length);
	memcpy(output + output_length, buffer, size);
	output_length += size;
	write_allowance -= size;
	output[output_length] = '\0';
	return (ssize_t)size;
}

static void
test_capture_output_poll(void)
{
	struct live_frame frame = {.data = "\033[2J\033[HROW\nFOOTER\n"};
	struct capture_schedule before;
	int original_capture_fd = capture_state.io.selectable_fd;
	frame.length = strlen(frame.data);
	diagnostic_init(&diagnostic_events);
	ui_output_destroy(&terminal.output);
	ui_output_init(&terminal.output);
	terminal.output_disabled = terminal.tty_enabled = stop_requested = 0;
	terminal.redraw_requested = terminal.resize_requested = 0;
	capture_state.io.selectable_fd = 99;
	capture_schedule_init(&capture_schedule, clock_ns, 0);
	capture_schedule.service_deadline = clock_ns + CAPTURE_SERVICE_NS;
	capture_schedule.redraw_deadline = clock_ns + RATE_SAMPLE_NS;
	before = capture_schedule;
	poll_capture_events = POLLIN;
	poll_output_events = POLLOUT;
	output_length = 0;
	write_chunk = sizeof(output);
	write_allowance = 4;
	assert(live_terminal_write_frame(&terminal, &frame) == 0 &&
	    output_length == 4);
	write_allowance = SIZE_MAX;
	/*
	 * Exercise the same readiness step used by run_capture(), before
	 * redraw.
	 */
	assert(capture_poll_ready(1) == 1 && poll_stdout_seen == 1);
	assert(!ui_output_pending(&terminal.output) &&
	    output_length == frame.length);
	assert(memcmp(output, frame.data, frame.length) == 0);
	assert(memcmp(&before, &capture_schedule, sizeof(before)) == 0);
	assert(capture_poll_ready(1) == 1 && poll_stdout_seen == 0);
	output_length = 0;
	write_allowance = 4;
	assert(live_terminal_write_frame(&terminal, &frame) == 0);
	write_allowance = SIZE_MAX;
	poll_interrupt = 1;
	assert(capture_poll_ready(1) == 0 && output_length == 4);
	/* Discard stale stdout revents after EINTR. */
	assert(ui_output_pending(&terminal.output));
	assert(capture_poll_ready(1) == 1 && output_length == frame.length);
	output_length = 0;
	write_allowance = 4;
	assert(live_terminal_write_frame(&terminal, &frame) == 0);
	poll_output_events = POLLHUP;
	assert(capture_poll_ready(1) == 1 && terminal.output_disabled);
	assert(!ui_output_pending(&terminal.output) &&
	    diagnostic_events.count == 1);
	terminal.redraw_requested = terminal.resize_requested = 1;
	capture_schedule.redraw_deadline = 0;
	poll_capture_events = 0;
	assert(capture_poll_ready(1) == 0 && poll_stdout_seen == 0 &&
	    poll_timeout_seen > 0);
	assert(output_length == 4 && diagnostic_events.count == 1);
	assert(live_terminal_write_frame(&terminal, &frame) == -1);
	assert(capture_poll_ready(1) == 0 && diagnostic_events.count == 1);
	write_allowance = SIZE_MAX;
	capture_state.io.selectable_fd = original_capture_fd;
	terminal.output_disabled = terminal.redraw_requested =
	    terminal.resize_requested = 0;
	diagnostic_destroy(&diagnostic_events);
}

int
main(void)
{
	coordinator_clock.gettime = ui_test_clock_gettime;
	test_capture_output_poll();
	puts("ntpgeo capture-loop readiness tests passed (live output and "
	     "capture poll)");
	return 0;
}
