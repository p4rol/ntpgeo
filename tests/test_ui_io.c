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

/*
 * The capture loop's readiness step (capture_poll_ready): capture input and
 * pending live output share one poll. Moves with the capture session.
 */
#include "../src/coordinator.h"
#include "check.h"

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
			CHECK(descriptors[i].events == POLLOUT);
			poll_stdout_seen++;
			descriptors[i].revents = poll_output_events;
		} else {
			CHECK(descriptors[i].fd ==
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
	CHECK(id == CLOCK_MONOTONIC);
	ts->tv_sec = (time_t)(clock_ns / 1000000000ULL);
	ts->tv_nsec = (long)(clock_ns % 1000000000ULL);
	return 0;
}

ssize_t
ui_test_write(int fd, const void *buffer, size_t size)
{
	CHECK(fd == STDOUT_FILENO);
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
	CHECK(size < sizeof(output) - output_length);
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
	CHECK(live_terminal_write_frame(&terminal, &frame) == 0 &&
	    output_length == 4);
	write_allowance = SIZE_MAX;
	/*
	 * Exercise the same readiness step used by run_capture(), before
	 * redraw.
	 */
	CHECK(capture_poll_ready(1) == 1 && poll_stdout_seen == 1);
	CHECK(!ui_output_pending(&terminal.output) &&
	    output_length == frame.length);
	CHECK(memcmp(output, frame.data, frame.length) == 0);
	CHECK(memcmp(&before, &capture_schedule, sizeof(before)) == 0);
	CHECK(capture_poll_ready(1) == 1 && poll_stdout_seen == 0);
	output_length = 0;
	write_allowance = 4;
	CHECK(live_terminal_write_frame(&terminal, &frame) == 0);
	write_allowance = SIZE_MAX;
	poll_interrupt = 1;
	CHECK(capture_poll_ready(1) == 0 && output_length == 4);
	/* Discard stale stdout revents after EINTR. */
	CHECK(ui_output_pending(&terminal.output));
	CHECK(capture_poll_ready(1) == 1 && output_length == frame.length);
	output_length = 0;
	write_allowance = 4;
	CHECK(live_terminal_write_frame(&terminal, &frame) == 0);
	poll_output_events = POLLHUP;
	CHECK(capture_poll_ready(1) == 1 && terminal.output_disabled);
	CHECK(!ui_output_pending(&terminal.output) &&
	    diagnostic_events.count == 1);
	terminal.redraw_requested = terminal.resize_requested = 1;
	capture_schedule.redraw_deadline = 0;
	poll_capture_events = 0;
	CHECK(capture_poll_ready(1) == 0 && poll_stdout_seen == 0 &&
	    poll_timeout_seen > 0);
	CHECK(output_length == 4 && diagnostic_events.count == 1);
	CHECK(live_terminal_write_frame(&terminal, &frame) == -1);
	CHECK(capture_poll_ready(1) == 0 && diagnostic_events.count == 1);
	write_allowance = SIZE_MAX;
	capture_state.io.selectable_fd = original_capture_fd;
	terminal.output_disabled = terminal.redraw_requested =
	    terminal.resize_requested = 0;
	diagnostic_destroy(&diagnostic_events);
}

/*
 * The capture process exits after its last message: a hang-up, with or
 * without data, means the channel is read, so that message is logged.
 * Before 3.87.0 a hang-up ended capture with "capture poll descriptor
 * error" and the capture process's own reason was never read. Only a
 * descriptor that is not open is an error here.
 */
static void
test_capture_hangup_read(void)
{
	static const short readable[] = {POLLHUP, POLLIN | POLLHUP, POLLERR,
	    POLLIN};
	int original_capture_fd = capture_state.io.selectable_fd;
	size_t i;

	terminal.output_disabled = terminal.tty_enabled = stop_requested = 0;
	capture_state.io.selectable_fd = 99;
	capture_schedule_init(&capture_schedule, clock_ns, 0);
	poll_output_events = 0;
	for (i = 0; i < sizeof(readable) / sizeof(readable[0]); i++) {
		poll_capture_events = readable[i];
		CHECK(capture_poll_ready(0) == 1);
	}
	poll_capture_events = POLLNVAL;
	CHECK(capture_poll_ready(0) == -1);
	poll_capture_events = 0;
	capture_state.io.selectable_fd = original_capture_fd;
}

int
main(void)
{
	coordinator_clock.gettime = ui_test_clock_gettime;
	test_capture_output_poll();
	test_capture_hangup_read();
	puts("ntpgeo capture-loop readiness tests passed (live output and "
	     "capture poll)");
	return 0;
}
