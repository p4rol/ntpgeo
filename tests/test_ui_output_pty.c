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
#include <sys/types.h>
#include <sys/ioctl.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <util.h>

#include "../src/ui_output.h"

struct test_frame {
	char *data;
	size_t length;
	char footer[128];
};

struct pty_writer {
	int fd;
	size_t calls, bytes, partial_writes, would_block;
};

static long
pty_write(void *context, const char *data, size_t length)
{
	struct pty_writer *writer = context;
	ssize_t written;

	writer->calls++;
	written = write(writer->fd, data, length);
	if (written > 0) {
		writer->bytes += (size_t)written;
		if ((size_t)written < length)
			writer->partial_writes++;
	} else if (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
		writer->would_block++;
	}
	return (long)written;
}

static int64_t
monotonic_ms(void)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now) == -1)
		return -1;
	return (int64_t)now.tv_sec * INT64_C(1000) +
	    (int64_t)now.tv_nsec / INT64_C(1000000);
}

static int
make_frame(struct test_frame *frame, unsigned int page, unsigned short columns,
    unsigned short rows)
{
	size_t row;
	size_t width = (size_t)columns;
	/* Oversized bodies force backpressure even for the smallest window. */
	size_t body_rows = (128U * 1024U) / width + 1;
	size_t capacity = body_rows * (width + 1) + 256;
	int length;

	frame->data = malloc(capacity);
	if (frame->data == NULL)
		return -1;
	length =
	    snprintf(frame->data, capacity, "\033[2J\033[HPage %u %s | %ux%u\n",
		page, page == 1 ? "Traffic" : "Networks", (unsigned int)columns,
		(unsigned int)rows);
	if (length < 0 || (size_t)length >= capacity)
		return -1;
	frame->length = (size_t)length;
	for (row = 0; row < body_rows; row++) {
		length = snprintf(frame->data + frame->length,
		    capacity - frame->length, "page=%u row=%06zu ", page, row);
		if (length < 0 || (size_t)length > width)
			return -1;
		memset(frame->data + frame->length + (size_t)length,
		    page == 1 ? 'T' : 'N', width - (size_t)length);
		frame->length += width;
		frame->data[frame->length++] = '\n';
	}
	length = snprintf(frame->footer, sizeof(frame->footer),
	    "\033[0mFOOTER page=%u %ux%u | 1-5 Pages Tab Next q Quit\n", page,
	    (unsigned int)columns, (unsigned int)rows);
	if (length < 0 || (size_t)length >= sizeof(frame->footer) ||
	    (size_t)length >= capacity - frame->length)
		return -1;
	memcpy(frame->data + frame->length, frame->footer, (size_t)length + 1);
	frame->length += (size_t)length;
	return 0;
}

#define CHECK(condition)                                                      \
	do {                                                                  \
		if (!(condition)) {                                           \
			fprintf(stderr,                                       \
			    "PTY %ux%u %s, line %d: %s (errno=%d: %s)\n",     \
			    (unsigned int)columns, (unsigned int)rows,        \
			    overlap ? "queued pages" : "no redraw", __LINE__, \
			    #condition, errno, strerror(errno));              \
			goto cleanup;                                         \
		}                                                             \
	} while (0)

static int
run_scenario(unsigned short columns, unsigned short rows, size_t read_cap,
    int overlap)
{
	struct ui_output_state state;
	struct test_frame first = {0}, second = {0};
	struct pty_writer writer = {.fd = -1};
	struct winsize window = {.ws_row = rows, .ws_col = columns};
	struct termios attributes;
	struct pollfd descriptors[2];
	char *expected = NULL, *captured = NULL;
	size_t expected_length = 0, captured_length = 0, retries = 0;
	int master = -1, slave = -1, flags, result = -1, drained;
	int64_t now, deadline;
	ssize_t received;
	char extra;

	ui_output_init(&state);
	now = monotonic_ms();
	CHECK(now >= 0);
	deadline = now + INT64_C(5000);
	CHECK(make_frame(&first, 1, columns, rows) == 0);
	if (overlap)
		CHECK(make_frame(&second, 2, columns, rows) == 0);
	expected_length = first.length + second.length;
	expected = malloc(expected_length);
	captured = malloc(expected_length + 1);
	CHECK(expected != NULL && captured != NULL);
	memcpy(expected, first.data, first.length);
	if (overlap)
		memcpy(expected + first.length, second.data, second.length);

	/*
	 * These private endpoints are never duped onto the process's real TTY.
	 */
	CHECK(openpty(&master, &slave, NULL, NULL, &window) == 0);
	CHECK(master != slave);
	CHECK(tcgetattr(slave, &attributes) == 0);
	cfmakeraw(&attributes);
	attributes.c_oflag &= (tcflag_t)~OPOST;
	CHECK(tcsetattr(slave, TCSANOW, &attributes) == 0);
	CHECK(tcgetattr(slave, &attributes) == 0);
	CHECK((attributes.c_oflag & OPOST) == 0);
	flags = fcntl(master, F_GETFL);
	CHECK(flags != -1 && fcntl(master, F_SETFL, flags | O_NONBLOCK) == 0);
	flags = fcntl(slave, F_GETFL);
	CHECK(flags != -1 && fcntl(slave, F_SETFL, flags | O_NONBLOCK) == 0);
	writer.fd = slave;
	CHECK(ui_output_submit(&state, first.data, first.length) == 0);

	/*
	 * No master reads yet: the kernel, not a scripted callback, blocks us.
	 */
	drained = ui_output_drain(&state, pty_write, &writer);
	CHECK(drained == 1 && ui_output_pending(&state));
	CHECK(writer.bytes > 0 && writer.bytes < first.length);
	CHECK(writer.partial_writes > 0 && writer.would_block > 0);
	CHECK(writer.calls <= 64 && writer.bytes <= 64U * 1024U);
	CHECK(state.active.offset == writer.bytes);
	if (overlap) {
		/*
		 * Preserve the partially emitted page before starting the next
		 * one.
		 */
		CHECK(
		    ui_output_submit(&state, second.data, second.length) == 0);
	}

	/* No submissions/redraws in this loop: POLLOUT alone resumes output. */
	while (ui_output_pending(&state) || captured_length < expected_length) {
		size_t calls_before, bytes_before, amount;
		int ready;

		now = monotonic_ms();
		CHECK(now >= 0 && now < deadline);
		descriptors[0].fd = master;
		descriptors[0].events = POLLIN;
		descriptors[0].revents = 0;
		descriptors[1].fd = slave;
		descriptors[1].events = ui_output_pending(&state) ? POLLOUT : 0;
		descriptors[1].revents = 0;
		ready = poll(descriptors, 2, (int)(deadline - now));
		if (ready == -1 && errno == EINTR)
			continue;
		CHECK(ready > 0);
		CHECK((descriptors[0].revents &
			  (POLLERR | POLLHUP | POLLNVAL)) == 0);
		CHECK((descriptors[1].revents &
			  (POLLERR | POLLHUP | POLLNVAL)) == 0);
		if ((descriptors[0].revents & POLLIN) != 0) {
			/*
			 * One capped read per readiness event deliberately
			 * throttles us.
			 */
			amount = expected_length + 1 - captured_length;
			if (amount > read_cap)
				amount = read_cap;
			received =
			    read(master, captured + captured_length, amount);
			if (received < 0) {
				CHECK(errno == EINTR || errno == EAGAIN ||
				    errno == EWOULDBLOCK);
			} else {
				CHECK(received > 0);
				captured_length += (size_t)received;
				CHECK(captured_length <= expected_length);
			}
		}
		if ((descriptors[1].revents & POLLOUT) != 0) {
			calls_before = writer.calls;
			bytes_before = writer.bytes;
			drained = ui_output_drain(&state, pty_write, &writer);
			retries++;
			CHECK(drained == 0 || drained == 1);
			CHECK(
			    (drained == 1) == (ui_output_pending(&state) != 0));
			CHECK(writer.calls - calls_before <= 64);
			CHECK(writer.bytes - bytes_before <= 64U * 1024U);
		}
	}
	CHECK(retries > 0 && !ui_output_pending(&state));
	CHECK(writer.bytes == expected_length &&
	    captured_length == expected_length);
	CHECK(memcmp(captured, expected, expected_length) == 0);
	CHECK(memcmp(captured + first.length - strlen(first.footer),
		  first.footer, strlen(first.footer)) == 0);
	if (overlap) {
		CHECK(memcmp(captured + first.length, "\033[2J\033[H", 7) == 0);
		CHECK(memcmp(captured + captured_length - strlen(second.footer),
			  second.footer, strlen(second.footer)) == 0);
	}
	CHECK(state.replaced_frames == 0 && state.write_failures == 0);
	CHECK(ui_output_drain(&state, pty_write, &writer) == 0);
	CHECK(writer.bytes == expected_length);
	received = read(master, &extra, sizeof(extra));
	CHECK(received == -1 && (errno == EAGAIN || errno == EWOULDBLOCK));
	now = monotonic_ms();
	CHECK(now >= 0 && now <= deadline);
	result = 0;

cleanup:
	ui_output_destroy(&state);
	if (slave != -1)
		close(slave);
	if (master != -1 && master != slave)
		close(master);
	free(first.data);
	free(second.data);
	free(expected);
	free(captured);
	return result;
}

int
main(void)
{
	size_t index;
	static const unsigned short dimensions[][2] = {{80, 24}, {120, 40},
	    {237, 62}};

	for (index = 0; index < sizeof(dimensions) / sizeof(dimensions[0]);
	    index++) {
		int overlap;
		for (overlap = 0; overlap <= 1; overlap++) {
			if (run_scenario(dimensions[index][0],
				dimensions[index][1], overlap ? 1024U : 256U,
				overlap) != 0)
				return 1;
		}
	}
	puts("ui output PTY tests passed: partial write/EAGAIN, POLLOUT "
	     "without redraw, ordered pages and footers");
	return 0;
}
