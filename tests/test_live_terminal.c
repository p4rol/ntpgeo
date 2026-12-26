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
/*
 * The live terminal module on its own: keys, raw-mode setup and restore,
 * non-blocking frame output and disconnects. Terminal system calls are
 * replaced at link time (-Wl,--wrap) so nothing touches the real tty.
 */
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../src/live_terminal.h"
#include "check.h"

ssize_t __wrap_read(int, void *, size_t);
ssize_t __wrap_write(int, const void *, size_t);
int __wrap_fcntl(int, int, ...);
int __wrap_tcgetattr(int, struct termios *);
int __wrap_tcsetattr(int, int, const struct termios *);

static struct ui_context ui;
static struct diagnostic_sink diagnostics;
static struct live_terminal t = LIVE_TERMINAL_INITIALIZER;
static int stop_requested;

static void
stop_key(void)
{
	stop_requested = 1;
}

static unsigned char input[12000];
static size_t input_length, input_position, read_chunk = sizeof(input);
static uint64_t clock_ns = 1000000000ULL;
static struct termios original_termios, current_termios;
static int fd_flags, stdout_fd_flags, getfl_failure, setfl_failure,
    getterm_failure, setterm_failure;
static unsigned int getfl_calls, setfl_calls, getterm_calls, setterm_calls;
static char output[65536];
static size_t output_length, write_chunk = sizeof(output);
static int write_interrupt;
static size_t write_allowance = SIZE_MAX;
static int write_failure, write_zero;

ssize_t
__wrap_read(int fd, void *buffer, size_t size)
{
	size_t length = input_length - input_position;
	CHECK(fd == STDIN_FILENO || fd == STDOUT_FILENO);
	if (length == 0) {
		errno = EAGAIN;
		return -1;
	}
	if (length > size)
		length = size;
	if (length > read_chunk)
		length = read_chunk;
	memcpy(buffer, input + input_position, length);
	input_position += length;
	return (ssize_t)length;
}

ssize_t
__wrap_write(int fd, const void *buffer, size_t size)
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

int
__wrap_fcntl(int fd, int command, ...)
{
	va_list ap;
	CHECK(fd == STDIN_FILENO || fd == STDOUT_FILENO);
	if (command == F_GETFL) {
		getfl_calls++;
		if (getfl_failure) {
			errno = EIO;
			return -1;
		}
		return fd == STDIN_FILENO ? fd_flags : stdout_fd_flags;
	}
	CHECK(command == F_SETFL);
	setfl_calls++;
	if (setfl_failure) {
		setfl_failure--;
		errno = EIO;
		return -1;
	}
	va_start(ap, command);
	if (fd == STDIN_FILENO)
		fd_flags = va_arg(ap, int);
	else
		stdout_fd_flags = va_arg(ap, int);
	va_end(ap);
	return 0;
}

int
__wrap_tcgetattr(int fd, struct termios *attributes)
{
	CHECK(fd == STDIN_FILENO);
	getterm_calls++;
	if (getterm_failure) {
		errno = EIO;
		return -1;
	}
	*attributes = current_termios;
	return 0;
}

int
__wrap_tcsetattr(int fd, int action, const struct termios *attributes)
{
	CHECK(fd == STDIN_FILENO && action == TCSAFLUSH);
	setterm_calls++;
	if (setterm_failure) {
		setterm_failure--;
		errno = EIO;
		return -1;
	}
	current_termios = *attributes;
	return 0;
}

static void
test_output_disconnect(void)
{
	size_t i;
	struct live_frame frame = {.data = "test", .length = 4};
	struct pollfd descriptor;
	static const short events[] = {POLLERR, POLLHUP, POLLNVAL};
	diagnostic_init(&diagnostics);
	for (i = 0; i < 5; i++) {
		ui_output_destroy(&t.output);
		ui_output_init(&t.output);
		t.output_disabled = 0;
		CHECK(
		    ui_output_submit(&t.output, frame.data, frame.length) == 0);
		if (i >= 3) {
			write_failure = i == 3;
			write_zero = i == 4;
		}
		CHECK(live_terminal_output_dispatch(&t,
			   (short)(i < 3 ? events[i] : POLLOUT)) == -1);
		CHECK(t.output_disabled &&
		    !live_terminal_output_pollfd(&t, &descriptor));
		CHECK(!ui_output_pending(&t.output) &&
		    t.output.write_failures == 1);
		CHECK(live_terminal_write_frame(&t, &frame) == -1);
		CHECK(live_terminal_output_dispatch(&t, POLLOUT) == -1);
		CHECK(t.output.write_failures == 1);
		write_failure = write_zero = 0;
	}
	CHECK(diagnostics.count == 5);
	diagnostic_destroy(&diagnostics);
	ui_output_destroy(&t.output);
	ui_output_init(&t.output);
	t.output_disabled = 0;
}

static void
test_frame_transport(void)
{
	size_t size;
	static const int sizes[][2] = {{80, 24}, {100, 30}, {120, 40},
	    {160, 45}, {200, 60}, {237, 62}};
	char bytes[32768];
	for (size = 0; size < sizeof(sizes) / sizeof(sizes[0]); size++) {
		int row;
		int tick;
		size_t length = 7;
		memcpy(bytes, "\033[2J\033[H", length);
		for (row = 0; row < sizes[size][1] - 1; row++) {
			memset(bytes + length,
			    row == 0                      ? 'H' :
				row == sizes[size][1] - 2 ? 'F' :
							    'x',
			    (size_t)sizes[size][0]);
			length += (size_t)sizes[size][0];
			bytes[length++] = '\n';
		}
		struct live_frame frame = {.data = bytes, .length = length};
		output_length = 0;
		write_chunk = 7;
		write_interrupt = 1;
		write_allowance = SIZE_MAX;
		CHECK(live_terminal_write_frame(&t, &frame) == 0);
		struct pollfd descriptor;
		while (live_terminal_output_pollfd(&t, &descriptor)) {
			CHECK(descriptor.fd == STDOUT_FILENO &&
			    descriptor.events == POLLOUT);
			CHECK(live_terminal_output_dispatch(&t, POLLOUT) >= 0);
		}
		CHECK(output_length == frame.length &&
		    memcmp(output, frame.data, frame.length) == 0);
		for (tick = 0; tick < 20; tick++) {
			output_length = 0;
			write_chunk = sizeof(output);
			write_allowance = frame.length / 2;
			CHECK(live_terminal_write_frame(&t, &frame) == 0);
			CHECK(
			    output_length > 0 && output_length < frame.length);
			CHECK(live_terminal_output_pollfd(&t, &descriptor));
			CHECK(live_terminal_output_dispatch(&t, 0) == 0 &&
			    output_length == frame.length / 2);
			write_allowance = SIZE_MAX;
			CHECK(
			    live_terminal_output_dispatch(&t, POLLOUT) == 0 &&
			    !live_terminal_output_pollfd(&t, &descriptor));
			CHECK(output_length == frame.length &&
			    memcmp(output, frame.data, frame.length) == 0);
		}
	}
}

static void
feed(const char *keys, size_t length)
{
	CHECK(length <= sizeof(input));
	memcpy(input, keys, length);
	input_length = length;
	input_position = 0;
}

static void
test_keys(void)
{
	t.tty_enabled = 1;
	ui.page = 1;
	ui.help_visible = ui.monochrome = 0;
	memset(&t.key_decoder, 0, sizeof(t.key_decoder));
	memset(input, '\t', 4201);
	memcpy(input + 4201, "C5", 2);
	input_length = 4203;
	input_position = 0;
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(input_position == 4096 && ui.page == 1 + 4096 % UI_PAGE_COUNT &&
	    !ui.monochrome);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(input_position == input_length && ui.page == 5 && ui.monochrome);
	feed("1?", 2);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(ui.page == 1 && ui.help_visible);
	static const char arrow[] = "\033[1;5C";
	for (size_t i = 0; i < sizeof(arrow) - 1; i++) {
		feed(arrow + i, 1);
		clock_ns += 10000000ULL;
		live_terminal_keyboard_poll(&t, clock_ns);
		CHECK(ui.help_visible == (i + 1 == sizeof(arrow) - 1));
	}
	CHECK(ui.page == 2);
	feed("\033O", 2);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(ui.page == 2 && !ui.help_visible);
	feed("D", 1);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(ui.page == 1 && ui.help_visible);
	feed("\033[Z", 3);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(ui.page == UI_PAGE_COUNT);
	feed("\033[C\033OD", 6);
	read_chunk = 1;
	live_terminal_keyboard_poll(&t, clock_ns);
	read_chunk = sizeof(input);
	CHECK(ui.page == UI_PAGE_COUNT && ui.help_visible);
	feed("\033", 1);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(!ui.help_visible);
	feed("", 0);
	clock_ns += 100000000ULL;
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(!ui.help_visible);
	feed("?\033[", 3);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(!ui.help_visible);
	feed("", 0);
	clock_ns += 150000000ULL;
	live_terminal_keyboard_poll(&t, clock_ns);
	feed("2", 1);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(ui.page == 2 && !ui.help_visible);
	feed("??", 2);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(!ui.help_visible);
	feed("\033X4", 3);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(ui.page == 4);
	feed("6", 1);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(ui.page == UI_PAGE_HEALTH);
	ui.rates_view = 0;
	live_terminal_key(&t, 'r');
	CHECK(ui.rates_view);
	live_terminal_key(&t, 'r');
	CHECK(!ui.rates_view);
	ui.page = UI_PAGE_COUNTRY;
	ui.country_view = 0;
	live_terminal_key(&t, 'r');
	CHECK(!ui.rates_view);
	live_terminal_key(&t, 'v');
	CHECK(ui.country_view == 1);
	live_terminal_key(&t, 'v');
	CHECK(ui.country_view == 2);
	live_terminal_key(&t, 'v');
	CHECK(ui.country_view == 0);
	ui.page = 2;
	ui.asn_view = 0;
	live_terminal_key(&t, 'v');
	CHECK(ui.asn_view == 1);
	live_terminal_key(&t, 'v');
	live_terminal_key(&t, 'v');
	CHECK(ui.asn_view == 0);
	ui.sort_cache_count = 100;
	ui.asn_detail_visible = 0;
	ui.asn_row_offset = 5;
	feed("\033[A", 3);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(ui.asn_row_offset == 4);
	feed("\033[B", 3);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(ui.asn_row_offset == 5);
	feed("\033[5~", 4);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(ui.asn_row_offset == 0);
	feed("\033[6~", 4);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(ui.asn_row_offset > 0);
	ui.sort_cache_count = 0;
	ui.page = UI_PAGE_COUNTRY;
	ui.country_view = ui.traffic_detail_view = 0;
	ui.traffic_row_count = 100;
	ui.traffic_row_offset = 5;
	feed("\033[A", 3);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(ui.traffic_row_offset == 4);
	feed("\033[B", 3);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(ui.traffic_row_offset == 5);
	feed("\033[5~", 4);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(ui.traffic_row_offset == 0);
	feed("\033[6~", 4);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(ui.traffic_row_offset > 0);
	ui.traffic_row_count = 0;
	ui.page = UI_PAGE_SOURCES;
	ui.source_detail_visible = 0;
	ui.source_row_count = 100;
	ui.source_row_offset = 5;
	feed("\033[A", 3);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(ui.source_row_offset == 4);
	feed("\033[B", 3);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(ui.source_row_offset == 5);
	feed("\033[5~", 4);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(ui.source_row_offset == 0);
	feed("\033[6~", 4);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(ui.source_row_offset > 0);
	ui.source_row_count = ui.source_row_offset = 0;
	/*
	 * s, S and r sort the table on screen and invalidate its cached order.
	 */
	ui.page = UI_PAGE_NETWORKS;
	ui.asn_view = 0;
	ui.asn_detail_visible = 0;
	int column = ui.sort_column[UI_TABLE_NETWORKS];
	uint64_t generation = ui.cache_generation;
	live_terminal_key(&t, 's');
	CHECK(ui.sort_column[UI_TABLE_NETWORKS] == column + 1 &&
	    ui.cache_generation == generation + 1);
	live_terminal_key(&t, 'S');
	CHECK(ui.sort_column[UI_TABLE_NETWORKS] == column);
	live_terminal_key(&t, 'r');
	CHECK(ui.sort_reverse[UI_TABLE_NETWORKS] == 1);
	live_terminal_key(&t, 'r');
	CHECK(ui.sort_reverse[UI_TABLE_NETWORKS] == 0);
	ui.asn_detail_visible = 1;
	generation = ui.cache_generation;
	live_terminal_key(&t, 's');
	CHECK(ui.sort_column[UI_TABLE_NETWORKS] == column &&
	    ui.cache_generation == generation);
	ui.asn_detail_visible = 0;
	ui.page = UI_PAGE_PROTOCOL;
	ui.ntp_view = 0;
	for (int i = 1; i <= 4; i++) {
		live_terminal_key(&t, 'v');
		CHECK(ui.ntp_view == i % 4);
	}
	stop_requested = 0;
	ui.help_visible = 1;
	feed("\033[q", 3);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(!stop_requested && ui.quit_confirm); /* q asks first */
	feed("y", 1);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(stop_requested);
	stop_requested = 0;
	feed("\003", 1);
	live_terminal_keyboard_poll(&t, clock_ns);
	CHECK(stop_requested);
	stop_requested = 0;
	ui.help_visible = ui.monochrome = 0;
	t.tty_enabled = 0;
}

static void
test_terminal_restore(void)
{
	int nonblock;
	int failure;
	int mode;
	memset(&original_termios, 0, sizeof(original_termios));
	original_termios.c_iflag = ICRNL;
	original_termios.c_oflag = OPOST | ONLCR;
	original_termios.c_lflag = ISIG | ICANON | ECHO;
	original_termios.c_cflag = CS8;
	t.stdin_tty = t.stdout_tty = 1;
	t.plain = 0;
	CHECK(setenv("TERM", "xterm", 1) == 0);
	for (nonblock = 0; nonblock <= 1; nonblock++) {
		unsigned int restores;
		int original_flags =
		    O_RDONLY | O_APPEND | (nonblock ? O_NONBLOCK : 0);
		current_termios = original_termios;
		fd_flags = stdout_fd_flags = original_flags;
		getfl_calls = setfl_calls = getterm_calls = setterm_calls = 0;
		CHECK(live_terminal_setup(&t) == 0 && t.tty_saved &&
		    t.tty_enabled);
		CHECK(fd_flags == (original_flags | O_NONBLOCK));
		CHECK(current_termios.c_oflag == original_termios.c_oflag);
		CHECK(live_terminal_setup(&t) == 0 && getfl_calls == 2 &&
		    getterm_calls == 1);
		live_terminal_restore(&t);
		CHECK(!t.tty_saved && !t.tty_enabled &&
		    fd_flags == original_flags &&
		    stdout_fd_flags == original_flags);
		CHECK(memcmp(&current_termios, &original_termios,
			   sizeof(current_termios)) == 0);
		restores = setfl_calls;
		live_terminal_restore(&t);
		CHECK(setfl_calls == restores);
	}
	for (failure = 0; failure < 4; failure++) {
		current_termios = original_termios;
		fd_flags = stdout_fd_flags = O_RDONLY | O_APPEND;
		getterm_failure = failure == 0;
		getfl_failure = failure == 1;
		setterm_failure = failure == 2;
		setfl_failure = failure == 3;
		CHECK(live_terminal_setup(&t) == -1 && !t.tty_saved &&
		    !t.tty_enabled);
		CHECK(fd_flags == (O_RDONLY | O_APPEND));
		CHECK(memcmp(&current_termios, &original_termios,
			   sizeof(current_termios)) == 0);
		getterm_failure = getfl_failure = setterm_failure =
		    setfl_failure = 0;
	}
	for (mode = 0; mode < 4; mode++) {
		unsigned int calls;
		t.stdin_tty = mode != 0;
		t.stdout_tty = mode != 1;
		t.plain = mode == 2;
		CHECK(setenv("TERM", mode == 3 ? "dumb" : "xterm", 1) == 0);
		calls = getterm_calls;
		CHECK(live_terminal_setup(&t) == 0 && !t.tty_enabled &&
		    getterm_calls == calls);
	}
}

int
main(void)
{
	ui_context_init(&ui);
	live_terminal_attach(&t, &ui, &diagnostics, stop_key, 0);
	ui_output_init(&t.output);
	test_keys();
	test_terminal_restore();
	test_frame_transport();
	test_output_disconnect();
	puts("live terminal tests passed: keys, raw mode, frame transport, "
	     "disconnects");
	return 0;
}
