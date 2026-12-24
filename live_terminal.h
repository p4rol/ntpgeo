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
#ifndef NTPGEO_LIVE_TERMINAL_H
#define NTPGEO_LIVE_TERMINAL_H

#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <termios.h>

#include "diagnostics.h"
#include "ui_context.h"
#include "ui_frame.h"
#include "ui_output.h"
#include "ui_presentation.h"

/*
 * The live display's terminal: raw-mode setup and restore, keyboard input,
 * terminal size, and non-blocking frame output. Keys act on the UI context
 * it is given.
 */
struct live_terminal {
	struct ui_context *ui;
	struct diagnostic_sink *diagnostics;
	void (*on_stop)(void); /* a stop key (q, Ctrl-C) was pressed */
	int plain; /* -o plain: no terminal controls */
	int stdin_tty, stdout_tty;
	/* Raw mode */
	int tty_enabled, tty_saved;
	struct termios tty_original;
	int tty_flags_original, stdout_flags_original;
	/* Geometry; resize_requested is set from the SIGWINCH handler. */
	int width, height, size_initialized;
	volatile sig_atomic_t resize_requested;
	int redraw_requested;
	/* Output */
	struct ui_output_state output;
	int output_disabled;
	uint64_t output_drops;
	/* Escape-sequence decoding */
	struct ui_key_decoder key_decoder;
	uint64_t key_fragment_ns;
};

#define LIVE_TERMINAL_INITIALIZER {.width = 80, .height = 24}

void live_terminal_attach(struct live_terminal *, struct ui_context *,
    struct diagnostic_sink *, void (*on_stop)(void), int plain);
int live_terminal_setup(struct live_terminal *);
void live_terminal_restore(struct live_terminal *);
void live_terminal_update_size(struct live_terminal *);
/* Reads and applies pending keys; now_ns times out partial escape sequences. */
void live_terminal_keyboard_poll(struct live_terminal *, uint64_t now_ns);
void live_terminal_key(struct live_terminal *, unsigned char);
/* Output: queue a frame, then drain it as stdout becomes writable. */
int live_terminal_write_frame(struct live_terminal *,
    const struct live_frame *);
int live_terminal_output_pollfd(struct live_terminal *, struct pollfd *);
int live_terminal_output_dispatch(struct live_terminal *, short events);

#endif
