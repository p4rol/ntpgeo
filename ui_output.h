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
#ifndef NTPGEO_UI_OUTPUT_H
#define NTPGEO_UI_OUTPUT_H

#include <stddef.h>
#include <stdint.h>

#define UI_OUTPUT_DRAIN_BYTES (64U * 1024U)
#define UI_OUTPUT_DRAIN_CALLS 64U

typedef long (*ui_output_write_fn)(void *, const char *, size_t);

struct ui_output_frame {
	char *data;
	size_t length, offset;
};

struct ui_output_state {
	struct ui_output_frame active, pending;
	uint64_t replaced_frames, write_failures;
};

void ui_output_init(struct ui_output_state *);
void ui_output_destroy(struct ui_output_state *);
int ui_output_submit(struct ui_output_state *, const char *, size_t);
/*
 * Returns 1 while queued, including EAGAIN or exhaustion of the service budget.
 */
int ui_output_drain(struct ui_output_state *, ui_output_write_fn, void *);
int ui_output_pending(const struct ui_output_state *);

#endif
