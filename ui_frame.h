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
#ifndef NTPGEO_UI_FRAME_H
#define NTPGEO_UI_FRAME_H

#include <stdarg.h>
#include <stddef.h>

/*
 * A styled part of one row. A row with any span (even an empty one) is
 * styled by its spans only, not as a whole: side-by-side sections each
 * keep their own colour.
 */
enum {
	UI_FRAME_SPANS = 160
};
struct ui_frame_span {
	size_t row;
	unsigned short start, length;
	unsigned char style;
};

struct live_frame {
	char *data;
	size_t length, capacity;
	int failed, chrome;
	size_t sort_start, sort_length, sort_row, focus_row;
	int focus_row_set;
	struct ui_frame_span spans[UI_FRAME_SPANS];
	size_t span_count;
	int spans_only; /* a row without a span is plain, whatever it says */
	size_t clipped; /* table rows wider than the terminal, cut short */
};

/* Adds a span; when the table is full the row falls back to whole-row style. */
void ui_frame_span(struct live_frame *, size_t row, size_t start, size_t length,
    int style);

int ui_frame_reserve(struct live_frame *, size_t);
int ui_frame_vprintf(struct live_frame *, const char *, va_list)
    __attribute__((__format__(printf, 2, 0)));
int ui_frame_printf(struct live_frame *, const char *, ...)
    __attribute__((__format__(printf, 2, 3)));

#endif
