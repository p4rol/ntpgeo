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
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ui_frame.h"

int
ui_frame_reserve(struct live_frame *frame, size_t extra)
{
	size_t needed, capacity;
	char *data;
	if (extra > SIZE_MAX - frame->length - 1)
		return -1;
	needed = frame->length + extra + 1;
	if (needed <= frame->capacity)
		return 0;
	capacity = frame->capacity ? frame->capacity : 256;
	while (capacity < needed) {
		if (capacity > SIZE_MAX / 2) {
			capacity = needed;
			break;
		}
		capacity *= 2;
	}
	data = realloc(frame->data, capacity);
	if (data == NULL)
		return -1;
	frame->data = data;
	frame->capacity = capacity;
	return 0;
}

int
ui_frame_vprintf(struct live_frame *frame, const char *format, va_list ap)
{
	va_list copy;
	int length;
	va_copy(copy, ap);
	length = vsnprintf(NULL, 0, format, copy);
	va_end(copy);
	if (length < 0 || ui_frame_reserve(frame, (size_t)length) == -1) {
		frame->failed = 1;
		return -1;
	}
	(void)vsnprintf(frame->data + frame->length, (size_t)length + 1, format,
	    ap);
	frame->length += (size_t)length;
	return 0;
}

int
ui_frame_printf(struct live_frame *frame, const char *format, ...)
{
	va_list ap;
	int result;
	va_start(ap, format);
	result = ui_frame_vprintf(frame, format, ap);
	va_end(ap);
	return result;
}

void
ui_frame_span(struct live_frame *frame, size_t row, size_t start, size_t length,
    int style)
{
	if (frame->span_count >= UI_FRAME_SPANS || start > 0xffff ||
	    length > 0xffff)
		return;
	frame->spans[frame->span_count++] =
	    (struct ui_frame_span){row, (unsigned short)start,
		(unsigned short)length, (unsigned char)style};
}
