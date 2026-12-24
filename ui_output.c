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

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "ui_output.h"

static void
ui_output_frame_clear(struct ui_output_frame *frame)
{
	free(frame->data);
	memset(frame, 0, sizeof(*frame));
}

void
ui_output_init(struct ui_output_state *state)
{
	memset(state, 0, sizeof(*state));
}

void
ui_output_destroy(struct ui_output_state *state)
{
	ui_output_frame_clear(&state->active);
	ui_output_frame_clear(&state->pending);
}

int
ui_output_submit(struct ui_output_state *state, const char *data, size_t length)
{
	struct ui_output_frame next = {0};
	if (length == 0)
		return 0;
	next.data = malloc(length);
	if (next.data == NULL)
		return -1;
	memcpy(next.data, data, length);
	next.length = length;
	if (state->pending.data != NULL) {
		ui_output_frame_clear(&state->pending);
		state->replaced_frames++;
	}
	state->pending = next;
	return 0;
}

int
ui_output_drain(struct ui_output_state *state, ui_output_write_fn write_fn,
    void *context)
{
	ssize_t written;
	size_t budget = UI_OUTPUT_DRAIN_BYTES;
	unsigned int calls = 0;
	if (write_fn == NULL) {
		errno = EINVAL;
		return -1;
	}
	if (state->active.data == NULL && state->pending.data != NULL) {
		state->active = state->pending;
		memset(&state->pending, 0, sizeof(state->pending));
	}
	while (state->active.data != NULL) {
		size_t length = state->active.length - state->active.offset;
		if (budget == 0 || calls == UI_OUTPUT_DRAIN_CALLS)
			return 1;
		if (length > budget)
			length = budget;
		calls++;
		written = write_fn(context,
		    state->active.data + state->active.offset, length);
		if (written > 0) {
			state->active.offset += (size_t)written;
			budget -= (size_t)written;
			if (state->active.offset == state->active.length) {
				ui_output_frame_clear(&state->active);
				if (state->pending.data != NULL) {
					state->active = state->pending;
					memset(&state->pending, 0,
					    sizeof(state->pending));
				}
			}
			continue;
		}
		if (written < 0 && errno == EINTR)
			continue;
		if (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			return 1;
		if (written == 0)
			errno = EIO;
		state->write_failures++;
		return -1;
	}
	return state->pending.data != NULL ? 1 : 0;
}

int
ui_output_pending(const struct ui_output_state *state)
{
	return state->active.data != NULL || state->pending.data != NULL;
}
