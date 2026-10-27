#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../ui_output.h"

struct scripted_writer {
	char output[128];
	size_t length, chunk, calls;
	int eagain_once, eintr_once, fail;
};

static long
scripted_write(void *context, const char *data, size_t length)
{
	struct scripted_writer *writer = context;
	writer->calls++;
	if (writer->eintr_once) {
		writer->eintr_once = 0;
		errno = EINTR;
		return -1;
	}
	if (writer->eagain_once) {
		writer->eagain_once = 0;
		errno = EAGAIN;
		return -1;
	}
	if (writer->fail) {
		errno = EPIPE;
		return -1;
	}
	if (length > writer->chunk)
		length = writer->chunk;
	assert(writer->length + length < sizeof(writer->output));
	memcpy(writer->output + writer->length, data, length);
	writer->length += length;
	return (long)length;
}

static void
test_partial_resume(void)
{
	struct ui_output_state state;
	struct scripted_writer writer = {.chunk = 3,
	    .eagain_once = 1,
	    .eintr_once = 1};
	ui_output_init(&state);
	assert(ui_output_submit(&state, "frame-a", 7) == 0);
	assert(ui_output_drain(&state, scripted_write, &writer) == 1);
	assert(ui_output_pending(&state) && writer.length == 0);
	assert(ui_output_drain(&state, scripted_write, &writer) == 0);
	assert(writer.length == 7 && memcmp(writer.output, "frame-a", 7) == 0);
	assert(state.replaced_frames == 0);
	ui_output_destroy(&state);
}

static void
test_pending_replacement(void)
{
	struct ui_output_state state;
	struct scripted_writer writer = {.chunk = 2, .eagain_once = 1};
	ui_output_init(&state);
	assert(ui_output_submit(&state, "active", 6) == 0);
	assert(ui_output_drain(&state, scripted_write, &writer) == 1);
	assert(ui_output_submit(&state, "pending-b", 9) == 0);
	assert(ui_output_submit(&state, "pending-c", 9) == 0);
	assert(state.replaced_frames == 1);
	while (ui_output_pending(&state))
		assert(ui_output_drain(&state, scripted_write, &writer) == 0);
	assert(writer.length == 15 &&
	    memcmp(writer.output, "activepending-c", 15) == 0);
	ui_output_destroy(&state);
}

static void
test_failure_and_cleanup(void)
{
	struct ui_output_state state;
	struct scripted_writer writer = {.chunk = 8, .fail = 1};
	ui_output_init(&state);
	assert(ui_output_submit(&state, "bad", 3) == 0);
	assert(ui_output_drain(&state, scripted_write, &writer) == -1 &&
	    state.write_failures == 1);
	ui_output_destroy(&state);
	assert(!ui_output_pending(&state));
}

struct pressure_writer {
	char output[8192];
	size_t length, allowance;
};

static long
pressure_write(void *context, const char *data, size_t length)
{
	struct pressure_writer *writer = context;
	if (writer->allowance == 0) {
		errno = EAGAIN;
		return -1;
	}
	if (length > 3)
		length = 3;
	if (length > writer->allowance)
		length = writer->allowance;
	assert(writer->length + length < sizeof(writer->output));
	memcpy(writer->output + writer->length, data, length);
	writer->length += length;
	writer->allowance -= length;
	writer->output[writer->length] = '\0';
	return (long)length;
}

static unsigned int
visible_lines(const char *output)
{
	const char *screen = output, *clear;
	unsigned int lines = 0;
	while ((clear = strstr(screen, "\033[2J\033[H")) != NULL)
		screen = clear + 7;
	for (; *screen != '\0'; screen++)
		if (*screen == '\n')
			lines++;
	return lines;
}

static void
test_redraw_backpressure(void)
{
	unsigned int row;
	int retry;
	char frame[256] = "\033[2J\033[H";
	size_t length = 7;
	static const unsigned int shrinking[] = {19, 17, 15, 13, 11, 9, 7, 5, 3,
	    1, 21};
	for (row = 1; row <= 20; row++)
		length += (size_t)snprintf(frame + length,
		    sizeof(frame) - length, "ROW %02u\n", row);
	memcpy(frame + length, "FOOTER\n", 7);
	length += 7;
	assert(length == 154);
	for (retry = 0; retry <= 1; retry++) {
		struct ui_output_state state;
		struct pressure_writer writer = {0};
		ui_output_init(&state);
		for (size_t tick = 0; tick < 20; tick++) {
			writer.allowance = 140;
			assert(ui_output_submit(&state, frame, length) == 0);
			assert(ui_output_drain(&state, pressure_write,
				   &writer) == 1);
			if (retry) {
				/*
				 * A writable event occurs before the next
				 * redraw.
				 */
				writer.allowance = 140;
				assert(ui_output_drain(&state, pressure_write,
					   &writer) == 0);
				assert(visible_lines(writer.output) == 21);
				assert(!ui_output_pending(&state));
			} else if (tick <
			    sizeof(shrinking) / sizeof(shrinking[0]))
				assert(visible_lines(writer.output) ==
				    shrinking[tick]);
		}
		if (retry) {
			size_t tick;
			assert(writer.length == length * 20);
			for (tick = 0; tick < 20; tick++)
				assert(memcmp(writer.output + tick * length,
					   frame, length) == 0);
		}
		ui_output_destroy(&state);
	}
}

struct budget_writer {
	size_t bytes, calls, chunk;
	int interrupt;
};

static long
budget_write(void *context, const char *data, size_t length)
{
	struct budget_writer *writer = context;
	(void)data;
	writer->calls++;
	if (writer->interrupt) {
		errno = EINTR;
		return -1;
	}
	if (length > writer->chunk)
		length = writer->chunk;
	writer->bytes += length;
	return (long)length;
}

static void
test_service_budget(void)
{
	struct ui_output_state state;
	struct budget_writer writer = {.chunk = UI_OUTPUT_DRAIN_BYTES};
	char *frame = calloc(UI_OUTPUT_DRAIN_BYTES + 8, 1);
	assert(frame != NULL);
	ui_output_init(&state);
	assert(ui_output_submit(&state, frame, UI_OUTPUT_DRAIN_BYTES + 8) == 0);
	assert(ui_output_drain(&state, budget_write, &writer) == 1);
	assert(
	    writer.bytes == UI_OUTPUT_DRAIN_BYTES && ui_output_pending(&state));
	assert(ui_output_drain(&state, budget_write, &writer) == 0);
	assert(writer.bytes == UI_OUTPUT_DRAIN_BYTES + 8);
	writer.bytes = writer.calls = 0;
	writer.chunk = 1;
	assert(ui_output_submit(&state, frame, UI_OUTPUT_DRAIN_CALLS + 8) == 0);
	assert(ui_output_drain(&state, budget_write, &writer) == 1);
	assert(writer.calls == UI_OUTPUT_DRAIN_CALLS &&
	    writer.bytes == UI_OUTPUT_DRAIN_CALLS);
	writer.calls = 0;
	writer.interrupt = 1;
	assert(ui_output_drain(&state, budget_write, &writer) == 1);
	assert(writer.calls == UI_OUTPUT_DRAIN_CALLS);
	ui_output_destroy(&state);
	free(frame);
}

int
main(void)
{
	test_partial_resume();
	test_pending_replacement();
	test_failure_and_cleanup();
	test_redraw_backpressure();
	test_service_budget();
	puts("ui output tests passed: partial resume, backpressure "
	     "cycle/recovery, bounded drain, replacement, failure");
	return 0;
}
