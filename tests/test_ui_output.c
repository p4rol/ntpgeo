#include "../ui_output.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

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
	if (writer->eintr_once) { writer->eintr_once = 0; errno = EINTR; return -1; }
	if (writer->eagain_once) { writer->eagain_once = 0; errno = EAGAIN; return -1; }
	if (writer->fail) { errno = EPIPE; return -1; }
	if (length > writer->chunk) length = writer->chunk;
	assert(writer->length + length < sizeof(writer->output));
	memcpy(writer->output + writer->length, data, length);
	writer->length += length;
	return (long)length;
}

static void
test_partial_resume(void)
{
	struct ui_output_state state;
	struct scripted_writer writer = {.chunk = 3, .eagain_once = 1, .eintr_once = 1};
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
	while (ui_output_pending(&state)) assert(ui_output_drain(&state, scripted_write, &writer) == 0);
	assert(writer.length == 15 && memcmp(writer.output, "activepending-c", 15) == 0);
	ui_output_destroy(&state);
}

static void
test_failure_and_cleanup(void)
{
	struct ui_output_state state;
	struct scripted_writer writer = {.chunk = 8, .fail = 1};
	ui_output_init(&state);
	assert(ui_output_submit(&state, "bad", 3) == 0);
	assert(ui_output_drain(&state, scripted_write, &writer) == -1 && state.write_failures == 1);
	ui_output_destroy(&state);
	assert(!ui_output_pending(&state));
}

int
main(void)
{
	test_partial_resume();
	test_pending_replacement();
	test_failure_and_cleanup();
	puts("ui output tests passed: partial resume, EINTR/EAGAIN, pending replacement, failure, cleanup");
	return 0;
}
