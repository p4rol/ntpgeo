#ifndef NTPGEO_UI_OUTPUT_H
#define NTPGEO_UI_OUTPUT_H

#include <stddef.h>
#include <stdint.h>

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
int ui_output_drain(struct ui_output_state *, ui_output_write_fn, void *);
int ui_output_pending(const struct ui_output_state *);

#endif
