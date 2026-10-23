#ifndef NTPGEO_UI_FRAME_H
#define NTPGEO_UI_FRAME_H

#include <stdarg.h>
#include <stddef.h>

struct live_frame {
	char *data;
	size_t length, capacity;
	int failed, chrome;
	size_t sort_start, sort_length, sort_row, focus_row;
	int focus_row_set;
};

int ui_frame_reserve(struct live_frame *, size_t);
void ui_frame_append(struct live_frame *, const char *, size_t);
int ui_frame_vprintf(struct live_frame *, const char *, va_list);
int ui_frame_printf(struct live_frame *, const char *, ...);

#endif
