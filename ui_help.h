#ifndef NTPGEO_UI_HELP_H
#define NTPGEO_UI_HELP_H

#include <stddef.h>

#include "ui_frame.h"

/* Draws one page of wrapped help in ROWS lines; *scroll is clamped in place. */
void ui_help_render(struct live_frame *, int page, int width, int rows,
    size_t *scroll);

#endif
