#include "ui_view_input.h"

int
ui_page_protocol_render(struct live_frame *frame, const struct ui_view_input *view,
    const struct ui_context *context)
{
	(void)context;
	if (frame == NULL || view == NULL) return -1;
	return ui_frame_printf(frame, "PROTOCOL\naccounted=%llu\n",
    (unsigned long long)view->packets_accounted);
}
