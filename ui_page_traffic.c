#include "ui_view_input.h"

int
ui_page_traffic_render(struct live_frame *frame, const struct ui_view_input *view,
    const struct ui_context *context)
{
	(void)context;
	if (frame == NULL || view == NULL) return -1;
	return ui_frame_printf(frame, "TRAFFIC\nseen=%llu accounted=%llu requests=%llu\n",
	    (unsigned long long)view->packets_seen,
	    (unsigned long long)view->packets_accounted,
	    (unsigned long long)view->mode3_requests);
}
