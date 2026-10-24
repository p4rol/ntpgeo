#include "ui_view_input.h"

int
ui_page_health_render(struct live_frame *frame, const struct ui_view_input *view,
    const struct ui_context *context)
{
	(void)context;
	if (frame == NULL || view == NULL) return -1;
	return ui_frame_printf(frame, "HEALTH\ncapture=%s database=%s backlog=%llu\n",
	    view->capture_failed ? "failed" : "healthy",
	    view->database_failed ? "failed" : "healthy",
	    (unsigned long long)view->database_backlog);
}
