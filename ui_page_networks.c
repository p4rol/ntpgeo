#include "ui_view_input.h"

int
ui_page_networks_render(struct live_frame *frame, const struct ui_view_input *view,
    const struct ui_context *context)
{
	(void)context;
	if (frame == NULL || view == NULL) return -1;
	return ui_frame_printf(frame, "NETWORKS\nsource tracking=%s ASN tracking=%s\n",
	    view->source_tracking_incomplete ? "incomplete" : "complete",
	    view->asn_tracking_incomplete ? "incomplete" : "complete");
}
