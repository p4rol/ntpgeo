#include "ui_view_input.h"

int
ui_page_dispatch(struct live_frame *frame, const struct ui_view_input *view,
    const struct ui_context *context, int page,
    const struct ui_page_callbacks *callbacks)
{
	ui_page_callback callback = NULL;
	if (page == 1 && callbacks != NULL) callback = callbacks->traffic;
	else if (page == 2 && callbacks != NULL) callback = callbacks->networks;
	else if (page == 3 && callbacks != NULL) callback = callbacks->protocol;
	else if (page == 4 && callbacks != NULL) callback = callbacks->health;
	else if (page == 5 && callbacks != NULL) callback = callbacks->population;
	if (callback != NULL) return callback(frame, view, context);
	if (page == 1) return ui_page_traffic_render(frame, view, context);
	if (page == 2) return ui_page_networks_render(frame, view, context);
	if (page == 3) return ui_page_protocol_render(frame, view, context);
	if (page == 4) return ui_page_health_render(frame, view, context);
	if (page == 5) return ui_page_population_render(frame, view, context);
	return -1;
}
