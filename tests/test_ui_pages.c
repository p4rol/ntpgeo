#include "../ui_view_input.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

static int
callback(struct live_frame *frame, const struct ui_view_input *view,
    const struct ui_context *context)
{
	(void)frame; (void)view; (void)context;
	return 42;
}

int
main(void)
{
	struct ui_view_input view;
	struct ui_context context = {.page = 1};
	struct live_frame frame = {0};
	ui_view_input_init(&view);
	view.packets_seen = 10; view.packets_accounted = 8; view.mode3_requests = 5;
	view.source_tracking_incomplete = 1; view.database_backlog = 3;
	struct ui_page_callbacks callbacks = {.traffic = callback};
	assert(ui_page_dispatch(&frame, &view, &context, 1, &callbacks) == 42);
	assert(ui_page_traffic_render(&frame, &view, &context) == 0);
	assert(ui_page_networks_render(&frame, &view, &context) == 0);
	assert(ui_page_protocol_render(&frame, &view, &context) == 0);
	assert(ui_page_health_render(&frame, &view, &context) == 0);
	assert(ui_page_population_render(&frame, &view, &context) == 0);
	assert(strstr(frame.data, "TRAFFIC") != NULL);
	assert(strstr(frame.data, "incomplete") != NULL);
	free(frame.data);
	return 0;
}
