#ifndef NTPGEO_UI_VIEW_INPUT_H
#define NTPGEO_UI_VIEW_INPUT_H

#include <stdint.h>

#include "analysis_snapshot.h"
#include "ui_context.h"
#include "ui_frame.h"

struct ui_view_input {
	const struct analysis_result *analysis;
	void *page_context;
	const struct phase4_stats *phase4;
	uint64_t asof_ns, start_ns;
	int sources_complete;
	uint64_t capture_uptime_seconds;
	uint64_t packets_seen, packets_accounted, mode3_requests;
	uint64_t database_backlog, database_failures;
	uint64_t source_allocation_failures, source_limit_rejections;
	int capture_failed, database_failed, source_tracking_incomplete, asn_tracking_incomplete;
};

typedef int (*ui_page_callback)(struct live_frame *, const struct ui_view_input *,
    const struct ui_context *);

struct ui_page_callbacks {
	ui_page_callback traffic;
	ui_page_callback networks;
	ui_page_callback protocol;
	ui_page_callback health;
	ui_page_callback population;
};

static inline void
ui_view_input_init(struct ui_view_input *view)
{
	if (view != NULL) *view = (struct ui_view_input){0};
}

int ui_page_traffic_render(struct live_frame *, const struct ui_view_input *, const struct ui_context *);
int ui_page_networks_render(struct live_frame *, const struct ui_view_input *, const struct ui_context *);
int ui_page_protocol_render(struct live_frame *, const struct ui_view_input *, const struct ui_context *);
int ui_page_health_render(struct live_frame *, const struct ui_view_input *, const struct ui_context *);
int ui_page_population_render(struct live_frame *, const struct ui_view_input *, const struct ui_context *);
int ui_page_dispatch(struct live_frame *, const struct ui_view_input *,
    const struct ui_context *, int, const struct ui_page_callbacks *);

#endif
