#include "../ui_render.h"

#include <assert.h>

static void
render(struct ui_context *ui, const struct ui_view_input *view, struct live_frame *frame)
{
	struct ui_render_context ctx = {frame, ui, view};
	struct ui_view_input before = *view;
	assert(ui_page_dispatch(&ctx) == 0 && ctx.frame == frame);
	live_frame_finish(&ctx, frame);
	assert(!frame->failed && frame->data != NULL);
	assert(memcmp(view, &before, sizeof(before)) == 0);
}

static void
test_isolation(void)
{
	struct ui_context a, b;
	struct ui_view_input va = {0}, vb;
	struct analysis_result snapshot = {0}, snapshot_before;
	struct live_asn asns[2] = {{.asn = 1, .sources = 2, .packets = 1},
	    {.asn = 2, .sources = 1, .packets = 2}};
	struct live_asn before[2];
	ui_context_init(&a); ui_context_init(&b);
	assert(a.sort_mode == ASN_SORT_SHARE && b.sort_mode == ASN_SORT_SHARE);
	va.environment = (struct ui_environment){.width = 80, .height = 24,
	    .version = "first", .wall_now = 0, .monotonic_now = 1000000000};
	va.health = (struct ui_health_view){.health = "WAITING/UNKNOWN", .ipv6 = "enabled",
	    .filter = "udp dst 123", .wait_mode = "timer", .block_bytes = 24592};
	vb = va; vb.environment.width = 237; vb.environment.height = 62;
	vb.environment.version = "second";
	snapshot.asns = asns; snapshot.asn_count = snapshot.asn_total = 2;
	snapshot.start_ns = 1000000000; snapshot.asof_ns = 2000000000;
	snapshot.requests = 3;
	va.analysis = vb.analysis = &snapshot;
	va.phase4 = vb.phase4 = &snapshot.phase4;
	va.sources_complete = vb.sources_complete = 1;
	snapshot_before = snapshot; memcpy(before, asns, sizeof(before));
	a.sort_mode = ASN_SORT_SOURCES;
	uint64_t total;
	ui_context_prepare_networks(&a, &snapshot, &total);
	ui_context_prepare_networks(&b, &snapshot, &total);
	assert(a.sort_cache != b.sort_cache && a.sort_cache[0].asn == 1 && b.sort_cache[0].asn == 2);
	va.networks = (struct ui_networks_view){a.sort_cache, 2, 3, 0, 0};
	vb.networks = (struct ui_networks_view){b.sort_cache, 2, 3, 0, 0};
	for (int page = 1; page <= 5; page++) for (int detail = 0; detail < 2; detail++) {
		struct live_frame fa = {0}, fb = {0}, repeated = {0};
		a.page = b.page = page;
		a.traffic_detail_view = b.traffic_detail_view = detail;
		a.asn_detail_visible = b.asn_detail_visible = detail;
		a.ntp_detail_visible = b.ntp_detail_visible = detail;
		a.health_detail_visible = b.health_detail_visible = detail;
		a.population_detail_visible = b.population_detail_visible = detail;
		a.traffic_detail_scroll = a.asn_detail_scroll = a.ntp_row_offset = a.health_row_offset = a.population_row_offset = SIZE_MAX;
		b.traffic_detail_scroll = b.asn_detail_scroll = b.ntp_row_offset = b.health_row_offset = b.population_row_offset = SIZE_MAX;
		render(&a, &va, &fa);
		struct ui_context saved = a;
		render(&b, &vb, &fb);
		assert(memcmp(&a, &saved, sizeof(a)) == 0);
		render(&a, &va, &repeated);
		assert(fa.length == repeated.length && memcmp(fa.data, repeated.data, fa.length) == 0);
		assert(strstr(fa.data, "ntpgeo first | local ") == fa.data);
		assert(strstr(fb.data, "ntpgeo second | local ") == fb.data);
		free(fa.data); free(fb.data); free(repeated.data);
	}
	assert(memcmp(&snapshot, &snapshot_before, sizeof(snapshot)) == 0);
	assert(memcmp(asns, before, sizeof(before)) == 0);
	ui_context_destroy(&a); ui_context_destroy(&b);
}

static void
test_precedence_and_failure(void)
{
	struct ui_context ui;
	struct ui_view_input view = {0};
	struct live_frame frame = {0};
	ui_context_init(&ui);
	view.environment = (struct ui_environment){.width = 80, .height = 24, .version = "test"};
	view.health = (struct ui_health_view){.health = "WAITING/UNKNOWN", .ipv6 = "enabled", .filter = "none", .wait_mode = "timer"};
	ui.traffic_detail_view = ui.traffic_rates_view = ui.country_view = 1;
	render(&ui, &view, &frame);
	assert(strstr(frame.data, "Traffic diagnostics") != NULL); free(frame.data); frame = (struct live_frame){0};
	ui.traffic_detail_view = 0;
	render(&ui, &view, &frame);
	assert(strstr(frame.data, "Traffic rates and source activity") != NULL); free(frame.data); frame = (struct live_frame){0};
	ui.traffic_rates_view = 0;
	render(&ui, &view, &frame);
	assert(strstr(frame.data, "Country data versions") != NULL); free(frame.data); frame = (struct live_frame){0};
	ui.page = 2; ui.asn_detail_visible = ui.asn_view = 1;
	render(&ui, &view, &frame);
	assert(strstr(frame.data, "ASN original detail") != NULL); free(frame.data); frame = (struct live_frame){0};
	ui.page = 5; ui.population_model_view = ui.population_poll_view = ui.population_bucket_view = 1;
	render(&ui, &view, &frame);
	assert(strstr(frame.data, "EXPERIMENTAL ASSOCIATIONS") != NULL); free(frame.data); frame = (struct live_frame){0};
	ui.population_model_view = 0;
	render(&ui, &view, &frame);
	assert(strstr(frame.data, "OBSERVED MODE3 INTERVALS") != NULL); free(frame.data);
	for (int page = 1; page <= 5; page++) {
		ui.page = page;
		frame = (struct live_frame){.failed = 1};
		struct ui_render_context ctx = {&frame, &ui, &view};
		assert(ui_page_dispatch(&ctx) == -1 && ctx.frame == &frame && frame.failed);
	}
	frame = (struct live_frame){0}; ui.page = 0;
	struct ui_render_context ctx = {&frame, &ui, &view};
	assert(ui_page_dispatch(&ctx) == -1 && ui_page_dispatch(NULL) == -1);
}

int
main(void)
{
	test_isolation();
	test_precedence_and_failure();
	puts("ntpgeo real page dispatch/context tests passed");
	return 0;
}
