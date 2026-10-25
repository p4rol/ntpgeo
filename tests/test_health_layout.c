#include "ui_test_fixture.h"

static void
test_health_values(void)
{
	test_view.health = (struct ui_health_view){.health = "WAITING/UNKNOWN", .ipv6 = "enabled",
	    .filter = "udp dst 123", .wait_mode = "poll+timer", .dlt = 1, .wait_ms = 100,
	    .bpf_available = 1, .bpf_recv = 123456, .dispatches = 123456, .batch_ms = 2,
	    .duration_max_ns = 3000000, .lag_ms = 4, .lag_peak_ms = 5,
	    .block_bytes = 24592, .node_bytes = 768, .record_bytes = 744};
}

static void
check_layout(int height, int width)
{
	struct live_frame frame = {0};
	const char *line, *end;
	int lines = 0;
	test_view.environment.height = height;
	test_view.environment.width = width;
	output_mode = OUTPUT_PLAIN;
	ui_context.page = UI_PAGE_HEALTH;
	ui_context.health_detail_visible = 0; ui_context.health_row_offset = 0;
	test_render.frame = &frame; test_sync();
	
	
	test_health_values(); assert(ui_page_health_render(&test_render) == 0);
	live_frame_finish(&test_render, &frame);
	test_render.frame = NULL;
	
	
	assert(!frame.failed && frame.data != NULL);
	assert(strstr(frame.data, "ntpgeo " VERSION " | local ") == frame.data);
	assert(strstr(frame.data, "Page 6/6 | Capture health") != NULL);
	assert(strstr(frame.data, "1-6 Pages  Tab Next  ? Help  q Quit") != NULL);
	assert(strstr(frame.data, "Health: WAITING/UNKNOWN") != NULL);
	assert(strstr(frame.data, "IPv6 decoder=enabled DLT=1 BPF=udp dst 123 observed data=0") != NULL);
	assert(strstr(frame.data, "Accounting failures 0") != NULL);
	assert(strstr(frame.data, "DB write failures 0") != NULL);
	assert(strstr(frame.data, "Reconciliation gaps: seen=0 UDP123=0 data=0") != NULL);
	assert(strstr(frame.data, "Accounting gaps: country=0 family=0 source=0") != NULL);
	assert(strstr(frame.data, "Table gaps: mode/version=0 data-strata=0") != NULL);
	assert(strstr(frame.data, "RAW_BPF_DROPS 0 | raw recv 123,456 | baseline delta 0") != NULL);
	assert(strstr(frame.data, "NTP loss fraction N/A") != NULL);
	assert(strstr(frame.data, "packet discarded") == NULL);
	for (line = frame.data; (end = strchr(line, '\n')) != NULL; line = end + 1) {
		assert(end - line <= width);
		lines++;
	}
	assert(lines == height - 1); /* Three header rows, footer, final safety row. */
	assert(strstr(frame.data, "PERFORMANCE") != NULL && strstr(frame.data, "Completion age (wall)") != NULL);
	assert(strstr(frame.data, "Dispatch time") != NULL && strstr(frame.data, "2ms") != NULL && strstr(frame.data, "3ms") != NULL);
	assert(strstr(frame.data, "Retained sources") != NULL && strstr(frame.data, "Allocated blocks") != NULL);
	free(frame.data);
}

static void
check_rates_view(void)
{
	struct analysis_result snapshot = {0};
	struct live_frame frame = {0};
	snapshot.start_ns = 1000000000ULL;
	snapshot.asof_ns = 1001000000000ULL;
	snapshot.source_total = 100;
	snapshot.rates[0].current_count = 2500;
	snapshot.rates[0].total = 2500000;
	snapshot.rates[0].counts[0] = 150000;
	snapshot.rates[0].counts[1] = 750000;
	snapshot.rates[0].counts[2] = 2250000;
	snapshot.rates[0].peak_minute = 180000;
	snapshot.rates[0].peak_tick = 800;
	for (int i = 0; i < OBS_WINDOWS; i++) {
		snapshot.active_windows[i] = 100;
		snapshot.new_windows[i] = 10;
	}
	test_view.environment.width = 80; test_view.environment.height = 24; ui_context.page = UI_PAGE_HEALTH; ui_context.rates_view = 1;
	output_mode = OUTPUT_PLAIN;
	test_render.frame = &frame; test_sync();
	render_live_rates_page(&test_render, &snapshot);
	live_frame_finish(&test_render, &frame);
	test_render.frame = NULL;
	assert(!frame.failed);
	assert(strstr(frame.data, "Current (completed 1s) 2,500/s") != NULL);
	assert(strstr(frame.data, "15m average 2.5K/s") != NULL);
	assert(strstr(frame.data, "Peak 1m 3.0K/s | at + 13m19s") != NULL);
	const char *young = strstr(frame.data, "60m");
	assert(young != NULL);
	const char *unavailable = strstr(young, "N/A"), *end_of_row = strchr(young, '\n');
	assert(unavailable != NULL && end_of_row != NULL && unavailable < end_of_row);
	int lines = 0;
	for (const char *line = frame.data, *end; (end = strchr(line, '\n')) != NULL; line = end + 1) {
		assert(end - line <= 80); lines++;
	}
	assert(lines == 23);
	free(frame.data);
	ui_context_key(&ui_context, 'r'); assert(!ui_context.rates_view);
	ui_context_key(&ui_context, 'r'); assert(ui_context.rates_view);
	ui_context_key(&ui_context, 'd'); assert(!ui_context.rates_view && ui_context.health_detail_visible);
	ui_context.page = UI_PAGE_COUNTRY; ui_context_key(&ui_context, 'r'); assert(!ui_context.rates_view);
	ui_context.health_detail_visible = 0;
}

int
main(void)
{
	test_fixture_init();
	check_layout(24, 80); check_layout(40, 120); check_layout(44, 120);
	check_layout(40, 80); check_layout(45, 120); check_layout(60, 120); check_layout(62, 237);
	check_rates_view();
	puts("ntpgeo standalone health layout tests passed");
	return 0;
}
