#include "live_view.h"

#include <stdlib.h>
#include <string.h>

#include "ui_render.h"

void
live_view_render(struct live_terminal *t, const struct live_view_sample *sample,
    const struct analysis_result *snapshot, const struct ui_health_view *health)
{
	struct ui_context *ui = t->ui;
	struct live_frame frame = {0};
	struct mem_country countries[NCOUNTRY];
	struct obs_country country_stats[NCOUNTRY];
	struct row rows[NCOUNTRY];
	struct ui_view_input view;
	const struct live_source *sources;
	int nrows = 0, nsources = 0;
	int compact, wide, width, height;
	uint64_t total = sample->total, v4 = sample->v4, v6 = sample->v6;
	uint64_t unknown = sample->unknown, source_total = sample->source_total;
	uint64_t source_failures = sample->source_failures, source_rejections = sample->source_rejections;
	uint64_t asn_unknown = sample->asn_unknown, asn_failures = sample->asn_failures;
	uint64_t asn_malformed = sample->asn_malformed, asn_unrouted = sample->asn_unrouted;

	memcpy(countries, sample->countries, sizeof(countries));
	memcpy(country_stats, sample->country_stats, sizeof(country_stats));
	ui_view_input_init(&view);
	view.analysis = snapshot;
	view.phase4 = snapshot != NULL ? &snapshot->phase4 : &sample->phase4;
	view.asof_ns = snapshot != NULL ? snapshot->asof_ns : sample->asof_ns;
	view.start_ns = snapshot != NULL ? snapshot->start_ns : sample->capture_start_ns;
	view.sources_complete = source_tracking_complete(source_failures, source_rejections);
	if (snapshot != NULL) {
		total = snapshot->requests;
		v4 = snapshot->live_v4;
		v6 = snapshot->live_v6;
		unknown = snapshot->live_unknown;
		source_total = snapshot->source_total;
		source_failures = snapshot->source_tracking_alloc_failures;
		source_rejections = snapshot->source_limit_rejections;
		asn_unknown = snapshot->asn_unknown;
		asn_failures = snapshot->asn_tracking_alloc_failures;
		asn_malformed = snapshot->asn_malformed_rows;
		asn_unrouted = snapshot->asn_unrouted_rows;
		memcpy(countries, snapshot->countries, sizeof(countries));
		memcpy(country_stats, snapshot->country_stats, sizeof(country_stats));
	}
	if (t->resize_requested || !t->size_initialized)
		live_terminal_update_size(t);

	width = t->width > 0 ? t->width : 80;
	height = t->height > 0 ? t->height : 24;
	if (sample->auto_layout)
		compact = !t->stdout_tty || t->height < 40;
	else
		compact = sample->compact_layout;
	wide = !compact && width >= 110;

	for (int i = 0; i < NCOUNTRY; i++) {
		if (countries[i].total == 0)
			continue;
		strlcpy(rows[nrows].country, countries[i].code, sizeof(rows[nrows].country));
		rows[nrows].count = countries[i].total;
		rows[nrows].sources = country_stats[i].sources;
		rows[nrows].requests_mode3 = country_stats[i].requests_mode3;
		rows[nrows].v1 = country_stats[i].versions.packets[1];
		rows[nrows].v2 = country_stats[i].versions.packets[2];
		rows[nrows].v3 = country_stats[i].versions.packets[3];
		rows[nrows].v4 = country_stats[i].versions.packets[4];
		nrows++;
	}
	for (int i = 0; i < nrows; i++)
		rows[i].pct = ((double)rows[i].count * 100.0) / (double)total;
	qsort(rows, (size_t)nrows, sizeof(rows[0]), ui_row_compare_desc);

	double elapsed = snapshot != NULL && snapshot->start_ns != 0 ?
	    (double)(snapshot->asof_ns - snapshot->start_ns) / 1000000000.0 : sample->uptime;
	sources = snapshot != NULL ? snapshot->sources : NULL;
	nsources = snapshot != NULL ? (int)snapshot->source_count : 0;
	const uint64_t diagnostics[] = {v4, v6, unknown, source_total, source_failures,
	    asn_unknown, asn_failures, asn_malformed, asn_unrouted, source_rejections};
	view.traffic = (struct ui_traffic_view){.rows = rows, .nrows = nrows,
	    .sources = sources, .nsources = nsources, .total = total,
	    .requests = snapshot != NULL ? snapshot->mode3_requests : sample->mode3_requests,
	    .elapsed = elapsed, .data_sample = sample->data_sample, .wide = wide};
	memcpy(view.traffic.diagnostics, diagnostics, sizeof(diagnostics));
	view.environment = (struct ui_environment){.width = width, .height = height,
	    .wall_now = sample->wall_now, .monotonic_now = sample->monotonic_now,
	    .capture_started = sample->capture_start_ns != 0, .uptime = (uint64_t)sample->uptime,
	    .version = sample->version,
	    .terminal_controls = ui_presentation_terminal(t->stdout_tty, sample->plain, getenv("TERM")),
	    .colors = ui_presentation_color(t->stdout_tty, sample->plain,
	        getenv("TERM"), getenv("NO_COLOR"), ui->monochrome)};
	if (ui->page == UI_PAGE_NETWORKS && !ui->help_visible) {
		uint64_t asn_total;
		ui_context_prepare_networks(ui, snapshot, &asn_total);
		view.networks = (struct ui_networks_view){ui->sort_cache,
		    (int)ui->sort_cache_count, asn_total, snapshot != NULL ? snapshot->asn_unknown : 0,
		    snapshot != NULL ? snapshot->asn_tracking_alloc_failures : 0};
	}
	if (health != NULL) view.health = *health;
	struct ui_render_context render = {&frame, ui, &view};
	(void)ui_page_dispatch(&render);
	live_frame_finish(&render, &frame);
	(void)live_terminal_write_frame(t, &frame);
	free(frame.data);
}
