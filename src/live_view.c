/*
 * Copyright (c) 2026 p4rol
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
#include <stdlib.h>
#include <string.h>

#include "live_view.h"
#include "ui_render.h"

/* The figures shown: the analysis's when there is one, else the sample's. */
struct live_figures {
	uint64_t total, v4, v6, unknown, source_total, source_failures,
	    source_rejections, asn_unknown, asn_failures, asn_malformed,
	    asn_unrouted;
};

static void
live_figures(const struct live_view_sample *sample,
    const struct analysis_result *snapshot, struct live_figures *f)
{
	if (snapshot != NULL) {
		f->total = snapshot->requests;
		f->v4 = snapshot->live_v4;
		f->v6 = snapshot->live_v6;
		f->unknown = snapshot->live_unknown;
		f->source_total = snapshot->source_total;
		f->source_failures = snapshot->source_tracking_alloc_failures;
		f->source_rejections = snapshot->source_limit_rejections;
		f->asn_unknown = snapshot->asn_unknown;
		f->asn_failures = snapshot->asn_tracking_alloc_failures;
		f->asn_malformed = snapshot->asn_malformed_rows;
		f->asn_unrouted = snapshot->asn_unrouted_rows;
		return;
	}
	f->total = sample->total;
	f->v4 = sample->v4;
	f->v6 = sample->v6;
	f->unknown = sample->unknown;
	f->source_total = sample->source_total;
	f->source_failures = sample->source_failures;
	f->source_rejections = sample->source_rejections;
	f->asn_unknown = sample->asn_unknown;
	f->asn_failures = sample->asn_failures;
	f->asn_malformed = sample->asn_malformed;
	f->asn_unrouted = sample->asn_unrouted;
}

/* The terminal and clocks the pages draw for. */
static struct ui_environment
view_environment(const struct live_terminal *t,
    const struct live_view_sample *sample, int width, int height)
{
	return (struct ui_environment){.width = width,
	    .height = height,
	    .wall_now = sample->wall_now,
	    .monotonic_now = sample->monotonic_now,
	    .capture_started = sample->capture_start_ns != 0,
	    .uptime = (uint64_t)sample->uptime,
	    .version = sample->version,
	    .terminal_controls = ui_presentation_terminal(t->stdout_tty,
		sample->plain, getenv("TERM")),
	    .colors = ui_presentation_color(t->stdout_tty, sample->plain,
		getenv("TERM"), getenv("NO_COLOR"), t->ui->monochrome)};
}

void
live_view_render(struct live_terminal *t, const struct live_view_sample *sample,
    const struct analysis_result *snapshot, const struct ui_health_view *health)
{
	double elapsed;
	struct ui_context *ui = t->ui;
	struct live_frame frame = {0};
	struct mem_country countries[NCOUNTRY];
	struct obs_country country_stats[NCOUNTRY];
	struct row rows[NCOUNTRY];
	struct ui_view_input view;
	struct live_figures f;
	const struct live_source *sources;
	int nrows = 0, nsources = 0;
	int compact, wide, width, height;

	live_figures(sample, snapshot, &f);
	memcpy(countries, snapshot != NULL ? snapshot->countries :
					     sample->countries,
	    sizeof(countries));
	memcpy(country_stats, snapshot != NULL ? snapshot->country_stats :
						 sample->country_stats,
	    sizeof(country_stats));
	ui_view_input_init(&view);
	view.analysis = snapshot;
	view.phase4 = snapshot != NULL ? &snapshot->phase4 : &sample->phase4;
	view.asof_ns = snapshot != NULL ? snapshot->asof_ns : sample->asof_ns;
	view.start_ns =
	    snapshot != NULL ? snapshot->start_ns : sample->capture_start_ns;
	view.sources_complete = source_tracking_complete(
	    sample->source_failures, sample->source_rejections);
	if (t->resize_requested || !t->size_initialized)
		live_terminal_update_size(t);

	width = t->width > 0 ? t->width : 80;
	height = t->height > 0 ? t->height : 24;
	if (sample->auto_layout)
		compact = !t->stdout_tty || t->height < 40;
	else
		compact = sample->compact_layout;
	wide = !compact && width >= 110;

	nrows = ui_country_rows(countries, country_stats, f.total, rows);

	elapsed = snapshot != NULL && snapshot->start_ns != 0 ?
	    (double)(snapshot->asof_ns - snapshot->start_ns) / 1000000000.0 :
	    sample->uptime;
	sources = snapshot != NULL ? snapshot->sources : NULL;
	nsources = snapshot != NULL ? (int)snapshot->source_count : 0;
	const uint64_t diagnostics[] = {f.v4, f.v6, f.unknown, f.source_total,
	    f.source_failures, f.asn_unknown, f.asn_failures, f.asn_malformed,
	    f.asn_unrouted, f.source_rejections};
	view.traffic = (struct ui_traffic_view){.rows = rows,
	    .nrows = nrows,
	    .sources = sources,
	    .nsources = nsources,
	    .total = f.total,
	    .requests = snapshot != NULL ? snapshot->mode3_requests :
					   sample->mode3_requests,
	    .elapsed = elapsed,
	    .data_sample = sample->data_sample,
	    .wide = wide};
	memcpy(view.traffic.diagnostics, diagnostics, sizeof(diagnostics));
	view.environment = view_environment(t, sample, width, height);
	if (ui->page == UI_PAGE_NETWORKS && !ui->help_visible) {
		uint64_t asn_total;
		ui_context_prepare_networks(ui, snapshot, &asn_total);
		view.networks = (struct ui_networks_view){ui->sort_cache,
		    (int)ui->sort_cache_count, asn_total,
		    snapshot != NULL ? snapshot->asn_unknown : 0,
		    snapshot != NULL ? snapshot->asn_tracking_alloc_failures :
				       0};
	}
	if (health != NULL)
		view.health = *health;
	struct ui_render_context render = {&frame, ui, &view};
	(void)ui_page_dispatch(&render);
	live_frame_finish(&render, &frame);
	(void)live_terminal_write_frame(t, &frame);
	free(frame.data);
}
