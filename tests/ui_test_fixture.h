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
#ifndef NTPGEO_UI_TEST_FIXTURE_H
#define NTPGEO_UI_TEST_FIXTURE_H

#include <assert.h>
#include <errno.h>
#include <limits.h>

#include "../src/capture_schedule.h"
#include "../src/ui_render.h"
#include "check.h"

#define VERSION "3.95.1"
enum output_mode {
	OUTPUT_AUTO,
	OUTPUT_FULL,
	OUTPUT_COMPACT,
	OUTPUT_PLAIN
};
static enum output_mode output_mode;
static int live_stdout_tty;
static struct ui_context ui_context;
static struct ui_view_input test_view;
static struct capture_schedule capture_schedule __attribute__((unused));
static struct ui_render_context test_render
    __attribute__((unused)) = {NULL, &ui_context, &test_view};

_Static_assert(sizeof(struct live_source) == 576, "source footprint changed");
_Static_assert(sizeof(struct live_asn) == 368, "ASN footprint changed");
_Static_assert(sizeof(struct phase4_stats) == 2744,
    "protocol footprint changed");
_Static_assert(sizeof(struct analysis_result) == 72296,
    "snapshot footprint changed");

static inline void
test_fixture_init(void)
{
	ui_context_init(&ui_context);
	ui_view_input_init(&test_view);
	test_view.environment = (struct ui_environment){.width = 80,
	    .height = 24,
	    .version = VERSION,
	    .monotonic_now = 1000000000ULL};
}

static inline void
test_sync(void)
{
	test_view.environment.terminal_controls =
	    ui_presentation_terminal(live_stdout_tty,
		output_mode == OUTPUT_PLAIN, getenv("TERM"));
	test_view.environment.colors =
	    ui_presentation_color(live_stdout_tty, output_mode == OUTPUT_PLAIN,
		getenv("TERM"), getenv("NO_COLOR"), ui_context.monochrome);
}

static inline void
test_networks(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, uint64_t total, uint64_t unknown,
    uint64_t failures)
{
	struct ui_view_input view = *ctx->view;
	view.analysis = snapshot;
	view.networks = (struct ui_networks_view){ctx->ui->sort_cache,
	    (int)ctx->ui->sort_cache_count, total, unknown, failures};
	struct ui_render_context child = {ctx->frame, ctx->ui, &view};
	render_page2(&child, snapshot, total, unknown, failures);
	ctx->frame = child.frame;
}

static inline void
test_country(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, const struct row *rows, int nrows,
    uint64_t total, const uint64_t diagnostics[10])
{
	struct ui_view_input view = *ctx->view;
	view.analysis = snapshot;
	view.traffic.rows = rows;
	view.traffic.nrows = nrows;
	view.traffic.total = total;
	memcpy(view.traffic.diagnostics, diagnostics,
	    sizeof(view.traffic.diagnostics));
	struct ui_render_context child = {ctx->frame, ctx->ui, &view};
	render_country_page(&child, rows, nrows, total, diagnostics);
	ctx->frame = child.frame;
}

static inline void
test_sources(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, const struct live_source *sources,
    int nsources, uint64_t total, const uint64_t diagnostics[10])
{
	struct ui_view_input view = *ctx->view;
	view.analysis = snapshot;
	view.traffic.sources = sources;
	view.traffic.nsources = nsources;
	view.traffic.total = total;
	memcpy(view.traffic.diagnostics, diagnostics,
	    sizeof(view.traffic.diagnostics));
	struct ui_render_context child = {ctx->frame, ctx->ui, &view};
	const struct live_source *const *order;
	/* Fixtures change rows in place, so never reuse a cached order. */
	ctx->ui->source_order_valid = 0;
	int count = ui_context_order_sources(ctx->ui, view.asof_ns, sources,
	    nsources, &order);
	CHECK(count >= 0);
	render_sources_page(&child, snapshot, order, count, total, diagnostics);
	ctx->frame = child.frame;
}

static inline void
test_networks_alternate(struct ui_render_context *ctx,
    const struct analysis_result *snapshot)
{
	struct ui_view_input view = *ctx->view;
	view.analysis = snapshot;
	view.networks = (struct ui_networks_view){.rows = ctx->ui->sort_cache,
	    .count = (int)ctx->ui->sort_cache_count};
	struct ui_render_context child = {ctx->frame, ctx->ui, &view};
	networks_alternate(&child, snapshot);
	ctx->frame = child.frame;
}

#endif
