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
#ifndef NTPGEO_UI_APPLICATION_FIXTURE_H
#define NTPGEO_UI_APPLICATION_FIXTURE_H

/*
 * Producer tests include the application, but always render through the same
 * explicit value contract as independently linked page tests.
 */
static struct ui_view_input test_view;
static struct ui_render_context test_render = {NULL, &ui_context, &test_view};

static void
test_application_sync(void)
{
	test_view.environment = (struct ui_environment){.width = terminal.width,
	    .height = terminal.height,
	    .wall_now = time(NULL),
	    .monotonic_now = monotonic_ns(),
	    .capture_started = capture_start_ns != 0,
	    .uptime = (uint64_t)capture_uptime(),
	    .version = coordinator_version,
	    .terminal_controls = ui_presentation_terminal(terminal.stdout_tty,
		options.output_mode == OUTPUT_PLAIN, getenv("TERM")),
	    .colors = ui_presentation_color(terminal.stdout_tty,
		options.output_mode == OUTPUT_PLAIN, getenv("TERM"),
		getenv("NO_COLOR"), ui_context.monochrome)};
}

static void __attribute__((unused))
test_application_networks(struct ui_render_context *ctx,
    const struct analysis_result *snapshot)
{
	struct ui_view_input view;
	uint64_t total;
	ui_context_prepare_networks(ctx->ui, snapshot, &total);
	view = *ctx->view;
	view.analysis = snapshot;
	view.networks = (struct ui_networks_view){ctx->ui->sort_cache,
	    (int)ctx->ui->sort_cache_count, total,
	    snapshot != NULL ? snapshot->asn_unknown : 0,
	    snapshot != NULL ? snapshot->asn_tracking_alloc_failures : 0};
	struct ui_render_context child = {ctx->frame, ctx->ui, &view};
	assert(ui_page_networks_render(&child) == 0);
	ctx->frame = child.frame;
}

static void __attribute__((unused))
test_application_health(struct ui_render_context *ctx)
{
	struct ui_view_input view = *ctx->view;
	collect_ui_health(&view.health);
	struct ui_render_context child = {ctx->frame, ctx->ui, &view};
	assert(ui_page_health_render(&child) == 0);
	ctx->frame = child.frame;
}

#endif
