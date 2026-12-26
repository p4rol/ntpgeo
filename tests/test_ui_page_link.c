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
#include <assert.h>
#include <stdio.h>

#include "../src/ui_render.h"
#include "check.h"

/*
 * Built once per page with only that page object and the shared renderer
 * objects: no dispatcher, sibling page, or application object is linked.
 */
#ifndef UI_PAGE_RENDER
#error "UI_PAGE_RENDER must name one page entry point"
#endif
#define UI_STRING(x) #x
#define UI_NAME(x) UI_STRING(x)

int
main(void)
{
	static struct analysis_result snapshot;
	static struct live_asn asns[2] = {{.asn = 64512,
					      .sources = 2,
					      .packets = 7},
	    {.asn = 64513, .sources = 1, .packets = 3}};
	struct ui_context ui;
	struct ui_view_input view, before;
	struct live_frame frame = {0};
	ui_context_init(&ui);
	ui_view_input_init(&view);
	view.environment = (struct ui_environment){.width = 120,
	    .height = 40,
	    .version = "link",
	    .monotonic_now = 2000000000ULL,
	    .uptime = 1};
	snapshot.asns = asns;
	snapshot.asn_count = snapshot.asn_total = 2;
	snapshot.start_ns = 1000000000ULL;
	snapshot.asof_ns = 2000000000ULL;
	view.analysis = &snapshot;
	view.phase4 = &snapshot.phase4;
	view.asof_ns = snapshot.asof_ns;
	view.start_ns = snapshot.start_ns;
	view.sources_complete = 1;
	view.networks = (struct ui_networks_view){asns, 2, 10, 0, 0};
	view.health = (struct ui_health_view){.health = "OK",
	    .ipv6 = "enabled",
	    .filter = "udp dst port 123",
	    .wait_mode = "timer"};
	before = view;
	struct ui_render_context ctx = {&frame, &ui, &view};
	CHECK(UI_PAGE_RENDER(&ctx) == 0 && ctx.frame == &frame);
	live_frame_finish(&ctx, &frame);
	CHECK(!frame.failed && frame.data != NULL && frame.length > 0);
	CHECK(memcmp(&view, &before, sizeof(view)) == 0);
	free(frame.data);
	ui_context_destroy(&ui);
	printf("UI page %s links and renders without sibling pages\n",
	    UI_NAME(UI_PAGE_RENDER));
	return 0;
}
