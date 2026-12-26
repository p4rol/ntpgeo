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
#ifndef NTPGEO_LIVE_VIEW_H
#define NTPGEO_LIVE_VIEW_H

#include <stdint.h>
#include <time.h>

#include "live_terminal.h"
#include "ui_view_input.h"

/*
 * One live redraw: the coordinator copies what the pages need into a
 * sample, then the view composes and writes the frame from that copy and the
 * latest analysis snapshot. Nothing here sees live state.
 */
struct live_view_sample {
	struct phase4_stats phase4;
	uint64_t asof_ns, capture_start_ns;
	uint64_t total, v4, v6, mode3_requests, unknown;
	uint64_t source_total, source_failures, source_rejections;
	uint64_t asn_unknown, asn_failures, asn_malformed, asn_unrouted;
	struct mem_country countries[NCOUNTRY];
	struct obs_country country_stats[NCOUNTRY];
	/* Environment at the time of the sample */
	time_t wall_now;
	uint64_t monotonic_now;
	double uptime; /* seconds since capture start */
	double data_sample; /* instantaneous data rate */
	int plain; /* -o plain: no terminal controls or colours */
	int compact_layout; /* -o compact or plain */
	int auto_layout; /* -o auto: compact when short or redirected */
	const char *version;
};

/* health is the Health page's view, or NULL when that page is not shown. */
void live_view_render(struct live_terminal *, const struct live_view_sample *,
    const struct analysis_result *snapshot,
    const struct ui_health_view *health);

#endif
