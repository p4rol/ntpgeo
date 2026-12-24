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
#ifndef NTPGEO_CONTROL_VIEW_H
#define NTPGEO_CONTROL_VIEW_H

#include <stddef.h>
#include <stdint.h>

#include "analysis_snapshot.h"
#include "cloud_table.h"
#include "live_view.h"
#include "ui_view_input.h"

/*
 * The live display's input as one byte string, for ntpgeoctl live: a
 * fixed head (version, live sample, Health view with its strings, the
 * settings, the analysis snapshot's fixed part, the counts), then the
 * capture's kind declarations, then the snapshot's sources, networks, and
 * per-kind counts, control and private packets, countries and regions.
 * The kinds travel by name, so ntpgeoctl numbers them as the capture does
 * (3.63.0). Both ends are the same program,
 * so structures go as they are; the decoder checks the version and every
 * length and rewires every pointer instead of trusting one. No I/O.
 */
/* The top sources list: LIVE_SOURCE_CACHE_MAX (asserted by the sender). */
#define CONTROL_VIEW_SOURCES_MAX 1024
#define CONTROL_VIEW_ASNS_MAX (1U << 20)
#define CONTROL_VIEW_BYTES_MAX (64U << 20)

/* A kind as the capture declared it (cloud_table.h's limits). */
struct control_view_kind {
	char key[CLOUD_KEY_MAX + 1], name[CLOUD_NAME_MAX + 1],
	    category[CLOUD_CATEGORY_MAX + 1], credit[CLOUD_CREDIT_MAX + 1];
	uint64_t prefixes;
};

/* The daemon's settings the live keys i and M act on. */
struct control_view_settings {
	int tracking_off;
	uint64_t budget_now, budget_max;
};

struct control_view_head {
	char version[16];
	struct live_view_sample sample;
	struct ui_health_view health;
	char health_text[32], ipv6[16], filter[32], wait_mode[16],
	    peeringdb[16], geoip_type[64], clouds[16], registry[16],
	    registry_fetched[11], registry_changed[16], asn_changed[16],
	    geoip_changed[16];
	struct control_view_settings settings;
	int has_snapshot;
	struct analysis_result snapshot;
	uint64_t source_count, asn_count;
	uint64_t kind_count; /* declarations; the snapshot's arrays follow */
};

/* A decoded view: every pointer leads into buffer, which it owns. */
struct control_view {
	void *buffer;
	struct live_view_sample sample;
	struct ui_health_view health;
	const struct analysis_result *snapshot; /* NULL before the first */
	struct control_view_settings settings;
	struct live_asn **by_asn; /* the networks by number */
	/* The capture's kinds, 1 to kind_count (kinds[0] unused). */
	const struct control_view_kind *kinds;
	size_t kind_count;
};

enum control_view_error {
	CONTROL_VIEW_OK = 0,
	CONTROL_VIEW_MALFORMED = -1,
	CONTROL_VIEW_VERSION = -2, /* another version: see the head's */
	CONTROL_VIEW_MEMORY = -3
};

/* A newly allocated byte string: 0, or -1 when out of memory. */
int control_view_encode(const char *version, const struct live_view_sample *,
    const struct ui_health_view *, const struct analysis_result *,
    const struct control_view_settings *, const struct cloud_table *kinds,
    void **buffer, size_t *length);
/*
 * 0 and the view, which then owns buffer; or a control_view_error and the
 * caller still owns it. On CONTROL_VIEW_VERSION, other gets the sender's.
 */
int control_view_decode(const char *version, void *buffer, size_t length,
    struct control_view *, char *other, size_t other_size);
void control_view_free(struct control_view *);

#endif
