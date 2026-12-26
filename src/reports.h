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
#ifndef NTPGEO_REPORTS_H
#define NTPGEO_REPORTS_H

#include <sqlite3.h>

#include "historical_stats.h"

/*
 * The report commands (top, countries, country, rate, status, stats,
 * kinds). They read the database only, never live state, and each runs
 * inside the read-only report sandbox. Each returns the process exit status.
 */

struct report_filters {
	const char *country; /* "" for any */
	int asn; /* -1 for any */
	int family; /* 0, AF_INET or AF_INET6 */
};

struct report_context {
	const char *db_path;
	const char *geoip_path; /* sandbox paths */
	/* countries: the registration ranges, or "off"; NULL reads as off. */
	const char *registry_path;
	const char *asn_mode;
	const char *version; /* for status */
	struct report_filters filters;
};

int report_top(const struct report_context *, int hours, int limit);
int report_countries(const struct report_context *);
int report_country(const struct report_context *, const char *code);
int report_rate(const struct report_context *, int hours);
int report_status(const struct report_context *);
int report_stats(const struct report_context *, const char *window);
/*
 * Packets, requests and addresses per address kind and region; then each
 * PeeringDB network type's packets, when peeringdb_path loads ("off" or a
 * missing default file: none).
 */
int report_clouds(const struct report_context *, int hours, int limit,
    const char *cloud_path, const char *peeringdb_path);

/* Building blocks for callers that already hold an open database. */
int report_historical(sqlite3 *, unsigned int window, const char *country,
    int asn, int family, struct historical_result *);

#endif
