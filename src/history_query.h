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
#ifndef NTPGEO_HISTORY_QUERY_H
#define NTPGEO_HISTORY_QUERY_H

#include <sqlite3.h>
#include <stddef.h>
#include <stdint.h>

#include "historical_stats.h"

#ifndef CODELEN
#define CODELEN 3
#endif
#ifndef NCOUNTRY
#define NCOUNTRY 256
#endif

#include "ui_row.h"

/* One address row: the address's bytes (4 or 16), packets, requests. */
typedef int (*history_source_row_fn)(void *, const unsigned char *address,
    size_t length, uint64_t packets, uint64_t requests);
/* One network's totals: its AS number (0: none), packets, requests. */
typedef int (*history_asn_total_fn)(void *, uint32_t asn, uint64_t packets,
    uint64_t requests);

struct history_query {
	sqlite3 *database;
	int readonly, owned, transaction_active;
	int views_ready; /* the *_rows reader views are usable */
	char error[256];
};

struct history_status_result {
	uint64_t session_count, source_count;
	uint64_t traffic_rows, oldest_minute, newest_minute;
	int schema_version;
};

struct history_rank_row {
	char identity[64], country[3], organization[128];
	uint32_t asn;
	uint64_t packets, sources;
	double share, packets_per_source;
	int ratio_available;
};

struct history_rank_result {
	struct history_rank_row *rows;
	size_t count;
};

int history_query_open(struct history_query *, const char *path);
void history_query_close(struct history_query *);
void history_query_attach(struct history_query *, sqlite3 *);
const char *history_query_error(const struct history_query *);
sqlite3 *history_query_database(struct history_query *);
int history_query_status(struct history_query *,
    struct history_status_result *);
int history_query_rows(struct history_query *, int, struct row *, size_t,
    size_t *, uint64_t *);
int history_query_latest_minute(struct history_query *, uint64_t *);
/*
 * Whether MINUTE is unfinished: a minute row still open, or cut short (a
 * start or a stop), or two runs in it. 1 or 0; 0 without minute rows (old
 * files); -1 on a failure.
 */
int history_query_minute_unfinished(struct history_query *, uint64_t);
int history_query_rate(struct history_query *, int,
    struct history_rate_result *);
int history_query_country(struct history_query *, const char *,
    struct history_country_result *);
int history_query_countries(struct history_query *,
    struct history_countries_result *);
int history_query_historical(struct history_query *, unsigned int, const char *,
    int, int, struct historical_result *);
/*
 * Whether every minute of [start, end) has complete address rows from one
 * run: 1 or 0; -1 on a failure.
 */
int history_query_source_coverage(struct history_query *, uint64_t, uint64_t);
void history_query_rank_free(struct history_rank_result *);

/*
 * Every address row seen in [start, end) minutes, unordered, to each; a
 * non-zero return from each stops. Rows are not grouped: no temporary
 * storage, so a day of rows streams in constant memory. 0 or -1.
 */
int history_query_source_rows(struct history_query *, uint64_t start,
    uint64_t end, history_source_row_fn each, void *context);
/*
 * Each network's packets (every outcome) and requests in [start, end)
 * minutes, from the per-minute network breakdown, which counts traffic
 * also while address tracking is off; minutes from an incompatible
 * version are left out. A non-zero return from each stops. 0 or -1.
 */
int history_query_asn_totals(struct history_query *, uint64_t start,
    uint64_t end, history_asn_total_fn each, void *context);

#endif
