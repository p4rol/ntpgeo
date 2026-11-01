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
	uint64_t session_count, source_count, packet_count;
	uint64_t traffic_rows, oldest_minute, newest_minute;
	size_t database_bytes;
	int schema_version;
};

struct history_stats_result {
	uint64_t packets, sources, requests, accounted;
	double packets_per_second, requests_per_second;
	int complete;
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
int history_query_stats(struct history_query *, uint64_t start_minute,
    uint64_t end_minute, struct history_stats_result *);
int history_query_rows(struct history_query *, int, struct row *, size_t,
    size_t *, uint64_t *);
int history_query_latest_minute(struct history_query *, uint64_t *);
int history_query_rate(struct history_query *, int,
    struct history_rate_result *);
int history_query_country(struct history_query *, const char *,
    struct history_country_result *);
int history_query_countries(struct history_query *,
    struct history_countries_result *);
int history_query_historical(struct history_query *, unsigned int, const char *,
    int, int, struct historical_result *);
int history_query_source_population(struct history_query *, uint64_t, uint64_t,
    const char *, int, int, const char *, struct source_history_result *);
int history_query_source_coverage(struct history_query *, uint64_t, uint64_t,
    const char *);
void history_query_rank_free(struct history_rank_result *);
int history_query_legacy_population(struct history_query *, int, const char *,
    int, int, const char *, struct history_legacy_population_result *);
int history_query_has_source_history(struct history_query *, int *);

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
