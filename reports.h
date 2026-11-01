#ifndef NTPGEO_REPORTS_H
#define NTPGEO_REPORTS_H

#include <sqlite3.h>

#include "historical_stats.h"

/*
 * The report commands (top, countries, country, rate, status, population,
 * stats). They read the database only, never live state, and each runs
 * inside the read-only report sandbox. Each returns the process exit status.
 */

struct report_filters {
	const char *country; /* "" for any */
	int asn; /* -1 for any */
	int family; /* 0, AF_INET or AF_INET6 */
	const char *session; /* "" for every run */
};

struct report_context {
	const char *db_path;
	const char *geoip_path; /* sandbox paths */
	/* countries: the registration ranges, or "off"; NULL reads as off. */
	const char *registry_path;
	const char *asn_mode;
	const char *version; /* for status */
	struct report_filters filters;
	/* population: a private directory for SQLite's temporary data. */
	const char *temp_dir;
};

int report_top(const struct report_context *, int hours, int limit);
int report_countries(const struct report_context *);
int report_country(const struct report_context *, const char *code);
int report_rate(const struct report_context *, int hours);
int report_status(const struct report_context *);
int report_population(const struct report_context *, int hours);
int report_stats(const struct report_context *, const char *window);
/*
 * Packets, requests and addresses per address kind and region; then each
 * PeeringDB network type's packets, when peeringdb_path loads ("off" or a
 * missing default file: none).
 */
int report_clouds(const struct report_context *, int hours, int limit,
    const char *cloud_path, const char *peeringdb_path);

/* Building blocks for callers that already hold an open database. */
int report_source_population(const struct report_context *, sqlite3 *,
    int hours);
int report_historical(sqlite3 *, unsigned int window, const char *country,
    int asn, int family, struct historical_result *);

#endif
