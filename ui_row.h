#ifndef NTPGEO_UI_ROW_H
#define NTPGEO_UI_ROW_H

#include <string.h>

#include "analysis_types.h"
#include "db_value_types.h"

struct row {
	char country[CODELEN];
	uint64_t count;
	uint64_t sources, requests_mode3;
	/* data packets and addresses by NTP version */
	struct version_stats versions;
	double pct;
	/* UDP 123 packets by validation outcome */
	struct validation_stats validation;
	/* Its place in the table before the search; 0 until it is sorted. */
	size_t rank;
	/* The last 24 hours: requests, then packets by version (day_ring.h). */
	uint64_t day[DAY_RING_LANES];
};

/* Larger counts first, then country code: the order of every country table. */
static inline int
ui_row_compare_desc(const void *a, const void *b)
{
	const struct row *ra = a, *rb = b;
	if (ra->count < rb->count)
		return 1;
	if (ra->count > rb->count)
		return -1;
	return strcmp(ra->country, rb->country);
}

#endif
