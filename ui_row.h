#ifndef NTPGEO_UI_ROW_H
#define NTPGEO_UI_ROW_H

#include <string.h>

#include "analysis_types.h"
#include "db_value_types.h"

struct row {
	char country[CODELEN];
	uint64_t count;
	uint64_t sources, requests_mode3;
	struct version_stats versions;	/* data packets and addresses by NTP version */
	double pct;
	struct validation_stats validation;	/* UDP 123 packets by validation outcome */
};

/* Larger counts first, then country code: the order of every country table. */
static inline int
ui_row_compare_desc(const void *a, const void *b)
{
	const struct row *ra = a, *rb = b;
	if (ra->count < rb->count) return 1;
	if (ra->count > rb->count) return -1;
	return strcmp(ra->country, rb->country);
}

#endif
