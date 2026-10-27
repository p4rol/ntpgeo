#ifndef NTPGEO_SOURCE_PERSIST_TYPES_H
#define NTPGEO_SOURCE_PERSIST_TYPES_H

#include <netinet/in.h>

#include <stdint.h>

#include "db_value_types.h"
#include "polling_stats.h"

/* Job-owned values; never contains pointers into the live source store. */
struct source_persist_row {
	int family;
	struct in_addr addr4;
	struct in6_addr addr6;
	char country[CODELEN];
	uint32_t asn;
	uint64_t minute, minute_packets, minute_client_requests;
	double minute_first_seen, minute_last_seen, minute_client_first,
	    minute_client_last;
	uint64_t interval_count;
	double interval_sum, interval_min, interval_max;
	uint64_t interval_hist[POLL_BINS];
	unsigned int minute_version_mask, poll_flags;
	double minute_first_interval_prev, minute_first_interval;
};

#endif
