#ifndef NTPGEO_ANALYSIS_TYPES_H
#define NTPGEO_ANALYSIS_TYPES_H

#include <netinet/in.h>

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#ifndef CODELEN
#define CODELEN 3
#endif
#ifndef NCOUNTRY
#define NCOUNTRY 256
#endif
#ifndef NTP_VERSION_MAX
#define NTP_VERSION_MAX 5
#endif
#ifndef NTP_MODE_MAX
#define NTP_MODE_MAX 8
#endif
#ifndef ASN_ORG_LEN
#define ASN_ORG_LEN 128
#endif
#ifndef HIST_BINS
#define HIST_BINS POLL_BINS
#endif
#ifndef VALIDATION_OUTCOMES
#define VALIDATION_OUTCOMES 5
#endif
enum attribution_kind {
	ATTR_COUNTRY,
	ATTR_ASN,
	ATTR_KINDS
};

#include "db_value_types.h"
#include "observability_stats.h"
#include "polling_stats.h"

struct version_stats {
	uint64_t packets[NTP_VERSION_MAX], sources[NTP_VERSION_MAX];
};

struct validation_stats {
	uint64_t outcomes[VALIDATION_OUTCOMES];
};

struct ntp_cross_stats {
	uint64_t version_mode[NTP_VERSION_MAX][NTP_MODE_MAX];
	uint64_t stratum_mode[17][NTP_MODE_MAX];
	uint64_t stratum_version[17][NTP_VERSION_MAX];
};

struct version_population {
	uint64_t only[NTP_VERSION_MAX], distinct[NTP_VERSION_MAX];
	uint64_t tracked_packets[NTP_VERSION_MAX], mixed;
};

struct phase4_stats {
	struct ntp_cross_stats cross;
	struct version_population population;
	struct validation_stats attributed[ATTR_KINDS],
	    unattributable[ATTR_KINDS];
	uint64_t header_versions[NTP_VERSION_MAX], header_modes[NTP_MODE_MAX],
	    data_strata[17];
	uint64_t seen, recognized, accounted, data, control, private, invalid,
	    truncated, mode3, ipv4, ipv6;
};

struct seen_record;

struct live_source {
	int used;
	int family;
	struct in_addr addr4;
	struct in6_addr addr6;
	char text[INET6_ADDRSTRLEN];
	char country[CODELEN];
	unsigned char version_mask, minute_version_mask;
	uint32_t asn;
	char asn_org[ASN_ORG_LEN];
	char asn_country[8];
	uint64_t packets, requests_mode3, first_tick, last_tick;
	time_t first_seen, last_seen;
	uint64_t minute, minute_packets;
	double minute_first_seen, minute_last_seen;
	uint64_t minute_client_requests;
	double minute_client_first, minute_client_last;
	double minute_first_interval_prev, minute_first_interval;
	struct poll_source poll;
	uint64_t interval_count;
	double interval_sum, interval_min, interval_max;
	uint64_t interval_hist[HIST_BINS];
	size_t top_heap_index;
	struct seen_record *seen; /* its 24-hour record, or NULL */
};

struct live_asn {
	uint32_t asn;
	char country[8];
	int multi_country;
	char org[ASN_ORG_LEN];
	uint64_t sources, packets;
	struct obs_bin *activity;
	uint64_t active5;
	struct version_stats versions;
	struct validation_stats validation;
};

struct obs_country {
	uint64_t sources, requests_mode3;
	struct version_stats versions;
	struct validation_stats validation;
};

#endif
