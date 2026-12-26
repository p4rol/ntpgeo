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
#ifndef NTPGEO_ANALYSIS_TYPES_H
#define NTPGEO_ANALYSIS_TYPES_H

#include <sys/types.h>
#include <sys/socket.h>

#include <netinet/in.h>
#include <arpa/inet.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>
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

#include "cloud_table.h"
#include "day_ring.h"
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
	/* The last 24 hours (day_ring.h): requests, then packets by version. */
	uint64_t day[DAY_RING_LANES];
};

struct seen_record;

struct live_source {
	int used;
	int family;
	struct in_addr addr4;
	struct in6_addr addr6;
	char country[CODELEN];
	unsigned char version_mask, minute_version_mask;
	uint32_t asn;
	/*
	 * The network's name in the ASN table, which stays loaded for the
	 * whole run; NULL when no range matched.
	 */
	const char *asn_org;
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

/* The address as text, formatted when shown; buf has INET6_ADDRSTRLEN. */
static inline const char *
live_source_text(const struct live_source *s, char *buf, size_t size)
{
	if (inet_ntop(s->family,
		s->family == AF_INET ? (const void *)&s->addr4 :
				       (const void *)&s->addr6,
		buf, (socklen_t)size) == NULL)
		strlcpy(buf, "?", size);
	return buf;
}

/* Addresses in order: IPv4 before IPv6, then by their bytes. */
static inline int
live_source_address_compare(const struct live_source *a,
    const struct live_source *b)
{
	if (a->family != b->family)
		return a->family < b->family ? -1 : 1;
	return a->family == AF_INET ?
	    memcmp(&a->addr4, &b->addr4, sizeof(a->addr4)) :
	    memcmp(&a->addr6, &b->addr6, sizeof(a->addr6));
}

struct live_asn {
	uint32_t asn;
	char country[8];
	int multi_country;
	char org[ASN_ORG_LEN];
	uint64_t sources, packets;
	struct obs_bin *activity;
	/*
	 * Its last 24 hours by the hour; in a snapshot NULL, and day holds
	 * the sums: requests, then packets by version.
	 */
	struct day_ring *ring;
	uint64_t day[DAY_RING_LANES];
	uint64_t active5;
	uint64_t cloud_packets; /* from addresses in a cloud provider's range */
	/* Located packets whose registration is known, and is elsewhere. */
	uint64_t registry_known, registry_elsewhere;
	struct version_stats versions;
	struct validation_stats validation;
};

/*
 * Registration beside location for one located country: packets whose
 * registered country is known, and those registered in another; the
 * snapshot adds the busiest other registered countries.
 */
struct registry_located {
	uint64_t known, elsewhere;
	char top[3][3];
	uint64_t top_packets[3];
};

struct obs_country {
	uint64_t sources, requests_mode3;
	struct version_stats versions;
	struct validation_stats validation;
	/*
	 * The last 24 hours, as the 24-hour address count: requests, then
	 * packets by version. Filled when copied (accounting_country_copy).
	 */
	uint64_t day[DAY_RING_LANES];
};

#endif
