#ifndef NTPGEO_PACKET_COUNTERS_H
#define NTPGEO_PACKET_COUNTERS_H

#include <stdint.h>

#include "packet_parse.h"

/* Per-capture packet counters. Every packet seen receives exactly one
 * outcome; reason counters may overlap. The update functions are pure, so
 * the accounting identities can be tested without the coordinator. */
struct packet_counters {
	/* Outcomes. */
	uint64_t seen, rejected, ignored, capture_truncated;
	uint64_t recognized;            /* reached UDP port 123 */
	uint64_t data, control, private_msgs, invalid, truncated;
	uint64_t requests;              /* mode 3 data packets */
	uint64_t capture_short;         /* snapshot shorter than the wire length */
	/* Reasons. */
	uint64_t link, dlt, ipv4_header, ipv4_length, ipv4_protocol, ipv4_udp;
	uint64_t ipv6_header, ipv6_extension, ipv6_fragment, ipv6_udp;
	uint64_t ntp_short, ntp_version, ntp_mode, ntp_stratum, ntp_format;
	/* Valid headers by version and mode; data packets by stratum. */
	uint64_t versions[5], modes[8], strata[17];
};

void packet_counters_begin(struct packet_counters *, int short_capture);
/* Reasons, recognition and header tables for one validated parse result. */
void packet_counters_parse(struct packet_counters *, const struct packet_parse *);
void packet_counters_outcome(struct packet_counters *, enum packet_outcome);
/* 0 when every accounting identity between the counters holds. */
uint64_t packet_counters_gap(const struct packet_counters *);

#endif
