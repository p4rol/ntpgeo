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
#include "packet_counters.h"

void
packet_counters_begin(struct packet_counters *c, int short_capture)
{
	c->seen++;
	if (short_capture)
		c->capture_short++;
}

void
packet_counters_parse(struct packet_counters *c, const struct packet_parse *r)
{
	unsigned int reasons = r->reasons;
	c->link += (reasons & PACKET_REASON_LINK) != 0;
	c->dlt += (reasons & PACKET_REASON_DLT) != 0;
	c->ipv4_header += (reasons & PACKET_REASON_IPV4_HEADER) != 0;
	c->ipv4_length += (reasons & PACKET_REASON_IPV4_LENGTH) != 0;
	c->ipv4_protocol += (reasons & PACKET_REASON_IPV4_PROTOCOL) != 0;
	c->ipv4_udp += (reasons & PACKET_REASON_IPV4_UDP) != 0;
	c->ipv6_header += (reasons & PACKET_REASON_IPV6_HEADER) != 0;
	c->ipv6_extension += (reasons & PACKET_REASON_IPV6_EXTENSION) != 0;
	c->ipv6_fragment += (reasons & PACKET_REASON_IPV6_FRAGMENT) != 0;
	c->ipv6_udp += (reasons & PACKET_REASON_IPV6_UDP) != 0;
	c->ntp_short += (reasons & PACKET_REASON_NTP_SHORT) != 0;
	c->ntp_version += (reasons & PACKET_REASON_NTP_VERSION) != 0;
	c->ntp_mode += (reasons & PACKET_REASON_NTP_MODE) != 0;
	c->ntp_stratum += (reasons & PACKET_REASON_NTP_STRATUM) != 0;
	c->ntp_format += (reasons & PACKET_REASON_NTP_FORMAT) != 0;
	if (!r->recognized)
		return;
	c->recognized++;
	if (r->outcome == PACKET_DATA || r->outcome == PACKET_CONTROL ||
	    r->outcome == PACKET_PRIVATE) {
		/*
		 * Range-checked by packet_parse and again by capture_channel.
		 */
		c->versions[r->version]++;
		c->modes[r->mode]++;
	}
	if (r->outcome == PACKET_DATA) {
		c->strata[r->stratum]++;
		if (r->mode == 3)
			c->requests++;
	}
}

void
packet_counters_outcome(struct packet_counters *c, enum packet_outcome outcome)
{
	switch (outcome) {
	case PACKET_REJECT:
		c->rejected++;
		break;
	case PACKET_IGNORED:
		c->ignored++;
		break;
	case PACKET_CAPTURE_TRUNCATED:
		c->capture_truncated++;
		break;
	case PACKET_INVALID:
		c->invalid++;
		break;
	case PACKET_TRUNCATED:
		c->truncated++;
		break;
	case PACKET_DATA:
		c->data++;
		break;
	case PACKET_CONTROL:
		c->control++;
		break;
	case PACKET_PRIVATE:
		c->private_msgs++;
		break;
	}
}

static uint64_t
distance(uint64_t a, uint64_t b)
{
	return a > b ? a - b : b - a;
}

uint64_t
packet_counters_gap(const struct packet_counters *c)
{
	int i;
	uint64_t versions = 0, modes = 0, strata = 0,
		 headers = c->data + c->control + c->private_msgs;
	for (i = 1; i < 5; i++)
		versions += c->versions[i];
	for (i = 1; i < 8; i++)
		modes += c->modes[i];
	for (i = 0; i < 17; i++)
		strata += c->strata[i];
	return distance(c->seen,
		   c->rejected + c->capture_truncated + c->ignored +
		       c->recognized) +
	    distance(c->recognized, headers + c->invalid + c->truncated) +
	    distance(headers, versions) + distance(headers, modes) +
	    distance(c->data, strata) +
	    (c->requests > c->data ? c->requests - c->data : 0) +
	    distance(c->requests, c->modes[3]);
}
