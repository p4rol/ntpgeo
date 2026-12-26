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
#ifndef NTPGEO_PACKET_PARSE_H
#define NTPGEO_PACKET_PARSE_H

#include <sys/types.h>
#include <sys/socket.h>

#include <netinet/in.h>

#include <stddef.h>
#include <stdint.h>

/* Exactly one outcome per captured packet. */
enum packet_outcome {
	PACKET_REJECT = -1,
	PACKET_IGNORED,
	PACKET_DATA,
	PACKET_CONTROL,
	PACKET_PRIVATE,
	PACKET_INVALID,
	PACKET_TRUNCATED,
	PACKET_CAPTURE_TRUNCATED
};

/* Reason bits: several may be set for one packet; outcomes never overlap. */
enum packet_reason {
	PACKET_REASON_LINK = 1U << 0,
	PACKET_REASON_DLT = 1U << 1,
	PACKET_REASON_IPV4_HEADER = 1U << 2,
	PACKET_REASON_IPV4_LENGTH = 1U << 3,
	PACKET_REASON_IPV4_PROTOCOL = 1U << 4,
	PACKET_REASON_IPV4_UDP = 1U << 5,
	PACKET_REASON_IPV6_HEADER = 1U << 6,
	PACKET_REASON_IPV6_EXTENSION = 1U << 7,
	PACKET_REASON_IPV6_FRAGMENT = 1U << 8,
	PACKET_REASON_IPV6_UDP = 1U << 9,
	PACKET_REASON_NTP_SHORT = 1U << 10,
	PACKET_REASON_NTP_VERSION = 1U << 11,
	PACKET_REASON_NTP_MODE = 1U << 12,
	PACKET_REASON_NTP_STRATUM = 1U << 13,
	PACKET_REASON_NTP_FORMAT = 1U << 14
};

struct packet_parse {
	enum packet_outcome outcome;
	unsigned int reasons;
	/*
	 * Set once a UDP datagram to port 123 is recognized; source is then
	 * valid.
	 */
	int recognized;
	union {
		struct sockaddr sa;
		struct sockaddr_in sin;
		struct sockaddr_in6 sin6;
	} source;
	/* Header fields, meaningful for DATA, CONTROL, and PRIVATE outcomes. */
	unsigned int version, mode, stratum;
};

/*
 * Pure structural decoding: no globals, locks, lookups, or counters.
 * Structural admission only: no checksum, authentication, extension, or
 * opcode semantics are verified.
 */
enum packet_outcome packet_parse(int dlt, const unsigned char *bytes,
    size_t caplen, size_t wirelen, struct packet_parse *result);
enum packet_outcome packet_parse_ntp(const unsigned char *payload,
    size_t caplen, size_t wirelen, struct packet_parse *result);

#endif
