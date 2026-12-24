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
#include <sys/types.h>

#include <net/bpf.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/udp.h>
#include <arpa/inet.h>

#include <string.h>

#include "packet_parse.h"

#define PACKET_ETHERTYPE_IPV4 0x0800
#define PACKET_ETHERTYPE_IPV6 0x86dd
#define PACKET_NTP_VERSION_MAX 5
#define PACKET_NTP_MODE_MAX 8

/*
 * Invalid visible fields take precedence over capture truncation; reason
 * bits may overlap, outcomes never do.
 */
enum packet_outcome
packet_parse_ntp(const unsigned char *payload, size_t caplen, size_t wirelen,
    struct packet_parse *r)
{
	unsigned int version, mode;
	size_t minimum;
	int invalid = 0;

	if (wirelen == 0 || (wirelen < 8 && caplen == 0)) {
		r->reasons |= PACKET_REASON_NTP_SHORT;
		return PACKET_INVALID;
	}
	if (caplen == 0)
		return PACKET_TRUNCATED;
	version = (payload[0] >> 3) & 7;
	mode = payload[0] & 7;
	r->version = version;
	r->mode = mode;
	minimum = mode == 6 ? 12 : mode == 7 ? 8 : 48;
	if (version == 0 || version >= PACKET_NTP_VERSION_MAX) {
		r->reasons |= PACKET_REASON_NTP_VERSION;
		invalid = 1;
	}
	if (mode == 0 || mode >= PACKET_NTP_MODE_MAX) {
		r->reasons |= PACKET_REASON_NTP_MODE;
		invalid = 1;
	}
	if (mode >= 1 && mode <= 5 && caplen >= 2 && payload[1] > 16) {
		r->reasons |= PACKET_REASON_NTP_STRATUM;
		invalid = 1;
	}
	if (wirelen < minimum) {
		r->reasons |= PACKET_REASON_NTP_SHORT;
		invalid = 1;
	}
	if (mode == 6 && caplen >= 12) {
		size_t count = ((size_t)payload[10] << 8) | payload[11];
		if (count > wirelen - 12) {
			r->reasons |= PACKET_REASON_NTP_FORMAT;
			invalid = 1;
		}
	} else if (mode == 7 && caplen >= 8) {
		/*
		 * ntpd private format: 12-bit item count and size, not stratum.
		 * Implementation/opcode and response/auth flags are not
		 * requests.
		 */
		size_t items = ((size_t)(payload[4] & 15) << 8) | payload[5];
		size_t size = ((size_t)(payload[6] & 15) << 8) | payload[7];
		if ((payload[6] & 0xf0) != 0 || (items != 0 && size == 0) ||
		    items * size > wirelen - 8) {
			r->reasons |= PACKET_REASON_NTP_FORMAT;
			invalid = 1;
		}
	}
	if (invalid)
		return PACKET_INVALID;
	if (caplen < wirelen)
		return PACKET_TRUNCATED;
	if (mode == 6)
		return PACKET_CONTROL;
	if (mode == 7)
		return PACKET_PRIVATE;
	r->stratum = payload[1];
	return PACKET_DATA;
}

/*
 * UDP payload: len is captured bytes after the UDP header, udplen the
 * declared datagram length including it.
 */
static enum packet_outcome
parse_udp_ntp(const unsigned char *udp, size_t len, size_t udplen,
    struct packet_parse *r)
{
	len -= sizeof(struct udphdr);
	udplen -= sizeof(struct udphdr);
	return packet_parse_ntp(udp + sizeof(struct udphdr),
	    len < udplen ? len : udplen, udplen, r);
}

static enum packet_outcome
parse_ipv4(const unsigned char *p, size_t len, size_t wirelen,
    struct packet_parse *r)
{
	struct ip iphdr;
	size_t ihl, iplen, udplen;
	uint16_t dport, udp_len, frag;

	if (wirelen < sizeof(struct ip)) {
		r->reasons |= PACKET_REASON_IPV4_HEADER;
		return PACKET_REJECT;
	}
	if (len < sizeof(struct ip))
		return PACKET_CAPTURE_TRUNCATED;
	memcpy(&iphdr, p, sizeof(iphdr));
	if (iphdr.ip_v != 4) {
		r->reasons |= PACKET_REASON_IPV4_HEADER;
		return PACKET_REJECT;
	}
	ihl = (size_t)iphdr.ip_hl * 4;
	iplen = (size_t)ntohs(iphdr.ip_len);
	frag = ntohs(iphdr.ip_off);
	if (ihl < sizeof(struct ip) || iplen < ihl || iplen > wirelen) {
		r->reasons |= PACKET_REASON_IPV4_LENGTH;
		return PACKET_REJECT;
	}
	if (iphdr.ip_p != IPPROTO_UDP) {
		r->reasons |= PACKET_REASON_IPV4_PROTOCOL;
		return PACKET_IGNORED;
	}
	if ((frag & (IP_OFFMASK | IP_MF)) != 0)
		return PACKET_IGNORED;
	if (iplen - ihl < sizeof(struct udphdr)) {
		r->reasons |= PACKET_REASON_IPV4_UDP;
		return PACKET_REJECT;
	}
	if (len < ihl + sizeof(struct udphdr))
		return PACKET_CAPTURE_TRUNCATED;
	memcpy(&dport, p + ihl + 2, sizeof(dport));
	memcpy(&udp_len, p + ihl + 4, sizeof(udp_len));
	udplen = (size_t)ntohs(udp_len);
	if (ntohs(dport) != 123)
		return PACKET_IGNORED;
	r->recognized = 1;
	r->source.sin.sin_family = AF_INET;
	memcpy(&r->source.sin.sin_addr, &iphdr.ip_src,
	    sizeof(r->source.sin.sin_addr));
	if (udplen < sizeof(struct udphdr) || udplen > iplen - ihl) {
		r->reasons |= PACKET_REASON_IPV4_UDP;
		return PACKET_INVALID;
	}
	return parse_udp_ntp(p + ihl, len - ihl, udplen, r);
}

/*
 * Walk common extension headers to the next protocol and its offset.
 * Fragments cannot carry a first UDP header for us and are ignored. -1
 * with the outcome set when the packet ends here.
 */
static int
ipv6_extensions(const unsigned char *p, size_t len, size_t wirelen,
    uint8_t *nextp, size_t *offp, struct packet_parse *r,
    enum packet_outcome *outcome)
{
	uint8_t next = *nextp;
	size_t off = *offp;

	while (next == IPPROTO_HOPOPTS || next == IPPROTO_ROUTING ||
	    next == IPPROTO_DSTOPTS || next == IPPROTO_AH) {
		size_t hlen;
		if (off > wirelen || wirelen - off < 2) {
			r->reasons |= PACKET_REASON_IPV6_EXTENSION;
			*outcome = PACKET_REJECT;
			return -1;
		}
		if (off > len || len - off < 2) {
			*outcome = PACKET_CAPTURE_TRUNCATED;
			return -1;
		}
		if (next == IPPROTO_AH)
			hlen = ((size_t)p[off + 1] + 2) * 4;
		else
			hlen = ((size_t)p[off + 1] + 1) * 8;
		if (hlen < 8 || hlen > wirelen - off) {
			r->reasons |= PACKET_REASON_IPV6_EXTENSION;
			*outcome = PACKET_REJECT;
			return -1;
		}
		if (hlen > len - off) {
			*outcome = PACKET_CAPTURE_TRUNCATED;
			return -1;
		}
		next = p[off];
		off += hlen;
	}
	if (next == IPPROTO_FRAGMENT) {
		if (off > wirelen || wirelen - off < 8) {
			r->reasons |= PACKET_REASON_IPV6_FRAGMENT;
			*outcome = PACKET_REJECT;
		} else if (off > len || len - off < 8)
			*outcome = PACKET_CAPTURE_TRUNCATED;
		else
			*outcome = PACKET_IGNORED;
		return -1;
	}
	*nextp = next;
	*offp = off;
	return 0;
}

static enum packet_outcome
parse_ipv6(const unsigned char *p, size_t len, size_t wirelen,
    struct packet_parse *r)
{
	struct ip6_hdr ip6;
	uint8_t next;
	size_t off = sizeof(struct ip6_hdr), payload_len, udplen;
	uint16_t dport, udp_len;
	enum packet_outcome outcome;

	if (wirelen < sizeof(ip6)) {
		r->reasons |= PACKET_REASON_IPV6_HEADER;
		return PACKET_REJECT;
	}
	if (len < sizeof(ip6))
		return PACKET_CAPTURE_TRUNCATED;
	memcpy(&ip6, p, sizeof(ip6));
	if ((ip6.ip6_vfc >> 4) != 6) {
		r->reasons |= PACKET_REASON_IPV6_HEADER;
		return PACKET_REJECT;
	}
	payload_len = (size_t)ntohs(ip6.ip6_plen);
	if (payload_len > wirelen - sizeof(ip6) || payload_len == 0) {
		r->reasons |= PACKET_REASON_IPV6_HEADER;
		return PACKET_REJECT;
	}
	wirelen = sizeof(ip6) + payload_len;
	next = ip6.ip6_nxt;
	if (ipv6_extensions(p, len, wirelen, &next, &off, r, &outcome) == -1)
		return outcome;
	if (next != IPPROTO_UDP)
		return PACKET_IGNORED;
	if (off > wirelen || wirelen - off < sizeof(struct udphdr)) {
		r->reasons |= PACKET_REASON_IPV6_UDP;
		return PACKET_REJECT;
	}
	if (off > len || len - off < sizeof(struct udphdr))
		return PACKET_CAPTURE_TRUNCATED;
	memcpy(&dport, p + off + 2, sizeof(dport));
	memcpy(&udp_len, p + off + 4, sizeof(udp_len));
	udplen = (size_t)ntohs(udp_len);
	if (ntohs(dport) != 123)
		return PACKET_IGNORED;
	r->recognized = 1;
	r->source.sin6.sin6_family = AF_INET6;
	memcpy(&r->source.sin6.sin6_addr, &ip6.ip6_src,
	    sizeof(r->source.sin6.sin6_addr));
	if (udplen < sizeof(struct udphdr) ||
	    udplen > payload_len - (off - sizeof(ip6))) {
		r->reasons |= PACKET_REASON_IPV6_UDP;
		return PACKET_INVALID;
	}
	return parse_udp_ntp(p + off, len - off, udplen, r);
}

static enum packet_outcome
parse_network(uint32_t family, const unsigned char *p, size_t len,
    size_t wirelen, struct packet_parse *r)
{
	if (family == AF_INET)
		return parse_ipv4(p, len, wirelen, r);
	if (family == AF_INET6)
		return parse_ipv6(p, len, wirelen, r);
	return PACKET_IGNORED;
}

/*
 * OpenBSD pppoe0/PPP_ETHER capture observed on OpenBSD 7.9:
 *   0..1  PPPoE version/type + code
 *   2..3  session ID
 *   4..5  PPPoE payload length
 *   6..7  PPP protocol (0x0021 IPv4 / 0x0057 IPv6)
 *   8..   network packet
 */
static enum packet_outcome
link_pppoe(const unsigned char *p, size_t caplen, size_t wirelen,
    struct packet_parse *r)
{
	size_t off, payload;
	uint16_t proto;

	if (wirelen < 8) {
		r->reasons |= PACKET_REASON_LINK;
		return PACKET_REJECT;
	}
	if (caplen < 8)
		return PACKET_CAPTURE_TRUNCATED;
	payload = ((size_t)p[4] << 8) | p[5];
	if (payload < 2 || payload > wirelen - 6) {
		r->reasons |= PACKET_REASON_LINK;
		return PACKET_REJECT;
	}
	proto = (uint16_t)(((uint16_t)p[6] << 8) | p[7]);
	off = 8;
	payload -= 2;
	return parse_network(proto == 0x0021 ? AF_INET :
		proto == 0x0057              ? AF_INET6 :
					       0,
	    p + off, caplen - off < payload ? caplen - off : payload, payload,
	    r);
}

static enum packet_outcome
link_ppp(const unsigned char *p, size_t caplen, size_t wirelen,
    struct packet_parse *r)
{
	size_t off;
	uint16_t proto;

	if (wirelen < 2) {
		r->reasons |= PACKET_REASON_LINK;
		return PACKET_REJECT;
	}
	if (caplen < 2)
		return PACKET_CAPTURE_TRUNCATED;
	proto = (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
	off = 2;
	return parse_network(proto == 0x0021 ? AF_INET :
		proto == 0x0057              ? AF_INET6 :
					       0,
	    p + off, caplen - off, wirelen - off, r);
}

static enum packet_outcome
link_loop(const unsigned char *p, size_t caplen, size_t wirelen,
    struct packet_parse *r)
{
	size_t off;
	uint32_t af;

	if (wirelen < 4) {
		r->reasons |= PACKET_REASON_LINK;
		return PACKET_REJECT;
	}
	if (caplen < 4)
		return PACKET_CAPTURE_TRUNCATED;
	memcpy(&af, p, sizeof(af));
	af = ntohl(af);
	off = 4;
	return parse_network(af == AF_INET || af == AF_INET6 ? af : 0,
	    p + off, caplen - off, wirelen - off, r);
}

/* Ethernet, after one or more VLAN/QinQ headers. */
static enum packet_outcome
link_ethernet(const unsigned char *p, size_t caplen, size_t wirelen,
    struct packet_parse *r)
{
	size_t off;
	uint16_t proto;

	if (wirelen < 14) {
		r->reasons |= PACKET_REASON_LINK;
		return PACKET_REJECT;
	}
	if (caplen < 14)
		return PACKET_CAPTURE_TRUNCATED;
	proto = (uint16_t)(((uint16_t)p[12] << 8) | p[13]);
	off = 14;
	while (proto == 0x8100 || proto == 0x88a8 || proto == 0x9100) {
		if (wirelen < off + 4) {
			r->reasons |= PACKET_REASON_LINK;
			return PACKET_REJECT;
		}
		if (caplen < off + 4)
			return PACKET_CAPTURE_TRUNCATED;
		proto = (uint16_t)(((uint16_t)p[off + 2] << 8) | p[off + 3]);
		off += 4;
	}
	return parse_network(proto == PACKET_ETHERTYPE_IPV4 ? AF_INET :
		proto == PACKET_ETHERTYPE_IPV6              ? AF_INET6 :
							      0,
	    p + off, caplen - off, wirelen - off, r);
}

static enum packet_outcome
parse_link(int dlt, const unsigned char *p, size_t caplen, size_t wirelen,
    struct packet_parse *r)
{
	if (caplen > wirelen) {
		r->reasons |= PACKET_REASON_LINK;
		return PACKET_REJECT;
	}
	if (dlt == DLT_PPP_ETHER)
		return link_pppoe(p, caplen, wirelen, r);
	if (dlt == DLT_PPP)
		return link_ppp(p, caplen, wirelen, r);
	if (dlt == DLT_LOOP)
		return link_loop(p, caplen, wirelen, r);
	if (dlt == DLT_EN10MB)
		return link_ethernet(p, caplen, wirelen, r);
	r->reasons |= PACKET_REASON_DLT;
	return PACKET_REJECT;
}

enum packet_outcome
packet_parse(int dlt, const unsigned char *bytes, size_t caplen, size_t wirelen,
    struct packet_parse *result)
{
	memset(result, 0, sizeof(*result));
	if (bytes == NULL) {
		result->reasons = PACKET_REASON_LINK;
		return result->outcome = PACKET_REJECT;
	}
	return result->outcome =
		   parse_link(dlt, bytes, caplen, wirelen, result);
}
