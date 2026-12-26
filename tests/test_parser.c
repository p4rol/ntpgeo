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
#include <assert.h>

/*
 * Include the production callback/accounting code. No capture, MMDB file,
 * database, workers, DNS, or internet is used by these fixtures.
 */
#include "../src/coordinator.h"
#include "coordinator_fixture.h"

/* geoip.o is linked, not included: these replace its MaxMind calls (--wrap). */
MMDB_lookup_result_s __wrap_MMDB_lookup_sockaddr(const MMDB_s *,
    const struct sockaddr *, int *);
int __wrap_MMDB_get_value(MMDB_entry_s *, MMDB_entry_data_s *, ...);

static unsigned int lookup_calls, fixture_count;
static int lookup_unknown;

MMDB_lookup_result_s
__wrap_MMDB_lookup_sockaddr(const MMDB_s *database, const struct sockaddr *sa,
    int *error)
{
	MMDB_lookup_result_s result = {0};
	assert(database == &geoip.mmdb);
	assert(sa->sa_family == AF_INET || sa->sa_family == AF_INET6);
	lookup_calls++;
	*error = MMDB_SUCCESS;
	result.found_entry = !lookup_unknown;
	return result;
}

int
__wrap_MMDB_get_value(MMDB_entry_s *entry, MMDB_entry_data_s *data, ...)
{
	(void)entry;
	memset(data, 0, sizeof(*data));
	data->has_data = 1;
	data->type = MMDB_DATA_TYPE_UTF8_STRING;
	data->utf8_string = "US";
	data->data_size = 2;
	return MMDB_SUCCESS;
}

struct fixture {
	u_char bytes[2048];
	struct pcap_pkthdr h;
	size_t ip, udp, ntp;
};

static void
put16(u_char *p, size_t value)
{
	assert(value <= UINT16_MAX);
	p[0] = (u_char)(value >> 8);
	p[1] = (u_char)value;
}

/*
 * variant: IPv4 options / Ethernet QinQ; IPv6 1=hop, 2=routing,
 * 3=destination, 4=AH, 5=fragment, 6=chain of the four supported extensions.
 */
static struct fixture
make_fixture(int dlt, int family, unsigned int version, unsigned int mode,
    unsigned int stratum, size_t payload_len, int variant)
{
	struct fixture f = {0};
	size_t iplen, header, extensions = 0;
	uint16_t proto = family == AF_INET ? 0x0021 : 0x0057;
	assert(payload_len <= 1024);
	capture_state.io.handle = pcap_open_dead(dlt, 512);
	assert(capture_state.io.handle != NULL);
	capture_state.io.dlt = dlt;
	if (dlt == DLT_PPP_ETHER) {
		f.ip = 8;
		f.bytes[0] = 0x11;
		put16(f.bytes + 6, proto);
	} else if (dlt == DLT_PPP) {
		f.ip = 2;
		put16(f.bytes, proto);
	} else if (dlt == DLT_LOOP) {
		uint32_t af = htonl((uint32_t)family);
		f.ip = 4;
		memcpy(f.bytes, &af, 4);
	} else {
		f.ip = variant && family == AF_INET ? 22 : 14;
		put16(f.bytes + 12,
		    f.ip == 22            ? 0x88a8 :
			family == AF_INET ? ETHERTYPE_IP :
					    ETHERTYPE_IPV6);
		if (f.ip == 22) {
			put16(f.bytes + 16, 0x8100);
			put16(f.bytes + 20, ETHERTYPE_IP);
		}
	}
	if (family == AF_INET) {
		struct ip ip = {0};
		header = variant ? 24 : 20;
		ip.ip_v = 4;
		ip.ip_hl = variant ? 6 : 5;
		ip.ip_len = htons((uint16_t)(header + 8 + payload_len));
		ip.ip_p = IPPROTO_UDP;
		ip.ip_src.s_addr = htonl(0xc0000201);
		memcpy(f.bytes + f.ip, &ip, sizeof(ip));
	} else {
		size_t i;
		struct ip6_hdr ip = {0};
		static const uint8_t types[] = {IPPROTO_UDP, IPPROTO_HOPOPTS,
		    IPPROTO_ROUTING, IPPROTO_DSTOPTS, IPPROTO_AH,
		    IPPROTO_FRAGMENT};
		header = 40;
		extensions = variant == 6 ? 32 : variant ? 8 : 0;
		ip.ip6_vfc = 0x60;
		ip.ip6_plen = htons((uint16_t)(extensions + 8 + payload_len));
		ip.ip6_nxt = variant == 6 ? IPPROTO_HOPOPTS : types[variant];
		ip.ip6_src.s6_addr[0] = 0x20;
		ip.ip6_src.s6_addr[1] = 0x01;
		ip.ip6_src.s6_addr[15] = 1;
		memcpy(f.bytes + f.ip, &ip, sizeof(ip));
		for (i = 0; i < extensions; i += 8) {
			f.bytes[f.ip + header + i] = variant == 6 && i < 24 ?
			    types[2 + i / 8] :
			    IPPROTO_UDP;
			/*
			 * AH length=0 describes an eight-byte structural
			 * header.
			 */
		}
	}
	f.udp = f.ip + header + extensions;
	f.ntp = f.udp + 8;
	put16(f.bytes + f.udp, 49152);
	put16(f.bytes + f.udp + 2, 123);
	put16(f.bytes + f.udp + 4, 8 + payload_len);
	if (payload_len)
		f.bytes[f.ntp] = (u_char)(0xc0 | (version << 3) | mode);
	if (payload_len > 1)
		f.bytes[f.ntp + 1] = (u_char)stratum;
	iplen = header + extensions + 8 + payload_len;
	if (dlt == DLT_PPP_ETHER)
		put16(f.bytes + 4, iplen + 2);
	f.h.len = f.h.caplen = (bpf_u_int32)(f.ip + iplen);
	f.h.ts.tv_sec = (bpf_u_int32)time(NULL);
	f.h.ts.tv_usec = (bpf_u_int32)(fixture_count % 1000) * 1000;
	return f;
}

static void
assert_reconciled(void)
{
	int i;
	uint64_t gaps[8];
	accounting_discrepancies(&accounting, gaps);
	for (i = 0; i < 8; i++)
		assert(gaps[i] == 0);
	uint64_t extra[5];
	accounting_phase4_discrepancies(&accounting, extra);
	for (i = 0; i < 5; i++)
		assert(extra[i] == 0);
	assert(
	    accounting.packet_counts.requests <= accounting.packet_counts.data);
	assert(accounting.packet_counts.requests ==
	    accounting.packet_counts.modes[3]);
	assert(accounting.live_observation.rates[0].total ==
	    accounting.packet_counts.requests);
	assert(accounting.live_observation.rates[1].total ==
	    accounting.packets_accounted);
}

static void
outcomes(uint64_t counts[8])
{
	counts[0] = accounting.packet_counts.rejected;
	counts[1] = accounting.packet_counts.ignored;
	counts[2] = accounting.packet_counts.data;
	counts[3] = accounting.packet_counts.control;
	counts[4] = accounting.packet_counts.private_msgs;
	counts[5] = accounting.packet_counts.invalid;
	counts[6] = accounting.packet_counts.truncated;
	counts[7] = accounting.packet_counts.capture_truncated;
}

static void
emit(struct fixture *f, enum packet_outcome expected, int accounting_failure)
{
	int i;
	uint64_t before[8], after[8],
	    seen = accounting.packet_counts.seen,
	    recognized = accounting.packet_counts.recognized;
	uint64_t accounted = accounting.packets_accounted,
		 failed = accounting.packets_accounting_failed;
	uint64_t tracked = accounting.live_tracked_packets,
		 intervals = polls.live_interval_count;
	uint64_t request_count = accounting.packet_counts.requests;
	unsigned int calls = lookup_calls;
	int index = (int)expected + 1;
	outcomes(before);
	packet_cb(NULL, &f->h, f->bytes);
	outcomes(after);
	fixture_count++;
	for (i = 0; i < 8; i++)
		assert(after[i] == before[i] + (i == index));
	assert(accounting.packet_counts.seen == seen + 1);
	assert(accounting.packet_counts.recognized ==
	    recognized +
		(expected >= PACKET_DATA && expected <= PACKET_TRUNCATED));
	assert(accounting.packets_accounted ==
	    accounted + (expected == PACKET_DATA && !accounting_failure));
	assert(accounting.packets_accounting_failed ==
	    failed + (unsigned int)accounting_failure);
	assert(lookup_calls == calls + (expected == PACKET_DATA));
	if (expected != PACKET_DATA) {
		assert(accounting.live_tracked_packets == tracked);
		assert(polls.live_interval_count == intervals);
		assert(accounting.packet_counts.requests == request_count);
	}
	pcap_close(capture_state.io.handle);
	capture_state.io.handle = NULL;
	assert_reconciled();
}

static void
test_headers(void)
{
	size_t d;
	int family;
	unsigned int version;
	unsigned int mode;
	unsigned int stratum;
	int bad;
	struct fixture f;
	uint64_t versions, modes, strata, short_headers;
	const int dlts[] = {DLT_PPP_ETHER, DLT_PPP, DLT_LOOP, DLT_EN10MB};
	for (d = 0; d < sizeof(dlts) / sizeof(dlts[0]); d++)
		for (family = 0; family < 2; family++)
			for (version = 1; version <= 4; version++)
				for (mode = 1; mode <= 7; mode++) {
					size_t len = mode == 6 ? 12 :
					    mode == 7          ? 8 :
								 48;
					f = make_fixture(dlts[d],
					    family ? AF_INET6 : AF_INET,
					    version, mode, mode >= 6 ? 255 : 1,
					    len, 0);
					emit(&f,
					    mode == 6     ? PACKET_CONTROL :
						mode == 7 ? PACKET_PRIVATE :
							    PACKET_DATA,
					    0);
				}
	for (stratum = 0; stratum <= 16; stratum++)
		for (mode = 1; mode <= 5; mode++) {
			f = make_fixture(DLT_EN10MB, AF_INET, 4, mode, stratum,
			    48, 0);
			emit(&f, PACKET_DATA, 0);
		}
	for (version = 0; version <= 7; version++) {
		if (version >= 1 && version <= 4)
			continue;
		f = make_fixture(DLT_EN10MB, AF_INET, version, 3, 1, 48, 0);
		emit(&f, PACKET_INVALID, 0);
	}
	f = make_fixture(DLT_EN10MB, AF_INET, 4, 0, 1, 48, 0);
	emit(&f, PACKET_INVALID, 0);
	f = make_fixture(DLT_EN10MB, AF_INET, 4, 3, 17, 48, 0);
	emit(&f, PACKET_INVALID, 0);
	/*
	 * Overlapping reasons, exactly one invalid outcome and no table
	 * entries.
	 */
	versions = accounting.packet_counts.ntp_version;
	modes = accounting.packet_counts.ntp_mode;
	f = make_fixture(DLT_EN10MB, AF_INET, 0, 0, 255, 48, 0);
	emit(&f, PACKET_INVALID, 0);
	assert(accounting.packet_counts.ntp_version == versions + 1 &&
	    accounting.packet_counts.ntp_mode == modes + 1);
	versions = accounting.packet_counts.ntp_version;
	strata = accounting.packet_counts.ntp_stratum;
	short_headers = accounting.packet_counts.ntp_short;
	f = make_fixture(DLT_EN10MB, AF_INET, 7, 3, 255, 2, 0);
	emit(&f, PACKET_INVALID, 0);
	assert(accounting.packet_counts.ntp_version == versions + 1 &&
	    accounting.packet_counts.ntp_stratum == strata + 1);
	assert(accounting.packet_counts.ntp_short == short_headers + 1);
	for (mode = 1; mode <= 7; mode++) {
		size_t len;
		size_t minimum = mode == 6 ? 12 : mode == 7 ? 8 : 48;
		for (len = 0; len < minimum; len++) {
			f = make_fixture(DLT_EN10MB, AF_INET6, 4, mode, 0, len,
			    0);
			emit(&f, PACKET_INVALID, 0);
		}
	}
	/*
	 * Control counts are bounded by UDP wire payload, not Ethernet padding.
	 */
	f = make_fixture(DLT_EN10MB, AF_INET, 4, 6, 255, 16, 0);
	put16(f.bytes + f.ntp + 10, 4);
	emit(&f, PACKET_CONTROL, 0);
	f = make_fixture(DLT_EN10MB, AF_INET, 4, 6, 255, 12, 0);
	put16(f.bytes + f.ntp + 10, 1);
	f.h.len += 16;
	f.h.caplen += 16;
	emit(&f, PACKET_INVALID, 0);
	f = make_fixture(DLT_EN10MB, AF_INET6, 4, 7, 255, 16, 0);
	put16(f.bytes + f.ntp + 4, 2);
	put16(f.bytes + f.ntp + 6, 4);
	emit(&f, PACKET_PRIVATE, 0);
	for (bad = 0; bad < 3; bad++) {
		f = make_fixture(DLT_EN10MB, AF_INET6, 4, 7, 255, 8, 0);
		put16(f.bytes + f.ntp + 4, 1);
		put16(f.bytes + f.ntp + 6,
		    bad == 0     ? 1 :
			bad == 1 ? 0 :
				   0x1000);
		emit(&f, PACKET_INVALID, 0);
	}
}

static void
test_bounds(void)
{
	size_t d;
	int family;
	unsigned int mode;
	int bad;
	int extension;
	const int dlts[] = {DLT_PPP_ETHER, DLT_PPP, DLT_LOOP, DLT_EN10MB};
	struct fixture f;
	for (d = 0; d < sizeof(dlts) / sizeof(dlts[0]); d++)
		for (family = 0; family < 2; family++) {
			size_t cap;
			int af = family ? AF_INET6 : AF_INET;
			/*
			 * Every capture boundary, including link/IP/UDP/NTP
			 * headers.
			 */
			f = make_fixture(dlts[d], af, 4, 3, 1, 48, 0);
			size_t length = f.h.len, ntp = f.ntp;
			pcap_close(capture_state.io.handle);
			capture_state.io.handle = NULL;
			for (cap = 0; cap <= length; cap++) {
				f = make_fixture(dlts[d], af, 4, 3, 1, 48, 0);
				f.h.caplen = (bpf_u_int32)cap;
				emit(&f,
				    cap < ntp ? PACKET_CAPTURE_TRUNCATED :
					cap < length ? PACKET_TRUNCATED :
						       PACKET_DATA,
				    0);
			}
			/*
			 * Missing wire bytes is an invalid declaration, not
			 * snap truncation.
			 */
			f = make_fixture(dlts[d], af, 4, 3, 1, 48, 0);
			f.h.caplen--;
			f.h.len--;
			emit(&f, PACKET_REJECT, 0);
			f = make_fixture(dlts[d], af, 4, 3, 1, 48, 0);
			put16(f.bytes + f.udp + 4, 7);
			emit(&f, PACKET_INVALID, 0);
			f = make_fixture(dlts[d], af, 4, 3, 1, 48, 0);
			put16(f.bytes + f.udp + 4, 57);
			emit(&f, PACKET_INVALID, 0);
			f = make_fixture(dlts[d], af, 4, 3, 1, 700, 0);
			f.h.caplen = 512;
			emit(&f, PACKET_TRUNCATED, 0);
			/*
			 * Snap-truncated harmless link padding does not reject
			 * a complete UDP.
			 */
			f = make_fixture(dlts[d], af, 4, 3, 1, 48, 0);
			f.h.len += 16;
			emit(&f, PACKET_DATA, 0);
			f = make_fixture(dlts[d], af, 4, 3, 1, 48, 0);
			put16(f.bytes + f.udp + 2, 999);
			emit(&f, PACKET_IGNORED, 0);
		}
	/*
	 * A visible invalid field wins over incomplete capture, once per
	 * packet.
	 */
	f = make_fixture(DLT_EN10MB, AF_INET, 0, 3, 17, 48, 0);
	f.h.caplen = (bpf_u_int32)(f.ntp + 2);
	emit(&f, PACKET_INVALID, 0);
	f = make_fixture(DLT_EN10MB, AF_INET, 4, 7, 0, 7, 0);
	f.h.caplen = (bpf_u_int32)f.ntp;
	/* all supported wire headers require at least 8 */
	emit(&f, PACKET_INVALID, 0);
	for (mode = 6; mode <= 7; mode++) {
		f = make_fixture(DLT_EN10MB, AF_INET, 4, mode, 255, 64, 0);
		f.h.caplen = (bpf_u_int32)(f.ntp + (mode == 6 ? 12 : 8));
		emit(&f, PACKET_TRUNCATED, 0);
	}
	f = make_fixture(DLT_EN10MB, AF_INET, 4, 3, 1, 48, 1);
	emit(&f, PACKET_DATA, 0); /* IPv4 options and stacked VLANs */
	for (bad = 0; bad < 3; bad++) {
		f = make_fixture(DLT_EN10MB, AF_INET, 4, 3, 1, 48, 0);
		if (bad == 0)
			f.bytes[f.ip] = 0x65;
		else if (bad == 1)
			f.bytes[f.ip] = 0x44;
		else
			put16(f.bytes + f.ip + 2, 19);
		emit(&f, PACKET_REJECT, 0);
	}
	for (bad = 0; bad < 3; bad++) {
		f = make_fixture(DLT_EN10MB, AF_INET6, 4, 3, 1, 48, 0);
		if (bad == 0)
			f.bytes[f.ip] = 0x40;
		else
			put16(f.bytes + f.ip + 4, bad == 1 ? 0 : 57);
		emit(&f, PACKET_REJECT, 0);
	}
	for (extension = 1; extension <= 6; extension++) {
		f = make_fixture(DLT_EN10MB, AF_INET6, 4, 3, 1, 48, extension);
		emit(&f, extension == 5 ? PACKET_IGNORED : PACKET_DATA, 0);
	}
	f = make_fixture(DLT_EN10MB, AF_INET6, 4, 3, 1, 48, 1);
	f.bytes[f.ip + 41] = 255;
	emit(&f, PACKET_REJECT, 0);
	f = make_fixture(DLT_EN10MB, AF_INET6, 4, 3, 1, 48, 1);
	f.h.caplen = (bpf_u_int32)(f.ip + 44);
	emit(&f, PACKET_CAPTURE_TRUNCATED, 0);
	f = make_fixture(DLT_EN10MB, AF_INET, 4, 3, 1, 48, 0);
	put16(f.bytes + f.ip + 6, IP_MF);
	emit(&f, PACKET_IGNORED, 0);
	f = make_fixture(DLT_EN10MB, AF_INET, 4, 3, 1, 48, 0);
	f.bytes[f.ip + 9] = IPPROTO_TCP;
	emit(&f, PACKET_IGNORED, 0);
	f = make_fixture(DLT_EN10MB, AF_INET6, 4, 3, 1, 48, 0);
	f.bytes[f.ip + 6] = IPPROTO_TCP;
	emit(&f, PACKET_IGNORED, 0);
	f = make_fixture(DLT_EN10MB, AF_INET, 4, 3, 1, 48, 0);
	f.h.caplen = f.h.len + 1;
	emit(&f, PACKET_REJECT, 0);
	f = make_fixture(DLT_RAW, AF_INET, 4, 3, 1, 48, 0);
	/* unsupported DLT remains an explicit rejection */
	emit(&f, PACKET_REJECT, 0);
}

static void
test_accounting(void)
{
	uint64_t after;
	int i;
	struct fixture f;
	struct mem_country saved[NCOUNTRY];
	uint16_t saved_live_index[UINT16_MAX + 1];
	uint64_t total;
	/*
	 * Unknown country is successful accounting in ??, not a parser failure.
	 */
	lookup_unknown = 1;
	f = make_fixture(DLT_EN10MB, AF_INET, 4, 3, 1, 48, 0);
	emit(&f, PACKET_DATA, 0);
	assert(accounting.live_unknown == 1);
	lookup_unknown = 0;
	/* Force the real country-slot failure, without opening SQLite. */
	memcpy(saved, accounting.mem, sizeof(saved));
	memset(accounting.mem_country_index, 0,
	    sizeof(accounting.mem_country_index));
	for (i = 0; i < NCOUNTRY; i++)
		accounting.mem[i].total = 1;
	f = make_fixture(DLT_EN10MB, AF_INET, 4, 3, 1, 48, 0);
	total = accounting.packet_counts.requests;
	emit(&f, PACKET_DATA, 1);
	/* request admission is not accounting */
	assert(accounting.packet_counts.requests == total + 1);
	memcpy(accounting.mem, saved, sizeof(saved));
	for (i = 0; i < NCOUNTRY; i++)
		if (accounting.mem[i].total)
			accounting.mem_country_index[accounting_country_key(
			    accounting.mem[i].code)] = (uint16_t)(i + 1);
	/*
	 * Saturate the live slots with the same total; a live-slot failure must
	 * not leave the persistent minute counters partially incremented.
	 */
	memcpy(saved, accounting.live_mem, sizeof(saved));
	memcpy(saved_live_index, accounting.live_country_index,
	    sizeof(saved_live_index));
	memset(accounting.live_country_index, 0,
	    sizeof(accounting.live_country_index));
	assert(accounting.packets_accounted >= NCOUNTRY);
	for (i = 0; i < NCOUNTRY; i++)
		accounting.live_mem[i].total = 1;
	accounting.live_mem[0].total += accounting.packets_accounted - NCOUNTRY;
	total = 0;
	for (i = 0; i < NCOUNTRY; i++)
		total += accounting.mem[i].total;
	f = make_fixture(DLT_EN10MB, AF_INET, 4, 3, 1, 48, 0);
	emit(&f, PACKET_DATA, 1);
	after = 0;
	for (i = 0; i < NCOUNTRY; i++)
		after += accounting.mem[i].total;
	assert(after == total);
	memcpy(accounting.live_mem, saved, sizeof(saved));
	memcpy(accounting.live_country_index, saved_live_index,
	    sizeof(saved_live_index));
	/*
	 * Prove discrepancies detect corruption, instead of always reporting
	 * zero.
	 */
	uint64_t gaps[8];
	accounting.packet_counts.seen++;
	accounting.packets_accounted++;
	accounting_discrepancies(&accounting, gaps);
	assert(gaps[0] == 1 && gaps[2] == 1 && gaps[3] == 1 && gaps[4] == 1 &&
	    gaps[5] == 1);
	accounting.packet_counts.seen--;
	accounting.packets_accounted--;
	assert_reconciled();
}

int
main(void)
{
	int i;
	static const char *const expected[] = {"reserved", "symmetric-active",
	    "symmetric-passive", "client", "server", "broadcast", "control",
	    "private"};
	strlcpy(options.asn_mode, "off", sizeof(options.asn_mode));
	accounting.mem_minute = now_minute();
	for (i = 0; i < 8; i++)
		assert(strcmp(ui_protocol_mode_label(i), expected[i]) == 0);
	assert(strcmp(ui_protocol_stratum_label(0), "unspecified/KoD") == 0);
	assert(strcmp(ui_protocol_stratum_label(1), "primary") == 0);
	assert(strcmp(ui_protocol_stratum_label(2), "secondary") == 0);
	assert(strcmp(ui_protocol_stratum_label(16), "unsynchronised") == 0);
	assert(accounting_counter_gap(7, 10) == 3 &&
	    accounting_counter_gap(10, 7) == 3);
	capture_start_ns = monotonic_ns() - 2000000000ULL;
	assert(capture_uptime() >= 2.0 && capture_uptime() < 3.0);
	test_headers();
	test_bounds();
	test_accounting();
	printf("ntpgeo parser/accounting tests passed: %u callback fixtures; "
	       "seen=%llu reject=%llu ignored=%llu pre-truncated=%llu "
	       "UDP123=%llu data=%llu control=%llu private=%llu invalid=%llu "
	       "truncated=%llu accounted=%llu failed=%llu requests(m3)=%llu; "
	       "sizeof(live_source)=%llu\n",
	    fixture_count, (unsigned long long)accounting.packet_counts.seen,
	    (unsigned long long)accounting.packet_counts.rejected,
	    (unsigned long long)accounting.packet_counts.ignored,
	    (unsigned long long)accounting.packet_counts.capture_truncated,
	    (unsigned long long)accounting.packet_counts.recognized,
	    (unsigned long long)accounting.packet_counts.data,
	    (unsigned long long)accounting.packet_counts.control,
	    (unsigned long long)accounting.packet_counts.private_msgs,
	    (unsigned long long)accounting.packet_counts.invalid,
	    (unsigned long long)accounting.packet_counts.truncated,
	    (unsigned long long)accounting.packets_accounted,
	    (unsigned long long)accounting.packets_accounting_failed,
	    (unsigned long long)accounting.packet_counts.requests,
	    (unsigned long long)sizeof(struct live_source));
	live_source_dispose();
	return 0;
}
