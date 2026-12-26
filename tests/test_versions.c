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
 * Real parser/accounting/attribution/snapshot/UI paths. Explicit local country
 * and clock stubs, synthetic ASN ranges, dead pcap: no internet/live
 * capture/DB.
 */
#include "../src/coordinator.h"
#include "coordinator_fixture.h"

/* geoip.o is linked, not included: these replace its MaxMind calls (--wrap). */
MMDB_lookup_result_s __wrap_MMDB_lookup_sockaddr(const MMDB_s *,
    const struct sockaddr *, int *);
int __wrap_MMDB_get_value(MMDB_entry_s *, MMDB_entry_data_s *, ...);
#include "ui_application_fixture.h"

static unsigned int lookup_calls, callbacks;
static uint64_t mono_ns = 1000000000000ULL;
static double realtime_seconds;
static const char *geo_country;

int
versions_test_clock(clockid_t clock, struct timespec *ts)
{
	double value = clock == CLOCK_REALTIME ? realtime_seconds :
						 (double)mono_ns / 1000000000.0;
	ts->tv_sec = (time_t)value;
	ts->tv_nsec = 0;
	return 0;
}

MMDB_lookup_result_s
__wrap_MMDB_lookup_sockaddr(const MMDB_s *database, const struct sockaddr *sa,
    int *error)
{
	MMDB_lookup_result_s result = {0};
	assert(database == &geoip.mmdb);
	lookup_calls++;
	*error = MMDB_SUCCESS;
	geo_country = NULL;
	if (sa->sa_family == AF_INET) {
		uint32_t address =
		    ntohl(((const struct sockaddr_in *)sa)->sin_addr.s_addr);
		if ((address >> 16) == 0xc000)
			geo_country = address & 0x8000 ? "GB" : "US";
		else if ((address >> 16) == 0xc612)
			geo_country = "JP";
		else if ((address >> 16) == 0xc613)
			geo_country = "AU";
	} else if (sa->sa_family == AF_INET6)
		geo_country = "CA";
	else
		assert(0);
	result.found_entry = geo_country != NULL;
	return result;
}

int
__wrap_MMDB_get_value(MMDB_entry_s *entry, MMDB_entry_data_s *data, ...)
{
	(void)entry;
	assert(geo_country != NULL);
	memset(data, 0, sizeof(*data));
	data->has_data = 1;
	data->type = MMDB_DATA_TYPE_UTF8_STRING;
	data->utf8_string = geo_country;
	data->data_size = 2;
	return MMDB_SUCCESS;
}

struct fixture {
	u_char bytes[256];
	struct pcap_pkthdr h;
	struct sockaddr_storage source;
	size_t ip, udp, ntp;
};

static void
put16(u_char *p, size_t value)
{
	p[0] = (u_char)(value >> 8);
	p[1] = (u_char)value;
}

static struct fixture
make_fixture(int family, uint32_t id, unsigned int version, unsigned int mode,
    unsigned int stratum, size_t payload)
{
	struct fixture f = {0};
	f.ip = 14;
	if (family == AF_INET) {
		struct ip ip = {0};
		struct sockaddr_in *source = (struct sockaddr_in *)&f.source;
		source->sin_family = AF_INET;
		source->sin_addr.s_addr =
		    htonl(id < 65536 ? 0xc0000000U + id : id);
		ip.ip_v = 4;
		ip.ip_hl = 5;
		ip.ip_len = htons((uint16_t)(28 + payload));
		ip.ip_p = IPPROTO_UDP;
		ip.ip_src = source->sin_addr;
		memcpy(f.bytes + f.ip, &ip, sizeof(ip));
		put16(f.bytes + 12, ETHERTYPE_IP);
		f.udp = 34;
	} else {
		uint32_t last;
		struct ip6_hdr ip6 = {0};
		struct sockaddr_in6 *source = (struct sockaddr_in6 *)&f.source;
		source->sin6_family = AF_INET6;
		source->sin6_addr.s6_addr[0] = 0x20;
		source->sin6_addr.s6_addr[1] = 1;
		last = htonl(id);
		memcpy(source->sin6_addr.s6_addr + 12, &last, 4);
		ip6.ip6_vfc = 0x60;
		ip6.ip6_plen = htons((uint16_t)(8 + payload));
		ip6.ip6_nxt = IPPROTO_UDP;
		ip6.ip6_src = source->sin6_addr;
		memcpy(f.bytes + f.ip, &ip6, sizeof(ip6));
		put16(f.bytes + 12, ETHERTYPE_IPV6);
		f.udp = 54;
	}
	f.ntp = f.udp + 8;
	put16(f.bytes + f.udp + 2, 123);
	put16(f.bytes + f.udp + 4, 8 + payload);
	if (payload)
		f.bytes[f.ntp] = (u_char)((version << 3) | mode);
	if (payload > 1)
		f.bytes[f.ntp + 1] = (u_char)stratum;
	f.h.caplen = f.h.len = (bpf_u_int32)(f.ntp + payload);
	f.h.ts.tv_sec = 1700000000U + callbacks;
	return f;
}

static void
reconcile(void)
{
	int i;
	int kind;
	uint64_t gaps[8], extra[5];
	accounting_discrepancies(&accounting, gaps);
	accounting_phase4_discrepancies(&accounting, extra);
	for (i = 0; i < 8; i++)
		assert(gaps[i] == 0);
	for (i = 0; i < 5; i++)
		assert(extra[i] == 0);
	for (kind = 0; kind < ATTR_KINDS; kind++) {
		size_t a;
		int c;
		uint64_t group_total[VALIDATION_OUTCOMES] = {0};
		if (kind == ATTR_ASN)
			for (a = 0; a < accounting.live_asn_count; a++)
				for (i = 0; i < VALIDATION_OUTCOMES; i++)
					group_total[i] +=
					    accounting.live_asns[a]
						.validation.outcomes[i];
		else
			for (c = 0; c < NCOUNTRY; c++)
				for (i = 0; i < VALIDATION_OUTCOMES; i++)
					group_total[i] +=
					    accounting.live_country_stats[c]
						.validation.outcomes[i];
		for (i = 0; i < VALIDATION_OUTCOMES; i++)
			assert(group_total[i] ==
			    accounting.live_phase4.attributed[kind]
				.outcomes[i]);
	}
}

static void
emit(struct fixture *f, enum packet_outcome expected, int failure)
{
	uint64_t seen = accounting.packet_counts.seen,
		 accounted = accounting.packets_accounted,
		 failed = accounting.packets_accounting_failed;
	uint64_t clients = polls.live_polling.observations,
		 pending = polls.live_polling.pending;
	uint64_t sources = accounting.live_source_store.count,
		 tracked = accounting.live_tracked_packets;
	unsigned int lookups = lookup_calls;
	struct live_source *src =
	    accounting_source_for(&accounting, (struct sockaddr *)&f->source);
	unsigned int mask = src ? src->version_mask : 0;
	int geo_cached = src != NULL && strcmp(src->country, "??") != 0;
	int recognized =
	    expected >= PACKET_DATA && expected <= PACKET_TRUNCATED;
	mono_ns += 1000000000ULL;
	realtime_seconds = f->h.ts.tv_sec;
	packet_cb(NULL, &f->h, f->bytes);
	callbacks++;
	assert(accounting.packet_counts.seen == seen + 1);
	assert(accounting.packets_accounted ==
	    accounted + (expected == PACKET_DATA && !failure));
	assert(accounting.packets_accounting_failed ==
	    failed + (unsigned int)failure);
	assert(lookup_calls ==
	    lookups + (expected == PACKET_DATA || (recognized && !geo_cached)));
	if (expected != PACKET_DATA || failure) {
		assert(accounting.live_source_store.count == sources &&
		    accounting.live_tracked_packets == tracked);
		assert(polls.live_polling.observations == clients &&
		    polls.live_polling.pending == pending);
		src = accounting_source_for(&accounting,
		    (struct sockaddr *)&f->source);
		assert((src ? src->version_mask : 0) == mask);
	}
	reconcile();
}

static struct analysis_result *
snapshot(void)
{
	size_t i;
	struct analysis_result *r = calloc(1, sizeof(*r));
	assert(r != NULL);
	r->asof_ns = mono_ns;
	r->start_ns = capture_start_ns;
	r->requests = accounting.packets_accounted;
	r->source_total = accounting.live_source_store.count;
	(accounting_phase4_copy)(&accounting, &r->phase4);
	memcpy(r->countries, accounting.live_mem, sizeof(r->countries));
	memcpy(r->country_stats, accounting.live_country_stats,
	    sizeof(r->country_stats));
	r->asn_count = r->asn_total = accounting.live_asn_count;
	r->asns = calloc(r->asn_count, sizeof(*r->asns));
	assert(r->asns != NULL);
	for (i = 0; i < r->asn_count; i++) {
		r->asns[i] = accounting.live_asns[i];
		r->asns[i].activity = NULL;
		r->asns[i].active5 =
		    obs_bin_sum(accounting.live_asns[i].activity, OBS_ASN_SLOTS,
			mono_ns / 1000000000ULL, 300);
	}
	return r;
}

static void
check_layout(struct analysis_result *r)
{
	int page;
	const char *p;
	terminal.width = 80;
	terminal.height = 24;
	options.output_mode = OUTPUT_PLAIN;
	/* page 3 here is Protocol; Sources has no alternate views. */
	static const int shown[] = {0, UI_PAGE_COUNTRY, UI_PAGE_NETWORKS,
	    UI_PAGE_PROTOCOL};
	for (page = 1; page <= 3; page++) {
		int views;
		int view;
		ui_context.page = shown[page];
		views = page == 3 ? 4 : 3;
		for (view = page == 1 ? 1 : 0; view < views; view++) {
			int lines;
			struct live_frame frame = {0};
			test_render.frame = &frame;
			test_application_sync();
			if (page == 1 && view == 1) {
				struct row rows[NCOUNTRY];
				int nrows = ui_country_rows(r->countries,
				    r->country_stats, r->requests, rows);
				ui_context.country_view = view;
				render_country_versions(&test_render, rows,
				    nrows, analysis_sources_complete(r));
				assert(strstr(frame.data,
					   "Country NTP versions") != NULL &&
				    strstr(frame.data, "Old ver%") != NULL);
			} else if (page == 1) {
				ui_context.country_view = view;
				render_country_alternate(&test_render, r);
			} else if (page == 2) {
				ui_context.asn_view = view;
				test_application_networks(&test_render, r);
			} else {
				ui_context.ntp_view = view;
				render_live_ntp_page(&test_render, &r->phase4,
				    r->asof_ns, r->start_ns,
				    analysis_sources_complete(r));
			}
			test_render.frame = NULL;
			live_frame_finish(&test_render, &frame);
			assert(!frame.failed);
			if (page <= 2 && view == 2)
				assert(strstr(frame.data, "Invalid%") != NULL &&
				    strstr(frame.data, "Not attributed to a") ==
					NULL);
			if (page == 3 && view >= 2)
				assert(strstr(frame.data, "s16") != NULL);
			if (page == 3 && view == 0)
				assert(strstr(frame.data, "Version") != NULL &&
				    strstr(frame.data, "Pkts/addr") != NULL);
			lines = 0;
			for (const char *line = frame.data, *end;
			    (end = strchr(line, '\n')) != NULL;
			    line = end + 1) {
				assert(end - line <= 80);
				lines++;
			}
			assert(lines == 23);
			free(frame.data); /* Header/footer plus safety row. */
		}
	}
	ui_context.country_view = ui_context.asn_view = ui_context.ntp_view = 0;
	for (page = 1; page <= 3; page++) {
		int i;
		ui_context.page = shown[page];
		for (i = 0; i < (page == 3 ? 4 : 3); i++)
			live_terminal_key(&terminal, 'v');
		assert(ui_context.country_view == 0 &&
		    ui_context.asn_view == 0 && ui_context.ntp_view == 0);
	}
	/* Each Networks table keeps its own sort. */
	ui_context.page = 2;
	ui_context.asn_view = 1;
	int main_column = ui_context.sort_column[UI_TABLE_NETWORKS];
	ui_context.sort_column[UI_TABLE_NETWORK_VERSIONS] = -1;
	ui_context.sort_shown[UI_TABLE_NETWORK_VERSIONS] = 0x1ffe;
	live_terminal_key(&terminal, 's');
	assert(ui_context.sort_column[UI_TABLE_NETWORK_VERSIONS] == 1);
	assert(ui_context.sort_column[UI_TABLE_NETWORKS] == main_column);
	live_terminal_key(&terminal, 'S');
	assert(ui_context.sort_column[UI_TABLE_NETWORK_VERSIONS] == -1);
	ui_context.asn_view = 0;
	/*
	 * Validation-only aggregates have no data-source or traffic
	 * denominator.
	 */
	struct live_asn invalid_only = {0};
	struct analysis_result empty = {0};
	struct live_frame frame = {0};
	invalid_only.asn = 100;
	strlcpy(invalid_only.country, "US", sizeof(invalid_only.country));
	strlcpy(invalid_only.org, "Validation only", sizeof(invalid_only.org));
	invalid_only.validation.outcomes[3] = 1;
	empty.asns = &invalid_only;
	empty.asn_count = empty.asn_total = 1;
	terminal.width = 120;
	test_render.frame = &frame;
	test_application_sync();
	test_application_networks(&test_render, &empty);
	test_render.frame = NULL;
	assert(!frame.failed);
	unsigned int unavailable = 0;
	for (p = frame.data; (p = strstr(p, "N/A")) != NULL; p += 3)
		unavailable++;
	assert(unavailable >= 3);
	assert(strstr(frame.data, "Validation only") != NULL);
	free(frame.data);
}

int
main(void)
{
	int group;
	size_t a;
	coordinator_clock.gettime = versions_test_clock;
	capture_state.io.handle = pcap_open_dead(DLT_EN10MB, 512);
	assert(capture_state.io.handle != NULL);
	capture_state.io.dlt = DLT_EN10MB;
	strlcpy(options.asn_mode, "test-local", sizeof(options.asn_mode));
	capture_start_ns = mono_ns;
	accounting.mem_minute = now_minute();
	asn_table.count = 5;
	asn_table.ranges = calloc(asn_table.count, sizeof(*asn_table.ranges));
	assert(asn_table.ranges != NULL);
	const uint32_t starts[] = {0xc0000000U, 0xc0008000U, 0xc6120000U,
	    0xc6130000U};
	const uint32_t ends[] = {0xc0007fffU, 0xc000ffffU, 0xc612ffffU,
	    0xc613ffffU};
	const uint32_t numbers[] = {100, 200, 400, 500};
	for (int i = 0; i < 4; i++) {
		uint32_t lo = htonl(starts[i]), hi = htonl(ends[i]);
		asn_table.ranges[i].family = AF_INET;
		asn_table.ranges[i].asn = numbers[i];
		memcpy(asn_table.ranges[i].start, &lo, 4);
		memcpy(asn_table.ranges[i].end, &hi, 4);
		strlcpy(asn_table.ranges[i].country, "US", CODELEN);
	}
	asn_table.ranges[4].family = AF_INET6;
	asn_table.ranges[4].asn = 300;
	asn_table.ranges[4].start[0] = asn_table.ranges[4].end[0] = 0x20;
	asn_table.ranges[4].start[1] = asn_table.ranges[4].end[1] = 1;
	memset(asn_table.ranges[4].end + 2, 255, 14);
	strlcpy(asn_table.ranges[4].country, "CA", CODELEN);
	struct fixture f;
	for (group = 0; group < 3; group++)
		for (unsigned int v = 1; v <= 4; v++)
			for (unsigned int m = 1; m <= 5; m++)
				for (unsigned int s = 0; s <= 16; s++) {
					f = make_fixture(group == 2 ? AF_INET6 :
								      AF_INET,
					    group == 1 ? 32769 : 1, v, m, s,
					    48);
					emit(&f, PACKET_DATA, 0);
				}
	assert(accounting.packet_counts.data == 1020 &&
	    accounting.live_source_store.count == 3 &&
	    accounting.live_phase4.population.mixed == 3);
	for (int v = 0; v < NTP_VERSION_MAX; v++)
		for (int m = 0; m < NTP_MODE_MAX; m++)
			assert(
			    accounting.live_phase4.cross.version_mode[v][m] ==
			    (uint64_t)(v && m >= 1 && m <= 5 ? 51 : 0));
	for (int s = 0; s < 17; s++) {
		int m;
		int v;
		for (m = 0; m < NTP_MODE_MAX; m++)
			assert(
			    accounting.live_phase4.cross.stratum_mode[s][m] ==
			    (uint64_t)(m >= 1 && m <= 5 ? 12 : 0));
		for (v = 0; v < NTP_VERSION_MAX; v++)
			assert(accounting.live_phase4.cross
				   .stratum_version[s][v] ==
			    (uint64_t)(v ? 15 : 0));
	}
	for (int v = 1; v <= 4; v++) {
		assert(accounting.live_phase4.population.distinct[v] == 3 &&
		    accounting.live_phase4.population.only[v] == 0);
		assert(accounting.live_phase4.population.tracked_packets[v] ==
		    255);
	}
	for (group = 0; group < 3; group++) {
		struct live_asn *asn;
		int bad;
		int v;
		int family = group == 2 ? AF_INET6 : AF_INET;
		uint32_t id = group == 1 ? 32769 : 1;
		f = make_fixture(family, id, 4, 6, 255, 12);
		emit(&f, PACKET_CONTROL, 0);
		f = make_fixture(family, id, 4, 7, 255, 8);
		emit(&f, PACKET_PRIVATE, 0);
		for (bad = 0; bad < 5; bad++) {
			f = make_fixture(family, id, bad == 0 ? 0 : 4,
			    bad == 1 ? 0 : 3, bad == 2 ? 17 : 1,
			    bad == 3 ? 47 : 48);
			if (bad == 4)
				put16(f.bytes + f.udp + 4, 7);
			emit(&f, PACKET_INVALID, 0);
		}
		f = make_fixture(family, id, 4, 3, 1, 64);
		f.h.caplen = (bpf_u_int32)(f.ntp + 2);
		emit(&f, PACKET_TRUNCATED, 0);
		asn = accounting_asn(&accounting, (uint32_t)(group + 1) * 100);
		assert(asn != NULL &&
		    validation_total(&test_render, &asn->validation) == 348 &&
		    asn->validation.outcomes[3] == 5);
		for (v = 1; v <= 4; v++)
			assert(asn->versions.packets[v] == 85 &&
			    asn->versions.sources[v] == 1);
	}
	f = make_fixture(AF_INET, 0xcb007101U, 4, 0, 1, 48);
	emit(&f, PACKET_INVALID, 0);
	assert(
	    accounting.live_phase4.unattributable[ATTR_COUNTRY].outcomes[3] ==
		1 &&
	    accounting.live_phase4.unattributable[ATTR_ASN].outcomes[3] == 1);
	strlcpy(options.asn_mode, "off", sizeof(options.asn_mode));
	f = make_fixture(AF_INET, 1, 0, 3, 1, 48);
	emit(&f, PACKET_INVALID, 0);
	assert(
	    accounting.live_phase4.unattributable[ATTR_ASN].outcomes[3] == 2);
	strlcpy(options.asn_mode, "test-local", sizeof(options.asn_mode));
	f = make_fixture(AF_INET, 0xc6120001U, 4, 0, 1, 48);
	emit(&f, PACKET_INVALID, 0);
	f = make_fixture(AF_INET, 0xc6130001U, 4, 0, 1, 48);
	emit(&f, PACKET_INVALID, 0);
	assert(accounting.live_country_index[accounting_country_key("JP")] !=
	    accounting.live_country_index[accounting_country_key("AU")]);
	assert(accounting_asn(&accounting, 400)->sources == 0 &&
	    accounting_asn(&accounting, 400)->packets == 0);
	for (int family = 0; family < 2; family++) {
		f = make_fixture(family ? AF_INET6 : AF_INET, 1, 4, 3, 1, 48);
		if (family)
			put16(f.bytes + f.ip + 4, 65535);
		else
			put16(f.bytes + f.ip + 2, 65535);
		emit(&f, PACKET_REJECT, 0);
		f = make_fixture(family ? AF_INET6 : AF_INET, 1, 4, 3, 1, 48);
		f.h.caplen = (bpf_u_int32)(f.ip + 8);
		emit(&f, PACKET_CAPTURE_TRUNCATED, 0);
	}
	for (unsigned int v = 1; v <= 4; v++) {
		f = make_fixture(AF_INET, v + 1, v, 4, 1, 48);
		emit(&f, PACKET_DATA, 0);
	}
	f = make_fixture(AF_INET, 0xc6336401U, 2, 4, 1, 48);
	emit(&f, PACKET_DATA, 0);
	assert(accounting.live_phase4.population.only[1] == 1 &&
	    accounting.live_phase4.population.only[2] == 2);
	assert(accounting.live_phase4.population.only[3] == 1 &&
	    accounting.live_phase4.population.only[4] == 1);
	struct mem_country saved[NCOUNTRY];
	memcpy(saved, accounting.mem, sizeof(saved));
	memset(accounting.mem_country_index, 0,
	    sizeof(accounting.mem_country_index));
	for (int i = 0; i < NCOUNTRY; i++)
		accounting.mem[i].total = 1;
	f = make_fixture(AF_INET, 66, 1, 3, 1, 48);
	emit(&f, PACKET_DATA, 1);
	assert(accounting_source_for(&accounting,
		   (struct sockaddr *)&f.source) == NULL);
	memcpy(accounting.mem, saved, sizeof(saved));
	for (int i = 0; i < NCOUNTRY; i++)
		if (accounting.mem[i].total)
			accounting.mem_country_index[accounting_country_key(
			    accounting.mem[i].code)] = (uint16_t)(i + 1);
	struct analysis_result *r = snapshot();
	f = make_fixture(AF_INET, 2, 2, 4, 1, 48);
	emit(&f, PACKET_DATA, 0);
	assert(r->phase4.population.only[1] == 1 &&
	    r->phase4.population.mixed == 3);
	assert(accounting.live_phase4.population.only[1] == 0 &&
	    accounting.live_phase4.population.mixed == 4);
	uint16_t us =
	    accounting.live_country_index[accounting_country_key("US")];
	assert(r->country_stats[us - 1].versions.sources[2] == 2);
	assert(accounting.live_country_stats[us - 1].versions.sources[2] == 3);
	for (a = 0; a < r->asn_count; a++)
		if (r->asns[a].asn == 100)
			assert(r->asns[a].versions.sources[2] == 2);
	assert(accounting_asn(&accounting, 100)->versions.sources[2] == 3);
	check_layout(r);
	analysis_result_free(r);
	printf("ntpgeo version/validation tests passed: %u callbacks, %u "
	       "country lookups; source=%llu mask=%llu ASN=%llu country=%llu "
	       "cross-tabs=%llu phase4=%llu snapshot=%llu country-table=%llu "
	       "bytes\n",
	    callbacks, lookup_calls,
	    (unsigned long long)sizeof(struct live_source),
	    (unsigned long long)sizeof(((struct live_source *)0)->version_mask),
	    (unsigned long long)sizeof(struct live_asn),
	    (unsigned long long)sizeof(struct obs_country),
	    (unsigned long long)sizeof(struct ntp_cross_stats),
	    (unsigned long long)sizeof(struct phase4_stats),
	    (unsigned long long)sizeof(struct analysis_result),
	    (unsigned long long)sizeof(accounting.live_country_stats));
	free(ui_context.sort_cache);
	live_source_dispose();
	free(asn_table.ranges);
	free(accounting.live_asn_index);
	for (size_t i = 0; i < accounting.live_asn_count; i++) {
		free(accounting.live_asns[i].activity);
		free(accounting.live_asns[i].ring);
	}
	free(accounting.live_asns);
	pcap_close(capture_state.io.handle);
	capture_state.io.handle = NULL;
	return 0;
}
