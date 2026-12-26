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
#include <sys/socket.h>

#include <arpa/inet.h>
#include <err.h>

#include "../src/cloud_table.h"
#include "ui_test_fixture.h"

#define BENCH_VARIANT "candidate"
#define BENCH_SOURCES 1024
#define BENCH_ASNS 1000
#define BENCH_COUNTRIES 16
#define BENCH_FRAMES 1000
#define BENCH_WALL bench_wall
/* --sample: 2026-11-19 12:00 UTC, so the README shows recent dates. */
#define SAMPLE_WALL ((time_t)1795089600)
#define BENCH_START UINT64_C(1000000000)
#define BENCH_ASOF UINT64_C(3601000000000)
#define BENCH_NOW (BENCH_ASOF + UINT64_C(250000000))

static time_t bench_wall = 1760000000;
static int sample;
static struct analysis_result fixture, fixture_before;
static struct live_source source_rows[BENCH_SOURCES],
    sources_before[BENCH_SOURCES];
static struct live_asn asn_rows[BENCH_ASNS], asns_before[BENCH_ASNS],
    cache_before[BENCH_ASNS];
static char sink[65536], sink_before[65536];
static size_t sink_length, sink_writes, asn_sorts, asn_comparisons, bpf_calls;
static int (*asn_comparator)(const void *, const void *);
static int terminal_size_initialized, resize_requested, live_stdin_tty;

static int __attribute__((unused))
cmp_source_desc(const void *a, const void *b)
{
	const struct live_source *sa = a, *sb = b;
	if (sa->packets < sb->packets)
		return 1;
	if (sa->packets > sb->packets)
		return -1;
	return live_source_address_compare(sa, sb);
}

static int __attribute__((unused))
cmp_asn_packets(const void *a, const void *b)
{
	const struct live_asn *aa = a, *bb = b;
	if (aa->packets != bb->packets)
		return aa->packets > bb->packets ? -1 : 1;
	return aa->asn > bb->asn ? 1 : aa->asn < bb->asn ? -1 : 0;
}

void __real_qsort(void *, size_t, size_t, int (*)(const void *, const void *));
void __wrap_qsort(void *, size_t, size_t, int (*)(const void *, const void *));
static int
bench_asn_compare(const void *a, const void *b)
{
	asn_comparisons++;
	return asn_comparator(a, b);
}

void
__wrap_qsort(void *rows, size_t count, size_t size,
    int (*compare)(const void *, const void *))
{
	/* Networks are ordered through their sort keys (ui_context.c). */
	if (size == sizeof(struct ui_sort_entry) && count == BENCH_ASNS) {
		asn_sorts++;
		asn_comparator = compare;
		__real_qsort(rows, count, size, bench_asn_compare);
	} else
		__real_qsort(rows, count, size, compare);
}

static uint64_t
timer_ns(void)
{
	struct timespec ts;
	/*
	 * Outside the include macros: real time measures a deterministic UI
	 * clock.
	 */
	assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
	return (uint64_t)ts.tv_sec * UINT64_C(1000000000) +
	    (uint64_t)ts.tv_nsec;
}

/*
 * --sample: a skewed mix, as real traffic has. A few countries and networks
 * carry most of the traffic, most addresses use NTPv4, and counts vary by
 * address. A network is picked first, so each address has its network's
 * country. The same address always gets the same values.
 */
static void
sample_source(size_t i, size_t *network, unsigned int *version, uint64_t *req)
{
	/* Per mille, in the order of the fixture's country codes. */
	static const unsigned int weight[BENCH_COUNTRIES] = {260, 140, 90, 30,
	    60, 80, 50, 40, 50, 30, 25, 45, 40, 15, 25, 20};
	uint64_t x = (uint64_t)(i + 1) * UINT64_C(0x9e3779b97f4a7c15);
	unsigned int pick, rank, c;

	x ^= x >> 31;
	x *= UINT64_C(0xbf58476d1ce4e5b9);
	x ^= x >> 29;
	pick = (unsigned int)(x % 1000);
	for (c = 0; c < BENCH_COUNTRIES - 1 && pick >= weight[c]; c++)
		pick -= weight[c];
	/* Network ranks 0-61 within the country, the low ones far busier. */
	rank = (unsigned int)((x >> 10) % 62);
	*network = c + BENCH_COUNTRIES * (rank * rank / 62);
	pick = (unsigned int)((x >> 20) % 100);
	*version = pick < 2 ? 1 : pick < 6 ? 2 : pick < 28 ? 3 : 4;
	*req = *req * (40 + (x >> 30) % 120) / 100;
	if (*req == 0)
		*req = 1;
}

static void
fixture_init(void)
{
	int w;
	size_t j;
	int kind;
	static const char *const codes[BENCH_COUNTRIES] = {"US", "DE", "GB",
	    "NO", "JP", "FR", "CA", "AU", "NL", "SE", "CH", "IN", "BR", "ZA",
	    "SG", "??"};
	static const uint64_t requests[] = {1, 4, 12, 64, 512, 2048, 16384};
	fixture.sources = source_rows;
	fixture.source_count = BENCH_SOURCES;
	fixture.source_total = BENCH_SOURCES;
	fixture.asns = asn_rows;
	fixture.asn_count = fixture.asn_total = BENCH_ASNS;
	fixture.start_ns = BENCH_START;
	fixture.asof_ns = BENCH_ASOF;
	fixture.completed_at = BENCH_WALL - 1;
	fixture.duration_ms = 2.75;
	fixture.country_count = BENCH_COUNTRIES;
	for (size_t i = 0; i < BENCH_COUNTRIES; i++)
		strlcpy(fixture.countries[i].code, codes[i], CODELEN);
	for (size_t i = 0; i < BENCH_ASNS; i++) {
		asn_rows[i].asn = (uint32_t)(64512 + i * 37 % BENCH_ASNS);
		strlcpy(asn_rows[i].country, codes[i % BENCH_COUNTRIES],
		    sizeof(asn_rows[i].country));
		if (sample)
			snprintf(asn_rows[i].org, sizeof(asn_rows[i].org),
			    "Example %03zu", i);
		else
			snprintf(asn_rows[i].org, sizeof(asn_rows[i].org),
			    "Fixture network %04zu transit and access "
			    "organization",
			    i);
	}
	for (size_t i = 0; i < BENCH_SOURCES; i++) {
		int c;
		size_t network = i % BENCH_ASNS, place = i % BENCH_COUNTRIES;
		unsigned int v = (unsigned int)(i % 4 + 1),
			     s = (unsigned int)(i % 17);
		uint64_t req = requests[i % OBS_REQUEST_BUCKETS];
		if (sample) {
			sample_source(i, &network, &v, &req);
			place = network % BENCH_COUNTRIES;
		}
		struct live_source *src = &source_rows[i];
		struct live_asn *asn = &asn_rows[network];
		struct mem_country *country = &fixture.countries[place];
		struct obs_country *geo = &fixture.country_stats[place];
		char text[INET6_ADDRSTRLEN];
		int bucket = obs_request_bucket(req),
		    bin = (int)(i % POLL_BINS);
		double interval = bin == 0 ? 4.0 : poll_upper[bin - 1];
		src->used = 1;
		src->family = i % 3 ? AF_INET : AF_INET6;
		if (src->family == AF_INET)
			snprintf(text, sizeof(text), "198.18.%zu.%zu", i / 256,
			    i % 256);
		else
			snprintf(text, sizeof(text), "2001:db8:abcd:1234::%zx",
			    i + 1);
		assert(inet_pton(src->family, text,
			   src->family == AF_INET ? (void *)&src->addr4 :
						    (void *)&src->addr6) == 1);
		strlcpy(src->country, country->code, sizeof(src->country));
		src->asn = asn->asn;
		src->asn_org = asn->org;
		src->packets = req + req / 3;
		src->requests_mode3 = req;
		src->first_tick = 1;
		src->last_tick = BENCH_ASOF / UINT64_C(1000000000);
		src->first_seen = BENCH_WALL - 3600;
		src->last_seen = BENCH_WALL - (time_t)(i % 60);
		src->version_mask = src->minute_version_mask =
		    (unsigned char)(1U << (v - 1));
		src->top_heap_index = SIZE_MAX;
		src->interval_count = req >= 5 ? req - 1 : 0;
		src->interval_hist[bin] = src->interval_count;
		src->interval_sum = (double)src->interval_count * interval;
		src->interval_min = src->interval_max = interval;
		fixture.requests += src->packets;
		fixture.mode3_requests += req;
		fixture.intervals += src->interval_count;
		fixture.interval_sum += src->interval_sum;
		fixture.hist[bin] += src->interval_count;
		fixture.request_buckets[bucket]++;
		fixture.bucket_requests[bucket] += req;
		fixture.bucket_packets[bucket] += src->packets;
		fixture.lifetime[obs_lifetime_bucket(3600)]++;
		country->total += src->packets;
		if (src->family == AF_INET) {
			country->v4 += src->packets;
			fixture.live_v4 += src->packets;
		} else {
			country->v6 += src->packets;
			fixture.live_v6 += src->packets;
		}
		if (strcmp(src->country, "??") == 0)
			fixture.live_unknown += src->packets;
		geo->sources++;
		geo->requests_mode3 += req;
		geo->versions.sources[v]++;
		geo->versions.packets[v] += src->packets;
		geo->validation.outcomes[0] += src->packets;
		asn->sources++;
		asn->active5++;
		asn->packets += src->packets;
		asn->versions.sources[v]++;
		asn->versions.packets[v] += src->packets;
		asn->validation.outcomes[0] += src->packets;
		fixture.phase4.population.only[v]++;
		fixture.phase4.population.distinct[v]++;
		fixture.phase4.population.tracked_packets[v] += src->packets;
		fixture.phase4.header_versions[v] += src->packets;
		/*
		 * The fixture's hour is all of its last 24 hours: requests,
		 * then packets by version (day_ring.h).
		 */
		if (sample) {
			fixture.phase4.day[DAY_RING_REQUESTS] += req;
			fixture.phase4.day[v] += src->packets;
			geo->day[DAY_RING_REQUESTS] += req;
			geo->day[v] += src->packets;
			asn->day[DAY_RING_REQUESTS] += req;
			asn->day[v] += src->packets;
		}
		fixture.phase4.header_modes[3] += req;
		fixture.phase4.header_modes[4] += src->packets - req;
		fixture.phase4.data_strata[s] += src->packets;
		fixture.phase4.cross.version_mode[v][3] += req;
		fixture.phase4.cross.version_mode[v][4] += src->packets - req;
		fixture.phase4.cross.stratum_mode[s][3] += req;
		fixture.phase4.cross.stratum_mode[s][4] += src->packets - req;
		fixture.phase4.cross.stratum_version[s][v] += src->packets;
		if (src->interval_count >= 4)
			for (c = 0; c < POLL_COHORTS; c++) {
				fixture.polling.votes[c][bin]++;
				fixture.polling
				    .common[c][i % (POLL_COMMON + 1)]++;
				fixture.polling.requests[c] += req;
				fixture.polling.intervals[c] +=
				    src->interval_count;
			}
	}
	/*
	 * Sort only the prebuilt source fixture. ASN input remains
	 * intentionally unsorted; the real renderer recopies and sorts all 1000
	 * rows every time.
	 */
	qsort(source_rows, BENCH_SOURCES, sizeof(source_rows[0]),
	    cmp_source_desc);
	fixture.active = BENCH_SOURCES;
	for (w = 0; w < OBS_WINDOWS; w++) {
		fixture.active_windows[w] = BENCH_SOURCES;
		fixture.departed_windows[w] = (uint64_t)(w + 1) * 7;
	}
	fixture.rates[0].total = fixture.mode3_requests;
	fixture.rates[1].total = fixture.requests;
	for (int r = 0; r < 2; r++) {
		fixture.rates[r].current_count = (uint64_t)(r + 1) * 2500;
		for (w = 0; w < 3; w++)
			fixture.rates[r].counts[w] =
			    fixture.rates[r].current_count * obs_windows[w];
		fixture.rates[r].peak_minute =
		    fixture.rates[r].current_count * 70;
		fixture.rates[r].peak_tick = 1200;
	}
	fixture.source_concentration_ready = 1;
	fixture.source_concentration_mask = 0x3f;
	static const size_t ranks[] = {1, 5, 10, 100, 1000, 1024};
	for (size_t r = 0; r < 6; r++)
		for (size_t i = 0; i < ranks[r]; i++)
			fixture.source_concentration[r] +=
			    source_rows[i].packets;
	struct mem_country countries[BENCH_COUNTRIES];
	memcpy(countries, fixture.countries, sizeof(countries));
	for (size_t i = 0; i < BENCH_COUNTRIES; i++)
		for (j = i + 1; j < BENCH_COUNTRIES; j++)
			if (countries[j].total > countries[i].total) {
				struct mem_country swap = countries[i];
				countries[i] = countries[j];
				countries[j] = swap;
			}
	for (int i = 0; i < 5; i++) {
		fixture.country_top5 += countries[i].total;
		if (i < 2)
			fixture.country_top2 += countries[i].total;
	}
	fixture.polling.observations = fixture.mode3_requests;
	fixture.polling.client_sources = fixture.polling.first = BENCH_SOURCES;
	fixture.polling.analyzed_sources = BENCH_SOURCES;
	fixture.polling.inferred_asof_ns = fixture.polling.observed_asof_ns =
	    BENCH_ASOF;
	fixture.phase4.data = fixture.phase4.accounted = fixture.requests;
	fixture.phase4.mode3 = fixture.mode3_requests;
	fixture.phase4.ipv4 = fixture.live_v4;
	fixture.phase4.ipv6 = fixture.live_v6;
	fixture.phase4.control = 123;
	fixture.phase4.private = 77;
	fixture.phase4.invalid = 19;
	fixture.phase4.truncated = 11;
	fixture.phase4.recognized = fixture.phase4.seen =
	    fixture.requests + 230;
	fixture.phase4.header_versions[4] += 200;
	fixture.phase4.header_modes[6] = 123;
	fixture.phase4.header_modes[7] = 77;
	const uint64_t outcomes[] = {fixture.requests, 123, 77, 19, 11};
	for (kind = 0; kind < ATTR_KINDS; kind++)
		memcpy(fixture.phase4.attributed[kind].outcomes, outcomes,
		    sizeof(outcomes));
	for (int i = 1; i < VALIDATION_OUTCOMES; i++) {
		fixture.country_stats[0].validation.outcomes[i] = outcomes[i];
		asn_rows[0].validation.outcomes[i] = outcomes[i];
	}
	fixture_before = fixture;
	memcpy(sources_before, source_rows, sizeof(source_rows));
	memcpy(asns_before, asn_rows, sizeof(asn_rows));
	assert(association_evaluate(&fixture.polling, BENCH_START, BENCH_ASOF,
		   BENCH_NOW, 0)
		   .status == ASSOCIATION_READY);
}

/*
 * --sample, for the README's screens: address kinds and a running server's
 * health on top of the skewed fixture. The kinds' prefixes are parts of the
 * fixture's own benchmarking and documentation ranges (RFC 2544, RFC 3849),
 * so no real network is shown, and the counts come from the fixture's
 * addresses through the real lookup.
 */
static struct cloud_table sample_clouds;
static struct cloud_stats sample_stats[CLOUD_KINDS_MAX];

static void
sample_init(void)
{
	static const char kinds[] = CLOUD_HEADER "\n"
				    "198.18.0.0/27\taws\tus-east-1\n"
				    "198.18.0.32/29\toracle\t-\n"
				    "198.18.0.64/28\tgoogle\teurope-west4\n"
				    "198.18.0.128/28\tazure\twesteurope\n"
				    "198.18.0.192/29\tfastly\t-\n"
				    "198.18.1.0/28\tcloudflare\t-\n"
				    "198.18.1.64/29\tdigitalocean\t-\n"
				    "198.18.1.128/29\tlinode\t-\n"
				    "198.18.1.192/29\tvultr\t-\n"
				    "198.18.2.0/27\tstarlink\t-\n"
				    "198.18.2.64/29\tgooglebot\t-\n"
				    "198.18.2.128/29\ttor\t-\n"
				    "198.18.3.0/28\thetzner\t-\n"
				    "198.18.3.64/29\tovh\t-\n"
				    "198.18.3.128/29\tcontabo\t-\n"
				    "198.18.3.192/30\tcensys\t-\n"
				    "2001:db8:abcd:1234::/124\trelay\t-\n";
	char error[256];
	size_t i;
	FILE *f;

	f = fmemopen((void *)(uintptr_t)kinds, sizeof(kinds) - 1, "r");
	assert(f != NULL);
	if (cloud_table_parse(&sample_clouds, f, error, sizeof(error)) == -1)
		errx(1, "sample kinds: %s", error);
	fclose(f);
	for (i = 0; i < BENCH_SOURCES; i++) {
		const struct live_source *src = &source_rows[i];
		const struct cloud_entry *e;
		struct sockaddr_storage ss;

		memset(&ss, 0, sizeof(ss));
		if (src->family == AF_INET) {
			struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
			sin->sin_family = AF_INET;
			sin->sin_addr = src->addr4;
		} else {
			struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
			sin6->sin6_family = AF_INET6;
			sin6->sin6_addr = src->addr6;
		}
		e = cloud_table_lookup(&sample_clouds, (struct sockaddr *)&ss);
		if (e == NULL)
			continue;
		sample_stats[e->provider].packets += src->packets;
		sample_stats[e->provider].requests += src->requests_mode3;
		/* The fixture's hour is all of its last 24 hours. */
		sample_stats[e->provider].day_requests += src->requests_mode3;
		sample_stats[e->provider].sources++;
	}
	fixture.clouds = sample_stats;
	fixture.cloud_kinds = cloud_kind_slots(&sample_clouds);
	fixture_before = fixture;
	ui_context.clouds = &sample_clouds;
}

/*
 * A running server's health, with invented figures: the fixture's own
 * leaves much unknown.
 */
static void
sample_health(struct ui_health_view *h)
{
	h->health = "OK";
	h->bpf_available = 1;
	h->bpf_recv = fixture.phase4.seen;
	h->bpf_drop = 0;
	h->bpf_locked = 1;
	h->db_known = 1;
	h->db_file_bytes = UINT64_C(1288490188);
	h->db_wal_bytes = UINT64_C(524288);
	h->disk_known = 1;
	h->disk_free_bytes = UINT64_C(44667659878);
	h->disk_total_bytes = UINT64_C(68719476736);
	h->geoip_type = "DBIP-Country-Lite";
	h->geoip_built = (uint64_t)(BENCH_WALL - 6 * 86400);
	h->asn_ranges = 712480;
	h->asn_file_time = BENCH_WALL - 5 * 3600;
	h->cloud_file_time = BENCH_WALL - 4 * 3600;
}

static void
check_immutable(void)
{
	assert(memcmp(&fixture, &fixture_before, sizeof(fixture)) == 0);
	assert(memcmp(source_rows, sources_before, sizeof(source_rows)) == 0);
	assert(memcmp(asn_rows, asns_before, sizeof(asn_rows)) == 0);
}

struct bench_view {
	int page, view;
	const char *name;
};
/* Views before the UI_PRESENTATION_H block: the default benchmark set. */
#define BENCH_BASE_VIEWS 13
static const struct bench_view views[] = {
    {UI_PAGE_COUNTRY, 0, "country"},
    {UI_PAGE_NETWORKS, 0, "networks"},
    {UI_PAGE_SOURCES, 0, "sources"},
    {UI_PAGE_PROTOCOL, 0, "protocol"},
    {UI_PAGE_HEALTH, 0, "health"},
    {UI_PAGE_HEALTH, 2, "rates"},
    {UI_PAGE_COUNTRY, 2, "country-versions"},
    {UI_PAGE_COUNTRY, 3, "country-validation"},
    {UI_PAGE_NETWORKS, 1, "asn-versions"},
    {UI_PAGE_NETWORKS, 2, "asn-validation"},
    {UI_PAGE_PROTOCOL, 1, "version-mode"},
    {UI_PAGE_PROTOCOL, 2, "stratum-mode"},
    {UI_PAGE_PROTOCOL, 3, "stratum-version"},
#ifdef UI_PRESENTATION_H
    {UI_PAGE_COUNTRY, 4, "country-detail"},
    {UI_PAGE_SOURCES, 1, "source-detail"},
    {UI_PAGE_NETWORKS, 3, "asn-detail"},
    {UI_PAGE_PROTOCOL, 4, "protocol-detail"},
    {UI_PAGE_HEALTH, 1, "health-detail"},
    {UI_PAGE_COUNTRY, 9, "help"},
    {UI_PAGE_NETWORKS, 9, "help"},
    {UI_PAGE_SOURCES, 9, "help"},
    {UI_PAGE_PROTOCOL, 9, "help"},
    {UI_PAGE_HEALTH, 9, "help"},
    {UI_PAGE_NETWORKS, 4, "sort-packets"},
    {UI_PAGE_NETWORKS, 5, "sort-share"},
    {UI_PAGE_NETWORKS, 6, "sort-active5"},
    {UI_PAGE_NETWORKS, 7, "sort-pkt-src"},
#endif
};

static void
select_view(const struct bench_view *view)
{
	ui_context.page = view->page;
	ui_context.country_view = ui_context.rates_view = ui_context.asn_view =
	    ui_context.ntp_view = 0;
	ui_context.sort_column[UI_TABLE_NETWORKS] = 5; /* Addresses */
	ui_context.sort_reverse[UI_TABLE_NETWORKS] = 0;
	if (view->page == UI_PAGE_COUNTRY)
		ui_context.country_view = view->view == 2 ? 1 :
		    view->view == 3                       ? 2 :
							    0;
	else if (view->page == UI_PAGE_HEALTH)
		ui_context.rates_view = view->view == 2;
	else if (view->page == UI_PAGE_NETWORKS && view->view <= 2)
		ui_context.asn_view = view->view;
	else if (view->page == UI_PAGE_PROTOCOL && view->view <= 3)
		ui_context.ntp_view = view->view;
#ifdef UI_PRESENTATION_H
	ui_context.traffic_detail_view =
	    view->page == UI_PAGE_COUNTRY && view->view == 4;
	ui_context.source_detail_visible =
	    view->page == UI_PAGE_SOURCES && view->view == 1;
	ui_context.asn_detail_visible =
	    view->page == UI_PAGE_NETWORKS && view->view == 3;
	ui_context.ntp_detail_visible =
	    view->page == UI_PAGE_PROTOCOL && view->view == 4;
	ui_context.health_detail_visible =
	    view->page == UI_PAGE_HEALTH && view->view == 1;
	ui_context.help_visible = view->view == 9;
	ui_context.traffic_detail_offset = ui_context.source_detail_offset =
	    ui_context.asn_row_offset = ui_context.asn_detail_scroll = 0;
	ui_context.ntp_row_offset = ui_context.ntp_col_offset =
	    ui_context.health_row_offset = 0;
	if (view->page == UI_PAGE_NETWORKS && view->view >= 4 &&
	    view->view <= 7) {
		/* Packets, Share, Active 5m, Pkts/addr */
		static const int sorts[] = {7, 13, 6, 12};
		ui_context.sort_column[UI_TABLE_NETWORKS] =
		    sorts[view->view - 4];
	}
#endif
}

static size_t
visible_rows(size_t *max_columns)
{
	size_t i;
	size_t rows = 0, columns = 0;
	*max_columns = 0;
	for (i = 0; i < sink_length; i++) {
		unsigned char ch = (unsigned char)sink[i];
		if (ch == 0x1b) {
			assert(i + 1 < sink_length && sink[++i] == '[');
			while (++i < sink_length &&
			    ((sink[i] >= '0' && sink[i] <= '9') ||
				sink[i] == ';')) {
			}
			/*
			 * Both measured modes are monochrome, so no SGR is
			 * permitted.
			 */
			assert(i < sink_length &&
			    (sink[i] == 'H' || sink[i] == 'J' ||
				(getenv("NTPGEO_UI_COLOR") != NULL &&
				    sink[i] == 'm')));
		} else if (ch == '\n') {
			if (columns > *max_columns)
				*max_columns = columns;
			rows++;
			columns = 0;
		} else {
			assert(ch >= 0x20 && ch <= 0x7e);
			columns++;
		}
	}
	assert(columns == 0 && rows > 0);
#ifdef UI_PRESENTATION_H
	assert(*max_columns <= (size_t)test_view.environment.width &&
	    rows == (size_t)test_view.environment.height - 1);
#endif
	return rows;
}

static int
compare_ns(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
	return x > y ? 1 : x < y ? -1 : 0;
}

struct samples {
	uint64_t ns[BENCH_FRAMES], sum;
	size_t count;
};
static struct samples page_samples[UI_PAGE_COUNT];
static struct samples primary_samples[UI_PAGE_COUNT];

static void
print_times(struct samples *samples)
{
	size_t p95;
	qsort(samples->ns, samples->count, sizeof(samples->ns[0]), compare_ns);
	p95 = (samples->count * 95 + 99) / 100 - 1;
	printf("%.3f,%.3f,%.3f",
	    (double)samples->sum / (double)samples->count / 1000.0,
	    (double)samples->ns[p95] / 1000.0,
	    (double)samples->ns[samples->count - 1] / 1000.0);
}

static void
bench_render(void)
{
	struct ui_view_input before;
	struct live_frame frame = {0};
	struct ui_view_input view = {0};
	struct row rows[NCOUNTRY];
	int count = ui_country_rows(fixture.countries, fixture.country_stats,
	    fixture.requests, rows);
	test_sync();
	view.environment = test_view.environment;
	view.environment.wall_now = BENCH_WALL;
	view.environment.monotonic_now = BENCH_NOW;
	view.environment.capture_started = 1;
	view.environment.uptime = 3600;
	view.environment.version = getenv("NTPGEO_UI_VERSION") != NULL ?
	    getenv("NTPGEO_UI_VERSION") :
	    VERSION;
	view.analysis = &fixture;
	view.phase4 = &fixture.phase4;
	view.asof_ns = BENCH_ASOF;
	view.start_ns = BENCH_START;
	view.sources_complete = 1;
	view.traffic = (struct ui_traffic_view){.rows = rows,
	    .nrows = count,
	    .sources = source_rows,
	    .nsources = BENCH_SOURCES,
	    .total = fixture.requests,
	    .requests = fixture.mode3_requests,
	    .elapsed = 3600.0,
	    .data_sample = 12345.625,
	    .wide = output_mode != OUTPUT_PLAIN &&
		test_view.environment.height >= 40 &&
		test_view.environment.width >= 110,
	    .diagnostics = {fixture.live_v4, fixture.live_v6,
		fixture.live_unknown, BENCH_SOURCES, 0, 0, 0, 0, 0, 0}};
	if (ui_context.page == UI_PAGE_NETWORKS && !ui_context.help_visible) {
		uint64_t total;
		ui_context_prepare_networks(&ui_context, &fixture, &total);
		view.networks = (struct ui_networks_view){ui_context.sort_cache,
		    (int)ui_context.sort_cache_count, total, 0, 0};
	}
	view.health = (struct ui_health_view){.health = "WAITING/UNKNOWN",
	    .ipv6 = "enabled",
	    .filter = "udp dst 123",
	    .wait_mode = "poll+timer",
	    .dlt = 1,
	    .wait_ms = 100,
	    .uptime = 3600,
	    .retained_sources = BENCH_SOURCES,
	    .seen = fixture.phase4.seen,
	    .recognized = fixture.phase4.recognized,
	    .valid = fixture.requests + 200,
	    .data = fixture.requests,
	    .control = 123,
	    .private_packets = 77,
	    .invalid = 19,
	    .truncated = 11,
	    .requests = fixture.mode3_requests,
	    .accounted = fixture.requests,
	    .ipv6_data = fixture.live_v6,
	    .flush_ms = 2,
	    .duration_peak = 7,
	    .commits_ok = 12,
	    .blocks = BENCH_SOURCES / 32,
	    .index_bytes = 2048 * sizeof(void *),
	    .block_bytes = 24592,
	    .node_bytes = 768,
	    .record_bytes = 744,
	    .dispatches = 123456,
	    .full_batches = 123,
	    .gap_max_ns = 62000000,
	    .batch_ms = 2,
	    .duration_max_ns = 3000000,
	    .buffer_req = 16777216,
	    .buffer_eff = 16777216,
	    .lag_ms = 0.125,
	    .lag_peak_ms = 4.25,
	    .analysis_available = 1,
	    .analysis_age = 1,
	    .analysis_ms = 2.75,
	    .analysis_peak_ms = 7.25,
	    .analysis_age_peak_s = 10,
	    .protocol_reasons = {9, 10, 0, 11, 0, 0}};
	if (sample)
		sample_health(&view.health);
	before = view;
	struct ui_render_context ctx = {&frame, &ui_context, &view};
	assert(ui_page_dispatch(&ctx) == 0);
	live_frame_finish(&ctx, &frame);
	assert(!frame.failed && ctx.frame == &frame &&
	    frame.length < sizeof(sink));
	assert(memcmp(&view, &before, sizeof(view)) == 0);
	memcpy(sink, frame.data, frame.length);
	sink_length = frame.length;
	sink[sink_length] = '\0';
	sink_writes = 1;
	free(frame.data);
}

/*
 * Keys as a user types them; <up> <down> <pgup> <pgdn> are the arrow and
 * page keys. The frame is drawn after each key, as live redraws do, so
 * tables know their row counts before they scroll.
 */
static int
preview_keys(const char *keys, size_t page_rows)
{
	static const struct {
		const char *name;
		int direction;
	} named[] = {{"<up>", -1}, {"<down>", 1}, {"<pgup>", -2},
	    {"<pgdn>", 2}};
	while (*keys != '\0') {
		size_t i = 0;
		for (; i < sizeof(named) / sizeof(named[0]); i++)
			if (strncmp(keys, named[i].name,
				strlen(named[i].name)) == 0)
				break;
		if (i < sizeof(named) / sizeof(named[0])) {
			(void)ui_context_scroll(&ui_context, named[i].direction,
			    page_rows);
			keys += strlen(named[i].name);
		} else if (*keys == '<')
			return -1;
		else
			(void)ui_context_key(&ui_context,
			    (unsigned char)*keys++);
		sink_length = sink_writes = asn_sorts = asn_comparisons =
		    bpf_calls = 0;
		bench_render();
	}
	return 0;
}

int
main(int argc, char **argv)
{
	size_t j, v, d;
	int mode;
	static const int sizes[][2] = {{80, 24}, {100, 30}, {120, 40},
	    {160, 45}, {200, 60}, {237, 62}, {40, 24}};
	int self_test = 0, extended = 0;
	unsigned long preview[3] = {0};
	const char *keys = NULL;
	size_t iterations = 0, rendered = 0;
	FILE *byte_fixture = NULL;
	if (getenv("NTPGEO_UI_BYTES") != NULL) {
		byte_fixture = fopen(getenv("NTPGEO_UI_BYTES"), "wb");
		assert(byte_fixture != NULL);
	}
	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--self-test") == 0)
			self_test = extended = 1;
		else if (strcmp(argv[i], "--extended") == 0)
			extended = 1;
		else if (strcmp(argv[i], "--preview") == 0 && i + 3 < argc) {
			for (j = 0; j < 3; j++) {
				const char *errstr;
				preview[j] = (unsigned long)strtonum(argv[++i],
				    0, 512, &errstr);
				if (errstr != NULL)
					return 2;
			}
			if (preview[0] < 1 || preview[0] > UI_PAGE_COUNT ||
			    preview[1] < 20 || preview[1] > 512 ||
			    preview[2] < 12 || preview[2] > 128)
				return 2;
		} else if (strcmp(argv[i], "--keys") == 0 && i + 1 < argc)
			keys = argv[++i];
		else if (strcmp(argv[i], "--sample") == 0)
			sample = 1;
		else if (strcmp(argv[i], "--iterations") == 0 && i + 1 < argc) {
			const char *errstr;
			unsigned long value = (unsigned long)strtonum(argv[++i],
			    1, BENCH_FRAMES, &errstr);
			if (errstr != NULL)
				return 2;
			iterations = (size_t)value;
		} else {
			fprintf(stderr,
			    "usage: %s [--self-test | --extended] "
			    "[--iterations N] [--preview PAGE COLS ROWS "
			    "[--keys KEYS] [--sample]]\n",
			    argv[0]);
			return 2;
		}
	}
	if (sample && preview[0] == 0)
		return 2;
	size_t view_count =
	    extended ? sizeof(views) / sizeof(views[0]) : BENCH_BASE_VIEWS;
	if (iterations == 0)
		iterations = self_test ? 1 : extended ? 3 : 5;
	if (iterations > BENCH_FRAMES / (view_count * 10)) {
		fprintf(stderr,
		    "aggregate frame limit %d; maximum iterations %zu\n",
		    BENCH_FRAMES, BENCH_FRAMES / (view_count * 10));
		return 2;
	}
	assert(setenv("TZ", "UTC", 1) == 0 && setenv("TERM", "xterm", 1) == 0);
	assert(setenv("NO_COLOR", "1", 1) == 0);
	tzset();
	if (getenv("NTPGEO_UI_COLOR") != NULL)
		assert(unsetenv("NO_COLOR") == 0);
	test_fixture_init();
	if (sample)
		bench_wall = SAMPLE_WALL;
	fixture_init();
	if (sample)
		sample_init();
	if (preview[0] != 0) {
		struct bench_view view = {(int)preview[0], 0, "preview"};
		select_view(&view);
		/* NTPGEO_UI_COLOR: the terminal output, colours and all. */
		output_mode = OUTPUT_PLAIN;
		if (getenv("NTPGEO_UI_COLOR") != NULL)
			output_mode = OUTPUT_FULL;
		live_stdout_tty = 1;
		live_stdin_tty = 0;
		test_view.environment.width = (int)preview[1];
		test_view.environment.height = (int)preview[2];
		terminal_size_initialized = 1;
		resize_requested = 0;
		sink_length = sink_writes = asn_sorts = asn_comparisons =
		    bpf_calls = 0;
		bench_render();
		if (keys != NULL &&
		    preview_keys(keys,
			(size_t)(preview[2] > 6 ? preview[2] - 6 : 1)) == -1)
			return 2;
		check_immutable();
		return fwrite(sink, 1, sink_length, stdout) == sink_length ? 0 :
									     1;
	}
	if (!self_test) {
		printf("# UI-only %s; sizeof source=%zu ASN=%zu snapshot=%zu; "
		       "sources=%d ASNs=%d countries=%d\n",
		    BENCH_VARIANT, sizeof(struct live_source),
		    sizeof(struct live_asn), sizeof(fixture), BENCH_SOURCES,
		    BENCH_ASNS, BENCH_COUNTRIES);
		printf("# Real caller build/finalize/write-copy-sink; no "
		       "warmup or skipped ASN sort; max %d frames\n",
		    BENCH_FRAMES);
		printf("# Fixture data=%llu mode3=%llu intervals=%llu "
		       "start_ns=%llu asof_ns=%llu QPS=%.3f model=ready\n",
		    (unsigned long long)fixture.requests,
		    (unsigned long long)fixture.mode3_requests,
		    (unsigned long long)fixture.intervals,
		    (unsigned long long)fixture.start_ns,
		    (unsigned long long)fixture.asof_ns, 12345.625);
		puts("# ASN comparison-counter trampoline is identical in both "
		     "builds; validation is outside timing");
		puts("# p95 is nearest-rank; small per-case samples are "
		     "deliberately bounded, not a tail certification");
		puts("variant,page,view,mode,width,height,samples,mean_us,p95_"
		     "us,max_us,output_bytes,visible_lines,max_columns,asn_"
		     "sorts,asn_comparisons,bpf_stats_calls");
	}
	for (v = 0; v < view_count; v++)
		for (mode = 0; mode < 2; mode++)
			for (d = 0; d < sizeof(sizes) / sizeof(sizes[0]);
			    d++) {
				struct samples samples = {{0}, 0, 0};
				size_t bytes = 0, lines = 0, columns = 0,
				       sorts = 0, comparisons = 0, stats = 0;
				select_view(&views[v]);
				output_mode =
				    mode == 0 ? OUTPUT_PLAIN : OUTPUT_AUTO;
				live_stdout_tty = 1;
				live_stdin_tty = 0;
				test_view.environment.width = sizes[d][0];
				test_view.environment.height = sizes[d][1];
				terminal_size_initialized = 1;
				resize_requested = 0;
#ifdef UI_PRESENTATION_H
				ui_context.monochrome = 0;
#endif
				for (size_t i = 0; i < iterations; i++) {
					int same_cache = i != 0 &&
					    ui_context.sort_cache_count ==
						BENCH_ASNS;
					if (same_cache)
						memcpy(cache_before,
						    ui_context.sort_cache,
						    sizeof(cache_before));
					sink_length = sink_writes = asn_sorts =
					    asn_comparisons = bpf_calls = 0;
					uint64_t start = timer_ns();
					bench_render();
					uint64_t duration = timer_ns() - start;
					assert(rendered++ < BENCH_FRAMES &&
					    sink_writes == 1 &&
					    sink_length != 0);
					if (byte_fixture != NULL) {
						uint64_t length = sink_length;
						assert(fwrite(&length,
							   sizeof(length), 1,
							   byte_fixture) == 1);
						assert(
						    fwrite(sink, 1, sink_length,
							byte_fixture) ==
						    sink_length);
					}
					size_t max_columns,
					    rows = visible_rows(&max_columns);
					if (mode == 0)
						assert(strchr(sink, '\033') ==
						    NULL);
					else
						assert(strncmp(sink,
							   "\033[2J\033[H",
							   7) == 0);
					int asn_render =
					    views[v].page == UI_PAGE_NETWORKS &&
					    views[v].view != 9;
					assert(asn_sorts == (size_t)asn_render);
					if (asn_render) {
						assert(asn_comparisons >=
							BENCH_ASNS &&
						    ui_context
							    .sort_cache_count ==
							BENCH_ASNS);
						for (j = 0;
						    j < BENCH_ASNS; j++) {
							size_t original =
							    (size_t)(ui_context
									 .sort_cache
									     [j]
									 .asn -
								64512) *
							    973 % BENCH_ASNS;
							assert(
							    memcmp(
								&ui_context
								    .sort_cache
									[j],
								&asn_rows
								    [original],
								sizeof(asn_rows
									[0])) ==
							    0);
							if (j != 0)
								assert(
								    ui_context_network_order(
									&ui_context,
									&ui_context
									    .sort_cache
										[j -
										    1],
									&ui_context
									    .sort_cache
										[j]) <=
								    0);
						}
					}
					if (same_cache)
						assert(
						    memcmp(cache_before,
							ui_context.sort_cache,
							sizeof(cache_before)) ==
						    0);
					assert(bpf_calls == 0);
					check_immutable();
					if (i != 0) {
						assert(bytes == sink_length &&
						    lines == rows &&
						    columns == max_columns);
						assert(memcmp(sink, sink_before,
							   sink_length) == 0);
					} else
						memcpy(sink_before, sink,
						    sink_length);
					bytes = sink_length;
					lines = rows;
					columns = max_columns;
					sorts += asn_sorts;
					comparisons += asn_comparisons;
					stats += bpf_calls;
					samples.ns[samples.count++] = duration;
					samples.sum += duration;
					struct samples *page =
					    &page_samples[views[v].page - 1];
					page->ns[page->count++] = duration;
					page->sum += duration;
					if (v < UI_PAGE_COUNT) {
						struct samples *primary =
						    &primary_samples
							[views[v].page - 1];
						primary->ns[primary->count++] =
						    duration;
						primary->sum += duration;
					}
				}
				if (!self_test) {
					printf("%s,%d,%s,%s,%d,%d,%zu,",
					    BENCH_VARIANT, views[v].page,
					    views[v].name,
					    mode == 0 ? "plain" :
							"ansi-no-color",
					    test_view.environment.width,
					    test_view.environment.height,
					    samples.count);
					print_times(&samples);
					printf(",%zu,%zu,%zu,%zu,%zu,%zu\n",
					    bytes, lines, columns, sorts,
					    comparisons, stats);
				}
			}
	check_immutable();
	if (!self_test)
		for (int page = 0; page < UI_PAGE_COUNT; page++) {
			printf("# page=%d frames=%zu mean_us,p95_us,max_us=",
			    page + 1, page_samples[page].count);
			print_times(&page_samples[page]);
			putchar('\n');
			printf("# primary-page=%d frames=%zu "
			       "mean_us,p95_us,max_us=",
			    page + 1, primary_samples[page].count);
			print_times(&primary_samples[page]);
			putchar('\n');
		}
	printf("# %s %s: %zu frames; "
	       "counters/snapshot/source/ASN/cached-order/QPS immutable; no "
	       "capture or DB exercised\n",
	    BENCH_VARIANT, self_test ? "self-test passed" : "benchmark passed",
	    rendered);
	/*
	 * Do not call application cleanup: the source-store fields are
	 * telemetry, not allocated records. Only the real renderer's owned ASN
	 * cache is freed.
	 */

	free(ui_context.sort_cache);
	ui_context.sort_cache = NULL;
	if (byte_fixture != NULL)
		assert(fclose(byte_fixture) == 0);
	return 0;
}
