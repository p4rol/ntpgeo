#include <assert.h>
#include <stdlib.h>
#include <time.h>

/* Build this identical harness in the candidate and an ae2abd2 git archive.
 * Only print_live_countries runs: no CLI, callback, worker, source census,
 * capture handle acquisition, database, GeoIP lookup, or network operation.
 * The timed boundary includes locks/copies, normal ASN copy+sort, frame build,
 * the implementation's final clipping/styling, and frame_write to a copy sink.
 */
static int bench_clock_gettime(clockid_t, struct timespec *);
static time_t bench_time(time_t *);
static void bench_qsort(void *, size_t, size_t, int (*)(const void *, const void *));
#define main ntpgeo_application_main
#define pcap_stats bench_pcap_stats
#define write bench_write
#define isatty bench_isatty
#define ioctl bench_ioctl
#define clock_gettime bench_clock_gettime
#define time bench_time
#define qsort bench_qsort
#include "../ntpgeo.c"
#undef qsort
#undef time
#undef clock_gettime
#undef ioctl
#undef isatty
#undef write
#undef pcap_stats
#undef main

_Static_assert(sizeof(struct live_source) == 744, "source footprint changed");
_Static_assert(sizeof(struct live_asn) == 296, "ASN footprint changed");
_Static_assert(sizeof(struct phase4_stats) == 2704, "protocol footprint changed");
_Static_assert(sizeof(struct analysis_result) == 47616, "snapshot footprint changed");

#define BENCH_SOURCES 1024
#define BENCH_ASNS 1000
#define BENCH_COUNTRIES 16
#define BENCH_FRAMES 1000
#define BENCH_WALL ((time_t)1760000000)
#define BENCH_START UINT64_C(1000000000)
#define BENCH_ASOF UINT64_C(3601000000000)
#define BENCH_NOW (BENCH_ASOF + UINT64_C(250000000))

#ifdef UI_PRESENTATION_H
#define BENCH_VARIANT "candidate"
#else
#define BENCH_VARIANT "ae2abd2"
#endif

static struct analysis_result fixture, fixture_before;
static struct live_source source_rows[BENCH_SOURCES], sources_before[BENCH_SOURCES];
static struct live_asn asn_rows[BENCH_ASNS], asns_before[BENCH_ASNS];
static struct live_asn cache_before[BENCH_ASNS];
static struct capture_schedule schedule_before;
static struct source_store store_before;
static struct phase4_stats phase_before;
static uint64_t counts_before[32], gaps_before[8], phase_gaps_before[5];
static char sink[65536], sink_before[65536];
static size_t sink_length, sink_writes, asn_sorts, asn_comparisons, bpf_calls;
static int (*asn_comparator)(const void *, const void *);
static unsigned int tty_calls, ioctl_calls;

static int
bench_clock_gettime(clockid_t id, struct timespec *ts)
{
	assert(id == CLOCK_MONOTONIC || id == CLOCK_REALTIME);
	uint64_t ns = id == CLOCK_MONOTONIC ? BENCH_NOW : (uint64_t)BENCH_WALL * UINT64_C(1000000000);
	ts->tv_sec = (time_t)(ns / UINT64_C(1000000000));
	ts->tv_nsec = (long)(ns % UINT64_C(1000000000));
	return 0;
}

static time_t
bench_time(time_t *value)
{
	if (value != NULL) *value = BENCH_WALL;
	return BENCH_WALL;
}

int
bench_isatty(int fd)
{
	assert(fd == STDIN_FILENO || fd == STDOUT_FILENO);
	tty_calls++;
	return 1;
}

int
bench_ioctl(int fd, unsigned long request, ...)
{
	va_list ap;
	assert(fd == STDOUT_FILENO && request == TIOCGWINSZ);
	ioctl_calls++;
	va_start(ap, request);
	struct winsize *ws = va_arg(ap, struct winsize *);
	va_end(ap);
	memset(ws, 0, sizeof(*ws));
	ws->ws_col = (unsigned short)terminal_width;
	ws->ws_row = (unsigned short)terminal_height;
	return 0;
}

ssize_t
bench_write(int fd, const void *data, size_t length)
{
	assert(fd == STDOUT_FILENO && length < sizeof(sink) - sink_length);
	memcpy(sink + sink_length, data, length);
	sink_length += length;
	sink[sink_length] = '\0';
	sink_writes++;
	return (ssize_t)length;
}

int
bench_pcap_stats(pcap_t *handle, struct pcap_stat *stats)
{
	/* A sentinel only, never dereferenced or passed to a real pcap function. */
	assert(handle == (pcap_t *)&fixture);
	bpf_calls++;
	memset(stats, 0, sizeof(*stats));
	stats->ps_recv = 1234567;
	return 0;
}

static int
bench_asn_compare(const void *a, const void *b)
{
	asn_comparisons++;
	return asn_comparator(a, b);
}

static void
bench_qsort(void *base, size_t count, size_t size, int (*compare)(const void *, const void *))
{
	if (compare == cmp_asn_desc) {
		assert(count == BENCH_ASNS && size == sizeof(struct live_asn));
		asn_sorts++;
		asn_comparator = compare;
		qsort(base, count, size, bench_asn_compare);
	} else qsort(base, count, size, compare);
}

static uint64_t
timer_ns(void)
{
	struct timespec ts;
	/* Outside the include macros: real time measures a deterministic UI clock. */
	assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
	return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static void
count_snapshot(uint64_t out[32])
{
	const uint64_t values[] = {
		packets_seen, packets_ntp, packets_accounted, packets_accounting_failed,
		packets_ipv4, packets_ipv6, live_unknown, live_source_count,
		live_tracked_packets, ntp_data, ntp_control, ntp_private, ntp_invalid,
		ntp_truncated, ntp_requests, source_tracking_alloc_failures, asn_unknown,
		asn_tracking_alloc_failures, packets_parse_rejected, packets_ignored,
		parse_capture_truncated, live_interval_count, live_asn_count,
		poll_queue_count, db_queue_count, db_jobs_dropped, db_packets_lost,
		flush_successes, flush_failures, capture_dispatches, capture_full_batches,
		capture_start_ns
	};
	_Static_assert(sizeof(values) == 32 * sizeof(uint64_t), "count snapshot size");
	memcpy(out, values, sizeof(values));
}

static void
fixture_init(void)
{
	static const char *const codes[BENCH_COUNTRIES] = {
		"US", "DE", "GB", "NO", "JP", "FR", "CA", "AU",
		"NL", "SE", "CH", "IN", "BR", "ZA", "SG", "??"
	};
	static const uint64_t requests[] = {1, 4, 12, 64, 512, 2048, 16384};
	fixture.sources = source_rows; fixture.source_count = BENCH_SOURCES;
	fixture.source_total = BENCH_SOURCES;
	fixture.asns = asn_rows; fixture.asn_count = fixture.asn_total = BENCH_ASNS;
	fixture.start_ns = BENCH_START; fixture.asof_ns = BENCH_ASOF;
	fixture.completed_at = BENCH_WALL - 1; fixture.duration_ms = 2.75;
	fixture.country_count = BENCH_COUNTRIES;
	for (size_t i = 0; i < BENCH_COUNTRIES; i++)
		strlcpy(fixture.countries[i].code, codes[i], CODELEN);
	for (size_t i = 0; i < BENCH_ASNS; i++) {
		asn_rows[i].asn = (uint32_t)(64512 + i * 37 % BENCH_ASNS);
		strlcpy(asn_rows[i].country, codes[i % BENCH_COUNTRIES], sizeof(asn_rows[i].country));
		snprintf(asn_rows[i].org, sizeof(asn_rows[i].org), "Fixture network %04zu transit and access organization", i);
	}
	for (size_t i = 0; i < BENCH_SOURCES; i++) {
		struct live_source *src = &source_rows[i];
		struct live_asn *asn = &asn_rows[i % BENCH_ASNS];
		struct mem_country *country = &fixture.countries[i % BENCH_COUNTRIES];
		struct obs_country *geo = &fixture.country_stats[i % BENCH_COUNTRIES];
		unsigned int v = (unsigned int)(i % 4 + 1), s = (unsigned int)(i % 17);
		uint64_t req = requests[i % OBS_REQUEST_BUCKETS];
		int bucket = obs_request_bucket(req), bin = (int)(i % POLL_BINS);
		double interval = bin == 0 ? 4.0 : poll_upper[bin - 1];
		src->used = 1; src->family = i % 3 ? AF_INET : AF_INET6;
		if (src->family == AF_INET)
			snprintf(src->text, sizeof(src->text), "198.18.%zu.%zu", i / 256, i % 256);
		else snprintf(src->text, sizeof(src->text), "2001:db8:abcd:1234::%zx", i + 1);
		assert(inet_pton(src->family, src->text, src->family == AF_INET ?
		    (void *)&src->addr4 : (void *)&src->addr6) == 1);
		strlcpy(src->country, country->code, sizeof(src->country));
		src->asn = asn->asn; strlcpy(src->asn_org, asn->org, sizeof(src->asn_org));
		strlcpy(src->asn_country, asn->country, sizeof(src->asn_country));
		src->packets = req + req / 3; src->requests_mode3 = req;
		src->first_tick = 1; src->last_tick = BENCH_ASOF / UINT64_C(1000000000);
		src->first_seen = BENCH_WALL - 3600; src->last_seen = BENCH_WALL - (time_t)(i % 60);
		src->version_mask = src->minute_version_mask = (unsigned char)(1U << (v - 1));
		src->top_heap_index = SIZE_MAX;
		src->interval_count = req >= 5 ? req - 1 : 0;
		src->interval_hist[bin] = src->interval_count;
		src->interval_sum = (double)src->interval_count * interval;
		src->interval_min = src->interval_max = interval;
		fixture.requests += src->packets; fixture.mode3_requests += req;
		fixture.intervals += src->interval_count; fixture.interval_sum += src->interval_sum;
		fixture.hist[bin] += src->interval_count;
		fixture.request_buckets[bucket]++; fixture.bucket_requests[bucket] += req;
		fixture.bucket_packets[bucket] += src->packets;
		fixture.lifetime[obs_lifetime_bucket(3600)]++;
		country->total += src->packets;
		if (src->family == AF_INET) { country->v4 += src->packets; fixture.live_v4 += src->packets; }
		else { country->v6 += src->packets; fixture.live_v6 += src->packets; }
		if (strcmp(src->country, "??") == 0) fixture.live_unknown += src->packets;
		geo->sources++; geo->requests_mode3 += req;
		geo->versions.sources[v]++; geo->versions.packets[v] += src->packets;
		geo->validation.outcomes[0] += src->packets;
		asn->sources++; asn->active5++; asn->packets += src->packets;
		asn->versions.sources[v]++; asn->versions.packets[v] += src->packets;
		asn->validation.outcomes[0] += src->packets;
		fixture.phase4.population.only[v]++; fixture.phase4.population.distinct[v]++;
		fixture.phase4.population.tracked_packets[v] += src->packets;
		fixture.phase4.header_versions[v] += src->packets;
		fixture.phase4.header_modes[3] += req;
		fixture.phase4.header_modes[4] += src->packets - req;
		fixture.phase4.data_strata[s] += src->packets;
		fixture.phase4.cross.version_mode[v][3] += req;
		fixture.phase4.cross.version_mode[v][4] += src->packets - req;
		fixture.phase4.cross.stratum_mode[s][3] += req;
		fixture.phase4.cross.stratum_mode[s][4] += src->packets - req;
		fixture.phase4.cross.stratum_version[s][v] += src->packets;
		if (src->interval_count >= 4) for (int c = 0; c < POLL_COHORTS; c++) {
			fixture.polling.votes[c][bin]++;
			fixture.polling.common[c][i % (POLL_COMMON + 1)]++;
			fixture.polling.requests[c] += req;
			fixture.polling.intervals[c] += src->interval_count;
		}
	}
	/* Sort only the prebuilt source fixture. ASN input remains intentionally
	 * unsorted; the real renderer recopies and sorts all 1000 rows every time. */
	qsort(source_rows, BENCH_SOURCES, sizeof(source_rows[0]), cmp_source_desc);
	fixture.active = BENCH_SOURCES;
	for (int w = 0; w < OBS_WINDOWS; w++) {
		fixture.active_windows[w] = BENCH_SOURCES;
		fixture.departed_windows[w] = (uint64_t)(w + 1) * 7;
	}
	fixture.rates[0].total = fixture.mode3_requests;
	fixture.rates[1].total = fixture.requests;
	for (int r = 0; r < 2; r++) {
		fixture.rates[r].current_count = (uint64_t)(r + 1) * 2500;
		for (int w = 0; w < 3; w++)
			fixture.rates[r].counts[w] = fixture.rates[r].current_count * obs_windows[w];
		fixture.rates[r].peak_minute = fixture.rates[r].current_count * 70;
		fixture.rates[r].peak_tick = 1200;
	}
	fixture.source_concentration_ready = 1; fixture.source_concentration_mask = 0x3f;
	static const size_t ranks[] = {1, 5, 10, 100, 1000, 1024};
	for (size_t r = 0; r < 6; r++) for (size_t i = 0; i < ranks[r]; i++)
		fixture.source_concentration[r] += source_rows[i].packets;
	/* Presentation-only concentration metadata, derived from the same rows. */
	struct live_asn ordered[BENCH_ASNS];
	memcpy(ordered, asn_rows, sizeof(ordered));
	qsort(ordered, BENCH_ASNS, sizeof(ordered[0]), cmp_asn_packets);
	for (int r = 0; r < 3; r++) for (int i = 0; i < (r == 0 ? 1 : r == 1 ? 5 : 10); i++)
		fixture.asn_concentration[r] += ordered[i].packets;
	struct mem_country countries[BENCH_COUNTRIES];
	memcpy(countries, fixture.countries, sizeof(countries));
	for (size_t i = 0; i < BENCH_COUNTRIES; i++) for (size_t j = i + 1; j < BENCH_COUNTRIES; j++)
		if (countries[j].total > countries[i].total) {
			struct mem_country swap = countries[i]; countries[i] = countries[j]; countries[j] = swap;
		}
	for (int i = 0; i < 5; i++) {
		fixture.country_top5 += countries[i].total;
		if (i < 2) fixture.country_top2 += countries[i].total;
	}
	fixture.polling.observations = fixture.mode3_requests;
	fixture.polling.client_sources = fixture.polling.first = BENCH_SOURCES;
	fixture.polling.analyzed_sources = BENCH_SOURCES;
	fixture.polling.inferred_asof_ns = fixture.polling.observed_asof_ns = BENCH_ASOF;
	fixture.phase4.data = fixture.phase4.accounted = fixture.requests;
	fixture.phase4.mode3 = fixture.mode3_requests;
	fixture.phase4.ipv4 = fixture.live_v4; fixture.phase4.ipv6 = fixture.live_v6;
	fixture.phase4.control = 123; fixture.phase4.private = 77;
	fixture.phase4.invalid = 19; fixture.phase4.truncated = 11;
	fixture.phase4.recognized = fixture.phase4.seen = fixture.requests + 230;
	fixture.phase4.header_versions[4] += 200;
	fixture.phase4.header_modes[6] = 123; fixture.phase4.header_modes[7] = 77;
	const uint64_t outcomes[] = {fixture.requests, 123, 77, 19, 11};
	for (int kind = 0; kind < ATTR_KINDS; kind++)
		memcpy(fixture.phase4.attributed[kind].outcomes, outcomes, sizeof(outcomes));
	for (int i = 1; i < VALIDATION_OUTCOMES; i++) {
		fixture.country_stats[0].validation.outcomes[i] = outcomes[i];
		asn_rows[0].validation.outcomes[i] = outcomes[i];
	}
	memcpy(live_mem, fixture.countries, sizeof(live_mem));
	memcpy(live_country_stats, fixture.country_stats, sizeof(live_country_stats));
	live_phase4 = fixture.phase4; live_polling = fixture.polling;
	packets_seen = packets_ntp = fixture.phase4.seen;
	packets_accounted = ntp_data = live_tracked_packets = fixture.requests;
	packets_ipv4 = fixture.live_v4; packets_ipv6 = fixture.live_v6;
	live_unknown = fixture.live_unknown; ntp_requests = fixture.mode3_requests;
	ntp_control = 123; ntp_private = 77; ntp_invalid = 19; ntp_truncated = 11;
	ntp_invalid_version = 9; ntp_invalid_mode = 10; ntp_short_header = 11;
	memcpy(ntp_versions, fixture.phase4.header_versions, sizeof(ntp_versions));
	memcpy(ntp_modes, fixture.phase4.header_modes, sizeof(ntp_modes));
	memcpy(ntp_strata, fixture.phase4.data_strata, sizeof(ntp_strata));
	live_source_store.count = BENCH_SOURCES; live_source_store.capacity = 2048;
	live_source_store.blocks = BENCH_SOURCES / SOURCE_STORE_BLOCK;
	live_source_store.index_bytes = 2048 * sizeof(void *);
	live_asn_count = BENCH_ASNS; live_interval_count = fixture.intervals;
	capture_start_ns = BENCH_START; capture_schedule.instant_qps = 12345.625;
	capture_schedule.rate_time = BENCH_ASOF; capture_schedule.rate_total = fixture.requests;
	capture_schedule.service_deadline = BENCH_NOW; capture_schedule.redraw_deadline = BENCH_NOW;
	capture_selectable_fd = 7; capture_dlt = DLT_EN10MB; capture_filter_installed = 1;
	capture_effective_buffer = DEFAULT_BPF_BUFFER; capture_wait_timeout_ms = 100;
	capture_dispatches = 123456; capture_full_batches = 123;
	capture_max_gap_ns = 62000000; capture_max_duration_ns = 3000000;
	capture_batch_ms = 2; capture_lag_ms = 0.125; capture_max_lag_ms = 4.25;
	analysis_last_completed = fixture.completed_at; analysis_last_ms = fixture.duration_ms;
	analysis_highwater_ms = 7.25; analysis_age_highwater = 10;
	db_last_flush_ms = 2; db_flush_highwater_ms = 7; flush_successes = 12;
	published_analysis = &fixture; pcap_handle = (pcap_t *)&fixture;
	assert(db == NULL && !mmdb_opened && !workers_stop);
	fixture_before = fixture; schedule_before = capture_schedule;
	store_before = live_source_store; phase_before = live_phase4;
	memcpy(sources_before, source_rows, sizeof(source_rows));
	memcpy(asns_before, asn_rows, sizeof(asn_rows));
	count_snapshot(counts_before); accounting_discrepancies(gaps_before);
	phase4_discrepancies(phase_gaps_before);
	for (int i = 0; i < 8; i++) assert(gaps_before[i] == 0);
	for (int i = 0; i < 5; i++) assert(phase_gaps_before[i] == 0);
	assert(association_evaluate(&fixture.polling, BENCH_START, BENCH_ASOF,
	    BENCH_NOW, 0).status == ASSOCIATION_READY);
}

static void
check_immutable(void)
{
	uint64_t counts[32], gaps[8], phase_gaps[5];
	count_snapshot(counts); accounting_discrepancies(gaps); phase4_discrepancies(phase_gaps);
	assert(memcmp(counts, counts_before, sizeof(counts)) == 0);
	assert(memcmp(gaps, gaps_before, sizeof(gaps)) == 0);
	assert(memcmp(phase_gaps, phase_gaps_before, sizeof(phase_gaps)) == 0);
	assert(memcmp(&fixture, &fixture_before, sizeof(fixture)) == 0);
	assert(memcmp(source_rows, sources_before, sizeof(source_rows)) == 0);
	assert(memcmp(asn_rows, asns_before, sizeof(asn_rows)) == 0);
	assert(memcmp(&capture_schedule, &schedule_before, sizeof(schedule_before)) == 0);
	assert(memcmp(&live_source_store, &store_before, sizeof(store_before)) == 0);
	assert(memcmp(&live_phase4, &phase_before, sizeof(phase_before)) == 0);
	assert(memcmp(ntp_versions, fixture.phase4.header_versions, sizeof(ntp_versions)) == 0);
	assert(memcmp(ntp_modes, fixture.phase4.header_modes, sizeof(ntp_modes)) == 0);
	assert(memcmp(ntp_strata, fixture.phase4.data_strata, sizeof(ntp_strata)) == 0);
	assert(memcmp(live_mem, fixture.countries, sizeof(live_mem)) == 0);
	assert(memcmp(live_country_stats, fixture.country_stats, sizeof(live_country_stats)) == 0);
	assert(memcmp(&live_polling, &fixture.polling, sizeof(live_polling)) == 0);
	assert(db == NULL && !mmdb_opened && pcap_handle == (pcap_t *)&fixture);
	assert(analysis_age_highwater == 10 && tty_calls == 0 && ioctl_calls == 0);
}

struct bench_view { int page, view; const char *name; };
static const struct bench_view views[] = {
	{1,0,"summary"}, {2,0,"networks"}, {3,0,"protocol"}, {4,0,"health"}, {5,0,"population"},
	{1,1,"rates"}, {1,2,"country-versions"}, {1,3,"country-validation"},
	{2,1,"asn-versions"}, {2,2,"asn-validation"},
	{3,1,"version-mode"}, {3,2,"stratum-mode"}, {3,3,"stratum-version"},
	{5,1,"buckets"}, {5,2,"poll-observed"}, {5,3,"poll-inferred"}, {5,4,"model"},
#ifdef UI_PRESENTATION_H
	{1,4,"diagnostics"}, {1,5,"source-detail"}, {1,6,"country-detail"},
	{2,3,"asn-detail"}, {3,4,"protocol-detail"}, {4,1,"health-detail"}, {5,5,"methods"},
	{1,9,"help"}, {2,9,"help"}, {3,9,"help"}, {4,9,"help"}, {5,9,"help"},
	{2,4,"sort-packets"}, {2,5,"sort-share"}, {2,6,"sort-active5"}, {2,7,"sort-pkt-src"},
#endif
};

static void
select_view(const struct bench_view *view)
{
	live_page = view->page;
	country_view = traffic_rates_view = asn_view = ntp_view = 0;
	population_bucket_view = population_poll_view = population_model_view = 0;
	asn_sort_mode = ASN_SORT_SOURCES;
	if (view->page == 1) {
		traffic_rates_view = view->view == 1;
		country_view = view->view == 2 ? 1 : view->view == 3 ? 2 : 0;
	} else if (view->page == 2 && view->view <= 2) asn_view = view->view;
	else if (view->page == 3 && view->view <= 3) ntp_view = view->view;
	else if (view->page == 5) {
		population_bucket_view = view->view == 1;
		population_poll_view = view->view == 2 ? 1 : view->view == 3 ? 2 : 0;
		population_model_view = view->view == 4;
	}
#ifdef UI_PRESENTATION_H
	traffic_detail_view = view->page == 1 && view->view >= 4 && view->view <= 6 ? view->view - 3 : 0;
	asn_detail_visible = view->page == 2 && view->view == 3;
	ntp_detail_visible = view->page == 3 && view->view == 4;
	health_detail_visible = view->page == 4 && view->view == 1;
	population_detail_visible = view->page == 5 && view->view == 5;
	live_help_visible = view->view == 9;
	traffic_detail_offset = asn_row_offset = asn_detail_scroll = 0;
	ntp_row_offset = ntp_col_offset = health_row_offset = population_row_offset = 0;
	if (view->page == 2 && view->view >= 4 && view->view <= 7) {
		static const enum asn_sort_mode sorts[] = {ASN_SORT_PACKETS, ASN_SORT_SHARE, ASN_SORT_ACTIVE5, ASN_SORT_PACKET_SOURCE};
		asn_sort_mode = sorts[view->view - 4];
	}
#endif
}

static size_t
visible_rows(size_t *max_columns)
{
	size_t rows = 0, columns = 0;
	*max_columns = 0;
	for (size_t i = 0; i < sink_length; i++) {
		unsigned char ch = (unsigned char)sink[i];
		if (ch == 0x1b) {
			assert(i + 1 < sink_length && sink[++i] == '[');
			while (++i < sink_length && ((sink[i] >= '0' && sink[i] <= '9') || sink[i] == ';')) {}
			/* Both measured modes are monochrome, so no SGR is permitted. */
			assert(i < sink_length && (sink[i] == 'H' || sink[i] == 'J'));
		} else if (ch == '\n') {
			if (columns > *max_columns) *max_columns = columns;
			rows++; columns = 0;
		} else { assert(ch >= 0x20 && ch <= 0x7e); columns++; }
	}
	assert(columns == 0 && rows > 0);
#ifdef UI_PRESENTATION_H
	assert(*max_columns <= (size_t)terminal_width && rows == (size_t)terminal_height - 1);
#endif
	return rows;
}

static int
compare_ns(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
	return x > y ? 1 : x < y ? -1 : 0;
}

struct samples { uint64_t ns[BENCH_FRAMES], sum; size_t count; };
static struct samples page_samples[5];
static struct samples primary_samples[5];

static void
print_times(struct samples *samples)
{
	qsort(samples->ns, samples->count, sizeof(samples->ns[0]), compare_ns);
	size_t p95 = (samples->count * 95 + 99) / 100 - 1;
	printf("%.3f,%.3f,%.3f", (double)samples->sum / (double)samples->count / 1000.0,
	    (double)samples->ns[p95] / 1000.0, (double)samples->ns[samples->count - 1] / 1000.0);
}

int
main(int argc, char **argv)
{
	static const int sizes[][2] = {{80,24}, {100,30}, {120,40}, {160,45}, {200,60}};
	int self_test = 0, extended = 0;
	unsigned long preview[3] = {0};
	size_t iterations = 0, rendered = 0;
	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--self-test") == 0) self_test = extended = 1;
		else if (strcmp(argv[i], "--extended") == 0) extended = 1;
		else if (strcmp(argv[i], "--preview") == 0 && i + 3 < argc) {
			for (size_t j = 0; j < 3; j++) {
				char *end;
				errno = 0;
				preview[j] = strtoul(argv[++i], &end, 10);
				if (errno != 0 || *end != '\0') return 2;
			}
			if (preview[0] < 1 || preview[0] > 5 || preview[1] < 20 ||
			    preview[1] > 512 || preview[2] < 12 || preview[2] > 128) return 2;
		}
		else if (strcmp(argv[i], "--iterations") == 0 && i + 1 < argc) {
			char *end; unsigned long value = strtoul(argv[++i], &end, 10);
			if (*end != '\0' || value == 0 || value > BENCH_FRAMES) return 2;
			iterations = (size_t)value;
		} else {
			fprintf(stderr, "usage: %s [--self-test | --extended] [--iterations N] [--preview PAGE COLS ROWS]\n", argv[0]);
			return 2;
		}
	}
	size_t view_count = extended ? sizeof(views) / sizeof(views[0]) : 17;
	if (iterations == 0) iterations = self_test ? 1 : extended ? 3 : 5;
	if (iterations > BENCH_FRAMES / (view_count * 10)) {
		fprintf(stderr, "aggregate frame limit %d; maximum iterations %zu\n",
		    BENCH_FRAMES, BENCH_FRAMES / (view_count * 10));
		return 2;
	}
	assert(setenv("TZ", "UTC", 1) == 0 && setenv("TERM", "xterm", 1) == 0);
	assert(setenv("NO_COLOR", "1", 1) == 0); tzset();
	fixture_init();
	if (preview[0] != 0) {
		struct bench_view view = {(int)preview[0], 0, "preview"};
		select_view(&view);
		output_mode = OUTPUT_PLAIN;
		live_stdout_tty = 1; live_stdin_tty = 0;
		terminal_width = (int)preview[1]; terminal_height = (int)preview[2];
		terminal_size_initialized = 1; resize_requested = 0;
		sink_length = sink_writes = asn_sorts = asn_comparisons = bpf_calls = 0;
		print_live_countries();
		check_immutable();
		return fwrite(sink, 1, sink_length, stdout) == sink_length ? 0 : 1;
	}
	if (!self_test) {
		printf("# UI-only %s; sizeof source=%zu ASN=%zu snapshot=%zu; sources=%d ASNs=%d countries=%d\n",
		    BENCH_VARIANT, sizeof(struct live_source), sizeof(struct live_asn), sizeof(fixture),
		    BENCH_SOURCES, BENCH_ASNS, BENCH_COUNTRIES);
		printf("# Real caller build/finalize/write-copy-sink; no warmup or skipped ASN sort; max %d frames\n", BENCH_FRAMES);
		printf("# Fixture data=%llu mode3=%llu intervals=%llu start_ns=%llu asof_ns=%llu QPS=%.3f model=ready\n",
		    (unsigned long long)fixture.requests, (unsigned long long)fixture.mode3_requests,
		    (unsigned long long)fixture.intervals, (unsigned long long)fixture.start_ns,
		    (unsigned long long)fixture.asof_ns, capture_schedule.instant_qps);
		puts("# ASN comparison-counter trampoline is identical in both builds; validation is outside timing");
		puts("# p95 is nearest-rank; small per-case samples are deliberately bounded, not a tail certification");
		puts("variant,page,view,mode,width,height,samples,mean_us,p95_us,max_us,output_bytes,visible_lines,max_columns,asn_sorts,asn_comparisons,bpf_stats_calls");
	}
	for (size_t v = 0; v < view_count; v++) for (int mode = 0; mode < 2; mode++)
	    for (size_t d = 0; d < sizeof(sizes) / sizeof(sizes[0]); d++) {
		struct samples samples = {{0},0,0};
		size_t bytes = 0, lines = 0, columns = 0, sorts = 0, comparisons = 0, stats = 0;
		select_view(&views[v]);
		output_mode = mode == 0 ? OUTPUT_PLAIN : OUTPUT_AUTO;
		live_stdout_tty = 1; live_stdin_tty = 0;
		terminal_width = sizes[d][0]; terminal_height = sizes[d][1];
		terminal_size_initialized = 1; resize_requested = 0;
#ifdef UI_PRESENTATION_H
		live_monochrome = 0;
#endif
		for (size_t i = 0; i < iterations; i++) {
			int same_cache = i != 0 && cached_asn_count == BENCH_ASNS;
			if (same_cache) memcpy(cache_before, cached_asns, sizeof(cache_before));
			sink_length = sink_writes = asn_sorts = asn_comparisons = bpf_calls = 0;
			uint64_t start = timer_ns();
			print_live_countries();
			uint64_t duration = timer_ns() - start;
			assert(rendered++ < BENCH_FRAMES && sink_writes == 1 && sink_length != 0);
			size_t max_columns, rows = visible_rows(&max_columns);
			if (mode == 0) assert(strchr(sink, '\033') == NULL);
			else assert(strncmp(sink, "\033[H\033[J", 6) == 0);
			int asn_render = views[v].page == 2 && views[v].view != 9;
			assert(asn_sorts == (size_t)asn_render);
			if (asn_render) {
				assert(asn_comparisons >= BENCH_ASNS && cached_asn_count == BENCH_ASNS);
				for (size_t j = 0; j < BENCH_ASNS; j++) {
					size_t original = (size_t)(cached_asns[j].asn - 64512) * 973 % BENCH_ASNS;
					assert(memcmp(&cached_asns[j], &asn_rows[original], sizeof(asn_rows[0])) == 0);
					if (j != 0) assert(cmp_asn_desc(&cached_asns[j - 1], &cached_asns[j]) <= 0);
				}
			}
			if (same_cache) assert(memcmp(cache_before, cached_asns, sizeof(cache_before)) == 0);
			assert(bpf_calls == (size_t)(views[v].page == 4 && views[v].view != 9));
			check_immutable();
			if (i != 0) {
				assert(bytes == sink_length && lines == rows && columns == max_columns);
				assert(memcmp(sink, sink_before, sink_length) == 0);
			} else memcpy(sink_before, sink, sink_length);
			bytes = sink_length; lines = rows; columns = max_columns;
			sorts += asn_sorts; comparisons += asn_comparisons; stats += bpf_calls;
			samples.ns[samples.count++] = duration; samples.sum += duration;
			struct samples *page = &page_samples[views[v].page - 1];
			page->ns[page->count++] = duration; page->sum += duration;
			if (v < 5) {
				struct samples *primary = &primary_samples[views[v].page - 1];
				primary->ns[primary->count++] = duration; primary->sum += duration;
			}
		}
		if (!self_test) {
			printf("%s,%d,%s,%s,%d,%d,%zu,", BENCH_VARIANT, views[v].page, views[v].name,
			    mode == 0 ? "plain" : "ansi-no-color", terminal_width, terminal_height, samples.count);
			print_times(&samples);
			printf(",%zu,%zu,%zu,%zu,%zu,%zu\n", bytes, lines, columns, sorts, comparisons, stats);
		}
	}
	check_immutable();
	if (!self_test) for (int page = 0; page < 5; page++) {
		printf("# page=%d frames=%zu mean_us,p95_us,max_us=", page + 1, page_samples[page].count);
		print_times(&page_samples[page]); putchar('\n');
		printf("# primary-page=%d frames=%zu mean_us,p95_us,max_us=", page + 1, primary_samples[page].count);
		print_times(&primary_samples[page]); putchar('\n');
	}
	printf("# %s %s: %zu frames; counters/snapshot/source/ASN/cached-order/QPS immutable; no capture or DB exercised\n",
	    BENCH_VARIANT, self_test ? "self-test passed" : "benchmark passed", rendered);
	/* Do not call application cleanup: the source-store fields are telemetry,
	 * not allocated records. Only the real renderer's owned ASN cache is freed. */
	published_analysis = NULL; pcap_handle = NULL; cached_sources = NULL;
	free(cached_asns); cached_asns = NULL;
	return 0;
}
