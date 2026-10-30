#include <sys/wait.h>

#include <assert.h>

/*
 * Real source/accounting/snapshot/rendering paths; dead pcap only, country
 * lookup and monotonic clock stubbed. No DB, live capture, or internet.
 */
#include "../coordinator.h"
#include "coordinator_fixture.h"

/* geoip.o is linked, not included: these replace its MaxMind calls (--wrap). */
MMDB_lookup_result_s __wrap_MMDB_lookup_sockaddr(const MMDB_s *,
    const struct sockaddr *, int *);
int __wrap_MMDB_get_value(MMDB_entry_s *, MMDB_entry_data_s *, ...);

#include "ui_application_fixture.h"

static uint64_t test_mono_ns = 100500000000ULL;
static const char *test_country;
static unsigned int callbacks;

int
stats_test_clock(clockid_t clock, struct timespec *ts)
{
	(void)clock;
	ts->tv_sec = (time_t)(test_mono_ns / 1000000000ULL);
	ts->tv_nsec = (long)(test_mono_ns % 1000000000ULL);
	return 0;
}

MMDB_lookup_result_s
__wrap_MMDB_lookup_sockaddr(const MMDB_s *database, const struct sockaddr *sa,
    int *error)
{
	uint32_t address;
	MMDB_lookup_result_s result = {0};
	assert(database == &geoip.mmdb && sa->sa_family == AF_INET);
	address = ntohl(((const struct sockaddr_in *)sa)->sin_addr.s_addr);
	test_country = address & 1 ? "GB" : "US";
	*error = MMDB_SUCCESS;
	result.found_entry = 1;
	return result;
}

int
__wrap_MMDB_get_value(MMDB_entry_s *entry, MMDB_entry_data_s *data, ...)
{
	(void)entry;
	memset(data, 0, sizeof(*data));
	data->has_data = 1;
	data->type = MMDB_DATA_TYPE_UTF8_STRING;
	data->utf8_string = test_country;
	data->data_size = 2;
	return MMDB_SUCCESS;
}

static void
emit(uint32_t id, unsigned int mode)
{
	u_char bytes[90] = {0};
	struct pcap_pkthdr h = {0};
	struct ip ip = {0};
	uint16_t port = htons(123), length = htons(56);
	bytes[12] = 8;
	ip.ip_v = 4;
	ip.ip_hl = 5;
	ip.ip_len = htons(76);
	ip.ip_p = IPPROTO_UDP;
	ip.ip_src.s_addr = htonl(0xc0000000U + id);
	memcpy(bytes + 14, &ip, sizeof(ip));
	memcpy(bytes + 36, &port, sizeof(port));
	memcpy(bytes + 38, &length, sizeof(length));
	bytes[42] = (u_char)(32 | mode);
	bytes[43] = 1;
	h.len = h.caplen = sizeof(bytes);
	h.ts.tv_sec = (bpf_u_int32)time(NULL);
	packet_cb(NULL, &h, bytes);
	callbacks++;
}

static struct live_source *
source(uint32_t id)
{
	struct in_addr address = {htonl(0xc0000000U + id)};
	return accounting_find_source(&accounting, AF_INET, &address,
	    sizeof(address));
}

static struct analysis_result *
snapshot(uint64_t tick)
{
	struct analysis_result *r = calloc(1, sizeof(*r));
	struct obs_observation *copy = malloc(sizeof(*copy));
	assert(r != NULL && copy != NULL);
	test_mono_ns = tick * 1000000000ULL + 750000000ULL;
	/*
	 * Same critical-section ownership and copies as the production worker.
	 */
	owned_lock_acquire(&state_lock);
	r->asof_ns = monotonic_ns();
	r->start_ns = capture_start_ns;
	r->mode3_requests = accounting.packet_counts.requests;
	r->requests = accounting.packets_accounted;
	r->source_total = accounting.live_source_store.count;
	r->source_count = accounting.live_top_heap_count;
	r->asn_count = r->asn_total = accounting.live_asn_count;
	r->source_tracking_alloc_failures =
	    accounting.source_tracking_alloc_failures;
	r->source_limit_rejections =
	    accounting.source_capacity.limit_rejections;
	/* caller already holds state_lock */
	(accounting_phase4_copy)(&accounting, &r->phase4);
	memcpy(copy, &accounting.live_observation, sizeof(*copy));
	memcpy(r->countries, accounting.live_mem, sizeof(r->countries));
	memcpy(r->country_stats, accounting.live_country_stats,
	    sizeof(r->country_stats));
	memcpy(r->request_buckets, accounting.live_request_buckets,
	    sizeof(r->request_buckets));
	memcpy(r->bucket_requests, accounting.live_bucket_requests,
	    sizeof(r->bucket_requests));
	memcpy(r->bucket_packets, accounting.live_bucket_packets,
	    sizeof(r->bucket_packets));
	memcpy(r->lifetime, accounting.live_lifetime, sizeof(r->lifetime));
	r->sources = calloc(r->source_count, sizeof(*r->sources));
	r->asns = calloc(r->asn_count, sizeof(*r->asns));
	assert(r->sources != NULL && r->asns != NULL);
	for (size_t i = 0; i < r->source_count; i++)
		r->sources[i] = *accounting.live_top_heap[i];
	for (size_t i = 0; i < r->asn_count; i++) {
		r->asns[i] = accounting.live_asns[i];
		r->asns[i].active5 =
		    obs_bin_sum(accounting.live_asns[i].activity, OBS_ASN_SLOTS,
			tick, 300);
		r->asns[i].activity = NULL;
	}
	owned_lock_release(&state_lock);
	analysis_observability_finish(r, copy, ANALYSIS_SOURCE_PREFIX_CAPACITY);
	free(copy);
	assert(r->rates[0].total == r->mode3_requests &&
	    r->rates[1].total == r->requests);
	uint64_t lifetimes = 0, requests = 0, packets = 0;
	for (int i = 0; i < OBS_LIFETIME_BUCKETS; i++)
		lifetimes += r->lifetime[i];
	for (int i = 0; i < OBS_REQUEST_BUCKETS; i++) {
		requests += r->bucket_requests[i];
		packets += r->bucket_packets[i];
	}
	assert(lifetimes == r->source_total &&
	    requests <= accounting.packet_counts.requests &&
	    packets <= accounting.packets_accounted);
	if (analysis_sources_complete(r))
		assert(requests == accounting.packet_counts.requests);
	return r;
}

static void
check_ui(struct analysis_result *r, int bucket_view)
{
	int lines;
	size_t offset;
	struct live_frame frame = {0};
	terminal.width = 80;
	terminal.height = 24;
	options.output_mode = OUTPUT_PLAIN;
	ui_context.page = 5;
	ui_context.population_bucket_view = bucket_view;
	test_render.frame = &frame;
	test_application_sync();
	render_live_population_page(&test_render, r);
	live_frame_finish(&test_render, &frame);
	test_render.frame = NULL;
	assert(!frame.failed && strstr(frame.data, "Page 5/7") != NULL);
	if (bucket_view) {
		assert(strstr(frame.data, "Request bucket") != NULL ||
		    strstr(frame.data, "Addresses kept with no requests") !=
			NULL);
	} else {
		char sources[32], expected[64];
		ui_format_count(sources, sizeof(sources), r->source_total);
		snprintf(expected, sizeof(expected), "SESSION addresses %s",
		    sources);
		assert(strstr(frame.data, expected) != NULL);
		assert(strstr(frame.data, "Requests ") != NULL &&
		    strstr(frame.data, "Packets ") != NULL);
		assert(strstr(frame.data, "Share: top 10 addresses") != NULL);
	}
	lines = 0;
	for (const char *line = frame.data, *end;
	    (end = strchr(line, '\n')) != NULL; line = end + 1) {
		assert(end - line <= terminal.width);
		lines++;
	}
	/* Chrome/footer, with one safety row. */
	assert(lines == terminal.height - 1);
	free(frame.data);
	/*
	 * Old raw fields remain fully available in detail, not silently dropped
	 * by the primary hierarchy. Only their presentation strings/units
	 * changed.
	 */
	int request_last = 0, lifetime_last = 0, mode3 = 0, data = 0,
	    last_window = 0, peak = 0, partial = 0, young = 0;
	ui_context.population_detail_visible = 1;
	for (offset = 0; offset < 180; offset += 10) {
		memset(&frame, 0, sizeof(frame));
		ui_context.population_row_offset = offset;
		test_render.frame = &frame;
		test_application_sync();
		render_live_population_page(&test_render, r);
		test_render.frame = NULL;
		request_last |= strstr(frame.data, ">10000") != NULL;
		lifetime_last |= strstr(frame.data, ">24h") != NULL;
		mode3 |= strstr(frame.data, "Mode3 counts") != NULL;
		data |= strstr(frame.data, "Data counts") != NULL;
		last_window |= strstr(frame.data, "60m") != NULL;
		peak |= strstr(frame.data, "end+ 1.5s") != NULL;
		partial |= strstr(frame.data, "[partial-start]") != NULL;
		young |= strstr(frame.data, "N/A(young)") != NULL;
		free(frame.data);
	}
	if (bucket_view)
		assert(request_last && lifetime_last);
	else {
		assert(mode3 && data && last_window);
		if (r->asof_ns / 1000000000ULL == 102)
			assert(peak && partial && young);
	}
	ui_context.population_detail_visible = 0;
	ui_context.population_row_offset = 0;
}

static void
test_complete_concentration(void)
{
	size_t i;
	struct analysis_result r = {0};
	struct obs_observation observation = {0};
	struct live_source rows[100] = {{0}};
	r.source_count = r.source_total = 100;
	r.sources = rows;
	for (i = 0; i < 100; i++) {
		rows[i].packets = i + 1;
		r.requests += i + 1;
	}
	strlcpy(r.countries[0].code, "US", CODELEN);
	r.countries[0].total = 1000;
	strlcpy(r.countries[1].code, "GB", CODELEN);
	r.countries[1].total = 500;
	strlcpy(r.countries[2].code, "??", CODELEN);
	r.countries[2].total = 3550;
	analysis_observability_finish(&r, &observation,
	    ANALYSIS_SOURCE_PREFIX_CAPACITY);
	assert(r.country_count == 2 && r.country_top2 == 1500 &&
	    r.country_top5 == 1500);
	assert(r.source_concentration_ready);
	assert(r.source_concentration[0] == 955 &&
	    r.source_concentration[1] == 5050);
	assert(r.source_concentration[2] == 5050 &&
	    r.source_concentration[3] == 5050);
	assert(r.source_concentration[4] == 100 &&
	    r.source_concentration[5] == 4095);
	assert(r.source_concentration_mask == 63U);
	analysis_observability_finish(&r, &observation,
	    ANALYSIS_SOURCE_PREFIX_CAPACITY);
	assert(r.source_concentration[0] == 955 &&
	    r.source_concentration[5] == 4095);
	r.source_tracking_alloc_failures = 1;
	analysis_observability_finish(&r, &observation,
	    ANALYSIS_SOURCE_PREFIX_CAPACITY);
	assert(
	    r.source_concentration_mask == 0 && !r.source_concentration_ready);
	r.source_tracking_alloc_failures = 0;
	r.source_limit_rejections = 1;
	analysis_observability_finish(&r, &observation,
	    ANALYSIS_SOURCE_PREFIX_CAPACITY);
	assert(
	    r.source_concentration_mask == 0 && !r.source_concentration_ready);
	r.source_limit_rejections = 0;
	r.requests = 0;
	analysis_observability_finish(&r, &observation,
	    ANALYSIS_SOURCE_PREFIX_CAPACITY);
	assert(
	    r.source_concentration_mask == 0 && !r.source_concentration_ready);
}

static void
check_version_row(const char *output, const char *group, const char *packets,
    const char *sources, const char *ratio)
{
	const char *row;
	const char *heading = strstr(output, group);
	assert(heading != NULL);
	row = strstr(heading, "\nNTPv4");
	assert(row != NULL);
	char version[8], packet_cell[32], source_cell[32], ratio_cell[32];
	assert(sscanf(row + 1, "%7s %31s %31s %31s", version, packet_cell,
		   source_cell, ratio_cell) == 4);
	assert(
	    strcmp(version, "NTPv4") == 0 && strcmp(packet_cell, packets) == 0);
	assert(strcmp(source_cell, sources) == 0 &&
	    strcmp(ratio_cell, ratio) == 0);
}

static void
test_capacity_quality(int limited)
{
	int status;
	pid_t child = fork();
	assert(child >= 0);
	if (child == 0) {
		struct analysis_result *before;
		int page;
		accounting.source_capacity.record_limit = limited ? 2 : 0;
		emit(1, 3);
		emit(2, 3);
		before = snapshot(101);
		emit(3, 3);
		emit(3, 3);
		emit(1, 3);
		assert(before->source_limit_rejections == 0 &&
		    before->requests == 2 && analysis_sources_complete(before));
		analysis_result_free(before);
		assert(accounting.packets_accounted == 5 &&
		    accounting.packet_counts.requests == 5 &&
		    accounting.packets_accounting_failed == 0);
		assert(
		    accounting.live_source_store.count == (limited ? 2U : 3U));
		assert(source(1)->packets == 2 && source(2)->packets == 1);
		assert((source(3) == NULL) == limited);
		assert(accounting.source_capacity.limit_rejections ==
		    (limited ? 2U : 0U));
		uint64_t country_packets = 0;
		for (size_t i = 0; i < NCOUNTRY; i++)
			country_packets += accounting.live_mem[i].total;
		assert(country_packets == 5);
		struct analysis_result *r = snapshot(102);
		assert(analysis_sources_complete(r) == !limited);
		assert((r->source_concentration_mask == 0) == limited);
		terminal.width = 120;
		terminal.height = 60;
		options.output_mode = OUTPUT_PLAIN;
		struct row country = {.sources = r->source_total,
		    .requests_mode3 = 5};
		char cells[6][128];
		traffic_country_cells(&test_render, &country, 5,
		    analysis_sources_complete(r), cells);
		assert((strcmp(cells[3], "N/A") == 0) == limited);
		/* page 1 here is the rates view, now under Health. */
		static const int shown[] = {0, UI_PAGE_HEALTH, UI_PAGE_NETWORKS,
		    UI_PAGE_PROTOCOL, UI_PAGE_HEALTH, UI_PAGE_POPULATION};
		for (page = 1; page <= 5; page++) {
			struct live_frame frame = {0};
			ui_context.page = shown[page];
			ui_context.rates_view = page == 1;
			test_render.frame = &frame;
			test_application_sync();
			if (page == 1)
				render_live_rates_page(&test_render, r);
			else if (page == 2)
				test_application_networks(&test_render, r);
			else if (page == 3)
				render_live_ntp_page(&test_render, &r->phase4,
				    r->asof_ns, r->start_ns,
				    analysis_sources_complete(r));
			else if (page == 4)
				test_application_health(&test_render);
			else
				render_live_population_page(&test_render, r);
			test_render.frame = NULL;
			assert(!frame.failed && frame.data != NULL);
			assert((strstr(frame.data,
				    "address tracking incomplete") != NULL) ==
			    limited);
			if (limited && page == 2)
				assert(strstr(frame.data, "Top 3 share N/A") !=
				    NULL);
			if (limited && page == 4)
				assert(strstr(frame.data,
					   "Status    LOSS/FAILURE") != NULL);
			if (limited && page == 5)
				assert(strstr(frame.data,
					   "SESSION addresses kept 2") != NULL);
			free(frame.data);
		}
		ui_context.rates_view = 0;
		{
			struct live_frame frame = {0};
			/*
			 * Per-version counts live in each detail view's version
			 * table.
			 */
			struct row rows[NCOUNTRY];
			int nrows = ui_country_rows(r->countries,
				r->country_stats, r->requests, rows),
			    gb = -1;
			for (int i = 0; i < nrows; i++)
				if (strcmp(rows[i].country, "GB") == 0)
					gb = i;
			assert(gb >= 0);
			uint64_t diagnostics[10] = {0};
			diagnostics[4] = r->source_tracking_alloc_failures;
			diagnostics[9] = r->source_limit_rejections;
			ui_context.page = UI_PAGE_COUNTRY;
			ui_context.traffic_detail_view = 1;
			ui_context.traffic_detail_offset = (size_t)gb;
			ui_context.traffic_detail_scroll = 0;
			test_render.frame = &frame;
			test_application_sync();
			render_country_page(&test_render, rows, nrows,
			    r->requests, diagnostics);
			test_render.frame = NULL;
			assert(!frame.failed &&
			    strstr(frame.data, "Code GB") != NULL);
			check_version_row(frame.data, "By NTP version:", "4",
			    limited ? "1" : "2", limited ? "N/A" : "2.00");
			ui_context.traffic_detail_view = 0;
			ui_context.traffic_detail_offset = 0;
			free(frame.data);
			memset(&frame, 0, sizeof(frame));
			uint64_t asn_total;
			ui_context.page = UI_PAGE_NETWORKS;
			ui_context_prepare_networks(&ui_context, r, &asn_total);
			ui_context.asn_row_offset = SIZE_MAX;
			for (size_t i = 0; i < ui_context.sort_cache_count; i++)
				if (ui_context.sort_cache[i].asn == 100)
					ui_context.asn_row_offset = i;
			assert(ui_context.asn_row_offset != SIZE_MAX);
			ui_context.asn_detail_visible = 1;
			ui_context.asn_detail_scroll = 0;
			test_render.frame = &frame;
			test_application_sync();
			test_application_networks(&test_render, r);
			test_render.frame = NULL;
			assert(!frame.failed &&
			    strstr(frame.data, "ASN 100") != NULL);
			check_version_row(frame.data,
			    "By NTP version:", limited ? "3" : "5",
			    limited ? "2" : "3", limited ? "1.50" : "1.67");
			ui_context.asn_detail_visible = 0;
			ui_context.asn_row_offset = 0;
			free(frame.data);
			ui_context.country_view = ui_context.asn_view = 0;
		}
		/*
		 * Qualified model inputs still cannot bypass an incomplete
		 * source census.
		 */
		r->start_ns = 1000000000000ULL;
		r->asof_ns = test_mono_ns = 2800000000000ULL;
		r->polling = (struct poll_summary){0};
		r->polling.votes[ASSOCIATION_COHORT][4] =
		    ASSOCIATION_MIN_SOURCES;
		r->polling.requests[ASSOCIATION_COHORT] = 300;
		r->polling.intervals[ASSOCIATION_COHORT] = 270;
		r->polling.observed_asof_ns = r->asof_ns;
		struct association_result model =
		    association_evaluate(&r->polling, r->start_ns, r->asof_ns,
			test_mono_ns, !analysis_sources_complete(r));
		assert(model.status ==
		    (limited ? ASSOCIATION_TRACKING_LOSS : ASSOCIATION_READY));
		if (limited) {
			struct live_frame frame = {0};
			test_render.frame = &frame;
			test_application_sync();
			render_live_model_page(&test_render, r);
			test_render.frame = NULL;
			assert(strstr(frame.data,
				   "address tracking incomplete") != NULL);
			free(frame.data);
			/*
			 * Retrying after removing the cap cannot repair a
			 * session's missing history.
			 */
			accounting.source_capacity.record_limit = 0;
			emit(3, 3);
			assert(source(3) != NULL &&
			    accounting.packets_accounted == 6 &&
			    accounting.source_capacity.limit_rejections == 2);
		}
		analysis_result_free(r);
		_exit(0);
	}
	assert(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
	    WEXITSTATUS(status) == 0);
}

int
main(void)
{
	uint64_t n;
	uint32_t id;
	coordinator_clock.gettime = stats_test_clock;
	capture_start_ns = test_mono_ns;
	accounting.mem_minute = now_minute();
	strlcpy(options.asn_mode, "test-local", sizeof(options.asn_mode));
	asn_table.count = 16;
	asn_table.ranges = calloc(asn_table.count, sizeof(*asn_table.ranges));
	assert(asn_table.ranges != NULL);
	for (size_t i = 0; i < asn_table.count; i++) {
		uint32_t start = htonl(0xc0000000U + (uint32_t)i * 4096);
		uint32_t end = htonl(0xc0000000U + (uint32_t)i * 4096 + 4095);
		asn_table.ranges[i].family = AF_INET;
		asn_table.ranges[i].asn = 100 + (uint32_t)i;
		memcpy(asn_table.ranges[i].start, &start, 4);
		memcpy(asn_table.ranges[i].end, &end, 4);
		strlcpy(asn_table.ranges[i].country, "US", CODELEN);
	}
	capture_state.io.handle = pcap_open_dead(DLT_EN10MB, 512);
	assert(capture_state.io.handle != NULL);
	capture_state.io.dlt = DLT_EN10MB;
	test_capacity_quality(1);
	test_capacity_quality(0);
	n = 20000;
	test_mono_ns = 101000000000ULL;
	for (id = 1; id <= n; id++)
		emit(id, 3);
	emit(1, 3);
	struct analysis_result *r = snapshot(102);
	assert(r->source_total == n && r->source_count == 1024 &&
	    !r->source_concentration_ready);
	assert(r->source_concentration_mask == 23U);
	assert(r->source_concentration[0] == 11 &&
	    r->source_concentration[1] == 101);
	assert(r->source_concentration[2] == 1001 &&
	    r->source_concentration[4] == 201);
	assert(!(r->source_concentration_mask & (1U << 3)) &&
	    !(r->source_concentration_mask & (1U << 5)));
	for (int i = 0; i < OBS_WINDOWS; i++)
		assert(r->active_windows[i] == n && r->new_windows[i] == n);
	assert(
	    r->rates[0].counts[0] == n + 1 && r->rates[0].peak_minute == n + 1);
	assert(r->request_buckets[0] == n - 1 && r->request_buckets[1] == 1);
	assert(r->country_count == 2 && r->country_top2 == n + 1 &&
	    r->country_top5 == n + 1);
	check_ui(r, 0);
	check_ui(r, 1);
	/* Published statistics must not change when capture state moves on. */
	test_mono_ns = 3702000000000ULL;
	emit(1, 4);
	emit(30000, 3);
	assert(r->source_total == n && r->active_windows[0] == n &&
	    r->requests == n + 1);
	analysis_result_free(r);
	r = snapshot(3703);
	assert(r->source_total == n + 1 && r->active_windows[1] == 2 &&
	    r->new_windows[1] == 1);
	assert(r->departed_windows[4] == n - 1);
	assert(r->rates[0].counts[0] == 1 && r->rates[1].counts[0] == 2);
	assert(r->lifetime[5] == 1);
	uint64_t active = 0;
	for (size_t i = 0; i < r->asn_count; i++)
		active += r->asns[i].active5;
	assert(active == 2 &&
	    r->asn_concentration[2] == accounting.packets_accounted);
	analysis_result_free(r);
	r = snapshot(4002);
	/* entire population expires, not a 4096-source slice */
	assert(r->active_windows[1] == 0);
	assert(r->departed_windows[1] == 2);
	for (size_t i = 0; i < r->asn_count; i++)
		assert(r->asns[i].active5 == 0);
	analysis_result_free(r);
	test_mono_ns = 4100000000000ULL;
	for (int i = 0; i < 10001; i++)
		emit(50000, 3);
	assert(source(50000)->requests_mode3 == 10001 &&
	    accounting.live_request_buckets[6] == 1);
	emit(60000, 4);
	uint64_t first = source(60000)->first_tick;
	for (int i = 1; i < OBS_LIFETIME_BUCKETS; i++) {
		test_mono_ns = (first + obs_lifetime_min[i]) * 1000000000ULL;
		emit(60000, 4);
		assert(
		    obs_lifetime_bucket(source(60000)->last_tick - first) == i);
	}
	r = snapshot(first + 86402);
	assert(r->lifetime[8] == 1 && r->request_buckets[6] == 1);
	assert(
	    r->country_stats
		[accounting.live_country_index[accounting_country_key("US")] -
		    1]
		    .sources == 10003);
	check_ui(r, 1);
	analysis_result_free(r);
	struct live_asn a = {.asn = 1,
	    .sources = 2,
	    .packets = 100,
	    .active5 = 1};
	struct live_asn b = {.asn = 2,
	    .sources = 1,
	    .packets = 60,
	    .active5 = 2};
	/* Pkts/addr (column 11) and Packets 5m (5) order the Networks table. */
	ui_context.page = UI_PAGE_NETWORKS;
	ui_context.asn_view = 0;
	ui_context.sort_column[UI_TABLE_NETWORKS] = 11;
	assert(ui_context_network_order(&ui_context, &a, &b) > 0);
	ui_context.sort_column[UI_TABLE_NETWORKS] = 5;
	assert(ui_context_network_order(&ui_context, &a, &b) > 0);
	/* Ratios compare exactly, even at the 64-bit limits. */
	a.packets = UINT64_MAX;
	a.sources = UINT64_MAX;
	b.packets = UINT64_MAX - 1;
	b.sources = UINT64_MAX - 2;
	ui_context.sort_column[UI_TABLE_NETWORKS] = 11;
	assert(ui_context_network_order(&ui_context, &a, &b) > 0);
	ui_context.sort_reverse[UI_TABLE_NETWORKS] = 1;
	assert(ui_context_network_order(&ui_context, &a, &b) < 0);
	ui_context.sort_reverse[UI_TABLE_NETWORKS] = 0;
	/* s and S visit the columns the last frame showed; show them all. */
	ui_context.sort_shown[UI_TABLE_NETWORKS] = 0x1ffe;
	live_terminal_key(&terminal, 's');
	assert(ui_context.sort_column[UI_TABLE_NETWORKS] == 12);
	live_terminal_key(&terminal, 's');
	assert(ui_context.sort_column[UI_TABLE_NETWORKS] == 1);
	live_terminal_key(&terminal, 'S');
	assert(ui_context.sort_column[UI_TABLE_NETWORKS] == 12);
	live_terminal_key(&terminal, 'r');
	assert(ui_context.sort_reverse[UI_TABLE_NETWORKS]);
	live_terminal_key(&terminal, 's');
	assert(ui_context.sort_column[UI_TABLE_NETWORKS] == 1 &&
	    !ui_context.sort_reverse[UI_TABLE_NETWORKS]);
	test_complete_concentration();
	printf("ntpgeo stats integration tests passed: %u callbacks, %llu "
	       "retained sources; sizeof(source)=%llu ASN=%llu ASN-ring=%llu "
	       "global-rings=%llu country-stats=%llu snapshot=%llu; ASN rings "
	       "allocated=%llu bytes\n",
	    callbacks, (unsigned long long)accounting.live_source_store.count,
	    (unsigned long long)sizeof(struct live_source),
	    (unsigned long long)sizeof(struct live_asn),
	    (unsigned long long)(OBS_ASN_SLOTS * sizeof(struct obs_bin)),
	    (unsigned long long)sizeof(accounting.live_observation),
	    (unsigned long long)sizeof(accounting.live_country_stats),
	    (unsigned long long)sizeof(struct analysis_result),
	    (unsigned long long)(accounting.live_asn_count * OBS_ASN_SLOTS *
		sizeof(struct obs_bin)));
	pcap_close(capture_state.io.handle);
	capture_state.io.handle = NULL;
	live_source_dispose();
	free(asn_table.ranges);
	free(accounting.live_asn_index);
	for (size_t i = 0; i < accounting.live_asn_count; i++)
		free(accounting.live_asns[i].activity);
	free(accounting.live_asns);
	return 0;
}
