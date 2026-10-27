#include <assert.h>

/*
 * Production callback, dirty analysis, UI and SQLite migration; clock/country/
 * pcap stats are explicit stubs. Dead pcap and in-memory SQLite only.
 */
#include "../coordinator.h"
#include "coordinator_fixture.h"

/* geoip.o is linked, not included: these replace its MaxMind calls (--wrap). */
MMDB_lookup_result_s __wrap_MMDB_lookup_sockaddr(const MMDB_s *,
    const struct sockaddr *, int *);
int __wrap_MMDB_get_value(MMDB_entry_s *, MMDB_entry_data_s *, ...);
#include "ui_application_fixture.h"

static uint64_t mono_ns = 1000000000000ULL;
static double realtime_seconds;
static uint32_t test_drops;
static unsigned int callbacks, scenarios;

int
polling_test_clock(clockid_t clock, struct timespec *ts)
{
	double value = clock == CLOCK_REALTIME ? realtime_seconds :
						 (double)mono_ns / 1000000000.0;
	ts->tv_sec = (time_t)value;
	ts->tv_nsec = (long)((value - (double)ts->tv_sec) * 1000000000.0);
	return 0;
}

int
polling_test_pcap_stats(pcap_t *handle, struct pcap_stat *stats)
{
	assert(handle == capture_state.io.handle);
	memset(stats, 0, sizeof(*stats));
	stats->ps_drop = test_drops;
	return 0;
}

MMDB_lookup_result_s
__wrap_MMDB_lookup_sockaddr(const MMDB_s *database, const struct sockaddr *sa,
    int *error)
{
	MMDB_lookup_result_s result = {0};
	assert(database == &geoip.mmdb && sa->sa_family == AF_INET);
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
	data->utf8_string = "US";
	data->data_size = 2;
	return MMDB_SUCCESS;
}

static void
reset_case(void)
{
	live_source_dispose();
	while (history_session.db_writer_context.queue.count != 0) {
		struct flush_job job;
		assert(db_writer_queue_take(&history_session.db_writer_context
						.queue,
			   &job) == 0);
		db_writer_job_destroy(&job);
	}
	memset(accounting.mem, 0, sizeof(accounting.mem));
	memset(accounting.live_mem, 0, sizeof(accounting.live_mem));
	memset(accounting.mem_country_index, 0,
	    sizeof(accounting.mem_country_index));
	memset(accounting.live_country_index, 0,
	    sizeof(accounting.live_country_index));
	memset(accounting.live_country_stats, 0,
	    sizeof(accounting.live_country_stats));
	memset(&accounting.live_observation, 0,
	    sizeof(accounting.live_observation));
	memset(&accounting.live_phase4, 0, sizeof(accounting.live_phase4));
	memset(&polls.live_polling, 0, sizeof(polls.live_polling));
	memset(accounting.live_request_buckets, 0,
	    sizeof(accounting.live_request_buckets));
	memset(accounting.live_bucket_requests, 0,
	    sizeof(accounting.live_bucket_requests));
	memset(accounting.live_bucket_packets, 0,
	    sizeof(accounting.live_bucket_packets));
	memset(accounting.live_lifetime, 0, sizeof(accounting.live_lifetime));
	memset(polls.live_interval_hist, 0, sizeof(polls.live_interval_hist));
	polls.live_interval_count = accounting.live_tracked_packets = 0;
	polls.live_interval_sum = 0;
	accounting.packet_counts.requests = accounting.packets_accounted =
	    accounting.packets_accounting_failed = 0;
	accounting.packet_counts.seen = accounting.packet_counts.recognized =
	    accounting.packets_ipv4 = accounting.packets_ipv6 =
		accounting.packet_counts.data = 0;
	polls.poll_queue_head = polls.poll_queue_tail = polls.poll_queue_count =
	    0;
	polls.poll_scan_cursor = polls.poll_scan_capacity = 0;
	capture_state.poll_last_drop = capture_state.poll_last_ifdrop =
	    test_drops = 0;
	capture_state.poll_last_capture_check = 0;
	accounting.mem_minute = now_minute();
	mono_ns = 1000000000000ULL;
	capture_start_ns = mono_ns;
	scenarios++;
}

static struct live_source *
source(uint32_t id)
{
	struct in_addr address = {htonl(0xc0000000U + id)};
	return accounting_find_source(&accounting, AF_INET, &address,
	    sizeof(address));
}

static void
emit(uint32_t id, unsigned int mode, double timestamp, unsigned int advance,
    double lag)
{
	u_char bytes[90] = {0};
	struct ip ip = {0};
	struct pcap_pkthdr h = {0};
	uint16_t port = htons(123), length = htons(56);
	ip.ip_v = 4;
	ip.ip_hl = 5;
	ip.ip_len = htons(76);
	ip.ip_p = IPPROTO_UDP;
	ip.ip_src.s_addr = htonl(0xc0000000U + id);
	bytes[12] = 8;
	memcpy(bytes + 14, &ip, sizeof(ip));
	memcpy(bytes + 36, &port, 2);
	memcpy(bytes + 38, &length, 2);
	bytes[42] = (u_char)(32 | mode);
	bytes[43] = 1;
	h.len = h.caplen = sizeof(bytes);
	h.ts.tv_sec = (bpf_u_int32)timestamp;
	h.ts.tv_usec =
	    (bpf_u_int32)((timestamp - (double)h.ts.tv_sec) * 1000000.0 + 0.25);
	mono_ns += (uint64_t)advance * 1000000000ULL;
	realtime_seconds = timestamp + lag;
	packet_cb(NULL, &h, bytes);
	callbacks++;
	assert(accounting.packets_accounting_failed == 0);
	assert(polls.live_polling.observations ==
	    polls.live_interval_count + polls.live_polling.first +
		polls.live_polling.reversed + polls.live_polling.late +
		polls.live_polling.gap + polls.live_polling.overlong);
}

static void
drain(void)
{
	int i;
	int c;
	struct poll_work *work = calloc(POLL_WORK_BATCH, sizeof(*work));
	assert(work != NULL);
	for (i = 0; i < 100 && polls.live_polling.pending; i++)
		poll_scheduler_analyze(&polls, &accounting, work);
	assert(polls.live_polling.pending == 0 && !polls.live_polling.rescan &&
	    polls.poll_queue_count == 0);
	/*
	 * Shared model deltas must match current membership, not all traffic.
	 */
	for (c = 0; c < POLL_COHORTS; c++) {
		uint64_t requests = 0, intervals = 0;
		struct source_cursor cursor =
		    source_store_cursor(&accounting.live_source_store);
		const struct live_source *src;
		while ((src = source_census_next(&cursor)) != NULL) {
			if (src->used && (src->poll.vote_mask & (1U << c))) {
				requests += src->requests_mode3;
				intervals += src->poll.count;
				assert(src->poll.vote_requests ==
					src->requests_mode3 &&
				    src->poll.vote_intervals ==
					src->poll.count);
			}
		}
		assert(polls.live_polling.requests[c] == requests &&
		    polls.live_polling.intervals[c] == intervals);
	}
	free(work);
}

static uint64_t
votes(int cohort)
{
	int i;
	uint64_t count = 0;
	for (i = 0; i < POLL_BINS; i++)
		count += polls.live_polling.votes[cohort][i];
	return count;
}

static void
test_bins_and_cohorts(void)
{
	int i;
	for (i = 0; i < POLL_BINS - 1; i++) {
		assert(poll_bin(poll_upper[i] - 0.01) == i);
		assert(poll_bin(poll_upper[i]) == i + 1);
	}
	struct poll_input input = {0};
	input.count = 4;
	input.requests = 5;
	input.hist[4] = 4;
	input.sums[4] = 256;
	assert(poll_infer(&input).mask == 1 && poll_infer(&input).common == 2);
	input.last_tick = 299;
	assert(poll_infer(&input).mask == 1);
	input.last_tick = 300;
	assert(poll_infer(&input).mask == 3);
	input.last_tick = 900;
	assert(poll_infer(&input).mask == 7);
	input.last_tick = 1800;
	input.requests = 9;
	assert(poll_infer(&input).mask == 7);
	input.requests = 10;
	assert(poll_infer(&input).mask == 15);
	input.last_tick = 3600;
	assert(poll_infer(&input).mask == 31);
	input.count = 3;
	assert(poll_infer(&input).mask == 0);
	input.count = 4;
	input.requests = 4;
	assert(poll_infer(&input).mask == 0);
	for (i = 0; i < POLL_COMMON; i++) {
		double value;
		memset(&input, 0, sizeof(input));
		input.count = 4;
		input.requests = 5;
		value = poll_nominal[i] * 1.05;
		int bin = poll_bin(value);
		input.hist[bin] = 4;
		input.sums[bin] = value * 4;
		assert(poll_infer(&input).common == i);
	}
}

static void
test_periodic_and_rollover(void)
{
	int p;
	const unsigned int periods[] = {64, 128, 1024};
	for (p = 0; p < 3; p++) {
		int bin;
		int i;
		reset_case();
		for (i = 0; i < 10; i++)
			emit(1, 3, (double)i * periods[p], periods[p], 0);
		assert(source(1)->poll.count == 9 &&
		    polls.live_interval_count == 9);
		bin = poll_bin(periods[p]);
		assert(polls.live_interval_hist[bin] == 9 &&
		    source(1)->poll.hist[bin] == 9);
		assert(poll_quantile(polls.live_interval_hist, 9, 50) == bin);
		drain();
		assert(votes(0) == 1);
		assert(polls.live_polling.common[0][p == 0 ? 2 :
			       p == 1                      ? 3 :
							     6] == 1);
		uint64_t old_count = polls.live_interval_count;
		double old_sum = polls.live_interval_sum;
		source(1)->minute = accounting.mem_minute - 1;
		emit(1, 3, 10.0 * periods[p], periods[p], 0);
		assert(source(1)->interval_count == 1 &&
		    source(1)->poll.count == 10);
		assert(polls.live_interval_count == old_count + 1 &&
		    polls.live_interval_sum == old_sum + periods[p]);
	}
	for (p = 0; p < 3; p++) {
		double timestamp;
		int i;
		reset_case();
		timestamp = 0;
		for (i = 0; i < 7; i++) {
			if (i)
				timestamp +=
				    (double)periods[p] + (i % 2 ? -1.0 : 1.0);
			emit(1, 3, timestamp, periods[p], 0);
		}
		drain();
		assert(polls.live_polling.common[0][p == 0 ? 2 :
			       p == 1                      ? 3 :
							     6] == 1 &&
		    votes(1) == 1);
	}
	reset_case();
	for (int i = 0; i < 5; i++)
		emit(1, 3, (double)i * 16, 16, 0);
	drain();
	assert(votes(0) == 1 && votes(1) == 0);
}

static void
test_exclusions_and_modes(void)
{
	unsigned int mode;
	reset_case();
	emit(1, 3, 0, 1, 0);
	emit(1, 4, 32, 32, 0);
	emit(1, 3, 64, 32, 0);
	assert(polls.live_interval_count == 1 && polls.live_interval_sum == 64);
	for (mode = 1; mode <= 5; mode++)
		if (mode != 3)
			emit(1, mode, 96, 1, 0);
	emit(1, 3, 128, 32, 0);
	assert(
	    polls.live_interval_count == 2 && polls.live_interval_sum == 128);
	emit(1, 3, 100, 1, 0);
	assert(polls.live_polling.reversed == 1);
	emit(1, 3, 192, 64, 0);
	assert(polls.live_interval_sum == 192);
	emit(1, 3, 192, 1, 0);
	assert(polls.live_polling.same_second == 1);
	test_drops = 1;
	poll_capture_check(mono_ns);
	assert(polls.live_polling.gap_epoch == 1);
	emit(1, 3, 256, 64, 0);
	assert(polls.live_polling.gap == 1);
	emit(1, 3, 320, 64, 6);
	assert(polls.live_polling.late == 1);
	emit(1, 3, 384, 64, 0);
	assert(source(1)->poll.have_previous);
	emit(1, 3, 384 + 86401.0, 1, 0);
	assert(polls.live_polling.overlong == 1);
	emit(1, 3, 384 + 86401.0 + 86400, 1, 0);
	assert(polls.live_interval_hist[10] == 1);
	emit(1, 3, 384 + 86401.0 + 86400 + 3600, 1, 0);
	assert(polls.live_interval_hist[10] == 2);
	drain();
	assert(polls.live_polling.low_confidence[0] == 1);
}

static void
test_weights_and_stale_copy(void)
{
	int i;
	uint32_t id;
	reset_case();
	for (i = 0; i <= 500; i++)
		emit(1, 3, (double)i * 16, 16, 0);
	for (id = 2; id <= 101; id++)
		for (i = 0; i < 5; i++)
			emit(id, 3, (double)i * 1024, 1024, 0);
	assert(votes(0) == 0); /* callbacks do no median/cohort inference */
	drain();
	assert(votes(0) == 101);
	assert(polls.live_polling.common[0][0] == 1 &&
	    polls.live_polling.common[0][6] == 100);
	assert(poll_quantile(polls.live_interval_hist,
		   polls.live_interval_count, 50) == 2);
	assert(poll_quantile(polls.live_polling.votes[0], votes(0), 50) == 8);
	reset_case();
	for (i = 0; i < 5; i++)
		emit(1, 3, (double)i * 64, 64, 0);
	struct poll_work work[POLL_WORK_BATCH];
	size_t count = poll_scheduler_take(&polls, &accounting, work);
	assert(count == 1);
	assert(pthread_mutex_trylock(&state_lock.mutex) == 0);
	pthread_mutex_unlock(&state_lock.mutex);
	work[0].vote = poll_infer(&work[0].input);
	size_t old_capacity = accounting.live_source_store.capacity;
	for (id = 2; id <= 1025; id++)
		emit(id, 3, 0, 1, 0);
	assert(accounting.live_source_store.capacity > old_capacity); /* copied
									 work
									 must
									 survive
									 rehash
								       */
	emit(1, 3, 320, 64, 0);
	poll_scheduler_apply(&polls, &accounting, work, count);
	assert(polls.live_polling.pending == 1025 && votes(0) == 1 &&
	    votes(1) == 0);
	drain();
	assert(votes(0) == 1 && votes(1) == 1);
}

static void
test_pressure(void)
{
	uint32_t clients;
	uint32_t id;
	int i;
	reset_case();
	clients = POLL_DIRTY_CAPACITY + 3000;
	for (id = 1; id <= clients; id++)
		for (i = 0; i < 5; i++)
			emit(id, 3, (double)i * 64, 64, 0);
	assert(polls.poll_queue_count == POLL_DIRTY_CAPACITY &&
	    polls.live_polling.pending == clients);
	assert(polls.live_polling.overflows == 3000 &&
	    polls.live_polling.rescan && votes(0) == 0);
	struct analysis_result partial = {0};
	struct live_frame frame = {0};
	partial.start_ns = capture_start_ns;
	partial.asof_ns = mono_ns;
	partial.polling = polls.live_polling;
	partial.intervals = polls.live_interval_count;
	memcpy(partial.hist, polls.live_interval_hist, sizeof(partial.hist));
	terminal.width = 80;
	terminal.height = 24;
	ui_context.population_poll_view = 2;
	test_render.frame = &frame;
	test_application_sync();
	render_live_population_page(&test_render, &partial);
	test_render.frame = NULL;
	assert(strstr(frame.data, "PARTIAL/stale") != NULL &&
	    strstr(frame.data, "overflow=3,000") != NULL);
	free(frame.data);
	ui_context.population_poll_view = 0;
	drain();
	assert(votes(0) == clients &&
	    polls.live_polling.analyzed_sources == clients);
	assert(polls.live_polling.common[0][2] == clients);
}

static void
test_schema_and_ui(void)
{
	sqlite3_stmt *st;
	int i;
	int panel;
	strlcpy(options.db_path, ":memory:", sizeof(options.db_path));
	assert(db_open() == 0);
	assert(db_source_history("a", source(1)) == 0);
	st = NULL;
	uint64_t hist[HIST_BINS];
	assert(sqlite3_prepare_v2(history_session.database_state.handle,
		   "SELECT interval_format,interval_count,interval_hist FROM "
		   "source_rows",
		   -1, &st, NULL) == SQLITE_OK);
	assert(sqlite3_step(st) == SQLITE_ROW &&
	    sqlite3_column_int(st, 0) == POLL_FORMAT_VERSION);
	assert(sqlite3_column_int64(st, 1) == 4);
	assert(sqlite3_column_type(st, 2) == SQLITE_BLOB);
	assert(history_hist_unpack(sqlite3_column_blob(st, 2),
		   (size_t)sqlite3_column_bytes(st, 2), hist) == 0);
	for (i = 0; i < HIST_BINS; i++)
		assert(hist[i] == (i == 4 ? 4U : 0U));
	sqlite3_finalize(st);
	/* New files have no legacy table. */
	assert(sqlite3_prepare_v2(history_session.database_state.handle,
		   "SELECT 1 FROM sqlite_master WHERE name='source_minute'", -1,
		   &st, NULL) == SQLITE_OK);
	assert(sqlite3_step(st) == SQLITE_DONE);
	sqlite3_finalize(st);
	db_close();
	assert(sqlite3_open(":memory:",
		   &history_session.database_state.handle) == SQLITE_OK);
	assert(db_exec("CREATE TABLE source_minute(interval_hist TEXT NOT "
		       "NULL);") == 0);
	assert(
	    db_exec("INSERT INTO source_minute "
		    "VALUES('1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16');") == 0);
	assert(db_source_interval_schema() == 0 &&
	    db_source_interval_schema() == 0);
	assert(sqlite3_prepare_v2(history_session.database_state.handle,
		   "SELECT interval_format,interval_hist FROM source_minute",
		   -1, &st, NULL) == SQLITE_OK);
	assert(
	    sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == 0);
	assert(strcmp((const char *)sqlite3_column_text(st, 1),
		   "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16") == 0);
	sqlite3_finalize(st);
	/* An existing legacy table keeps its shape check for tagged rows. */
	assert(db_exec("INSERT INTO source_minute "
		       "VALUES('0,0,0,0,0,0,0,0,0,0,0',1);") == 0);
	assert(sqlite3_exec(history_session.database_state.handle,
		   "UPDATE source_minute SET "
		   "interval_hist='0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0' WHERE "
		   "interval_format=1",
		   NULL, NULL, NULL) == SQLITE_CONSTRAINT);
	db_close();
	struct analysis_result r = {0};
	r.start_ns = capture_start_ns;
	r.asof_ns = mono_ns;
	r.intervals = polls.live_interval_count;
	r.interval_sum = polls.live_interval_sum;
	memcpy(r.hist, polls.live_interval_hist, sizeof(r.hist));
	r.polling = polls.live_polling;
	r.polling.observed_asof_ns = mono_ns;
	for (panel = 1; panel <= 2; panel++) {
		int lines;
		struct live_frame frame = {0};
		terminal.width = 80;
		terminal.height = 24;
		ui_context.population_poll_view = panel;
		test_render.frame = &frame;
		test_application_sync();
		render_live_population_page(&test_render, &r);
		test_render.frame = NULL;
		live_frame_finish(&test_render, &frame);
		assert(!frame.failed &&
		    strstr(frame.data, "no device counts") != NULL);
		assert(strstr(frame.data, "46.341") == NULL);
		assert(strstr(frame.data,
			   panel == 1 ? "overflow <=24h" :
					"one median-bucket vote") != NULL);
		lines = 0;
		for (const char *line = frame.data, *end;
		    (end = strchr(line, '\n')) != NULL; line = end + 1) {
			assert(end - line <= 80);
			lines++;
		}
		assert(lines == 23);
		free(frame.data); /* Header/footer plus safety row. */
	}
	ui_context.population_poll_view = 0;
}

static void
model_snapshot(struct analysis_result *r)
{
	memset(r, 0, sizeof(*r));
	owned_lock_acquire(&state_lock);
	r->asof_ns = monotonic_ns();
	r->start_ns = capture_start_ns;
	r->polling = polls.live_polling;
	r->polling.observed_asof_ns = r->asof_ns;
	r->requests = accounting.packets_accounted;
	r->mode3_requests = accounting.packet_counts.requests;
	r->source_tracking_alloc_failures =
	    accounting.source_tracking_alloc_failures;
	r->source_limit_rejections =
	    accounting.source_capacity.limit_rejections;
	owned_lock_release(&state_lock);
}

static struct association_result
current_model(void)
{
	struct analysis_result r;
	model_snapshot(&r);
	return association_evaluate(&r.polling, r.start_ns, r.asof_ns, mono_ns,
	    !analysis_sources_complete(&r));
}

static void
model_emit(uint32_t id, unsigned int mode, unsigned int second)
{
	assert(capture_start_ns + (uint64_t)second * 1000000000ULL >= mono_ns);
	mono_ns = capture_start_ns + (uint64_t)second * 1000000000ULL;
	emit(id, mode, 1700000000.0 + second, 0, 0);
}

static void
model_cohort(unsigned int sources, unsigned int requests, unsigned int period,
    int jitter)
{
	unsigned int i;
	reset_case();
	for (i = 0; i < requests; i++) {
		uint32_t id;
		unsigned int second =
		    i * period - (unsigned int)(jitter && i % 2);
		for (id = 1; id <= sources; id++)
			model_emit(id, 3, second);
	}
	drain();
}

static void
check_model_ui(struct analysis_result *r, const char *expected)
{
	int lines;
	struct live_frame frame = {0};
	terminal.width = 80;
	terminal.height = 24;
	ui_context.page = 5;
	ui_context.population_model_view = 1;
	test_render.frame = &frame;
	test_application_sync();
	render_live_population_page(&test_render, r);
	test_render.frame = NULL;
	live_frame_finish(&test_render, &frame);
	assert(!frame.failed &&
	    strstr(frame.data, "physical devices not identifiable") != NULL);
	assert(strstr(frame.data, "not confidence intervals") != NULL);
	assert(strstr(frame.data, "Cannot exclude top1%") != NULL);
	assert(strstr(frame.data, expected) != NULL);
	lines = 0;
	for (const char *line = frame.data, *end;
	    (end = strchr(line, '\n')) != NULL; line = end + 1) {
		assert(end - line <= 80);
		lines++;
	}
	assert(lines == 23);
	free(frame.data);
	ui_context.population_model_view = 0;
}

static void
test_models(void)
{
	struct association_result result;
	unsigned int i;
	unsigned int second;
	model_cohort(30, 16, 64, 0);
	result = current_model();
	assert(result.status == ASSOCIATION_READY && result.requests == 480 &&
	    result.intervals == 450);
	assert(result.qps == 0.5 && result.scenarios[1].bin == 4);
	assert(
	    result.scenarios[1].lower == 32 && result.scenarios[1].upper == 64);
	struct analysis_result r;
	model_snapshot(&r);
	check_model_ui(&r, "[32, 64)");
	model_cohort(30, 10, 128, 0);
	result = current_model();
	assert(result.status == ASSOCIATION_READY && result.requests == 300);
	assert(result.qps == 300.0 / 1152.0 && result.scenarios[1].bin == 5);
	/* all-data accounting changes, qualified mode3 does not */
	model_emit(1, 4, 1152);
	assert(current_model().qps == result.qps &&
	    polls.live_polling.requests[2] == 300);
	struct analysis_result frozen;
	model_snapshot(&frozen);
	model_emit(1, 3, 1280);
	assert(current_model().status == ASSOCIATION_PARTIAL &&
	    polls.live_polling.requests[2] == 300);
	model_snapshot(&r);
	check_model_ui(&r, "PARTIAL/stale");
	drain();
	assert(polls.live_polling.requests[2] == 301 &&
	    polls.live_polling.intervals[2] == 271);
	assert(frozen.polling.requests[2] == 300 &&
	    frozen.polling.intervals[2] == 270);
	for (i = 0; i < 5; i++)
		model_emit(31, 3, 1280 + i * 64);
	drain();
	/* short new member excluded */
	assert(polls.live_polling.requests[2] == 301);
	model_emit(31, 3, 2240);
	drain();
	assert(polls.live_polling.requests[2] == 307 &&
	    polls.live_polling.intervals[2] == 276);
	assert(current_model().sources == 31 &&
	    current_model().status == ASSOCIATION_READY);
	model_cohort(30, 16, 64, 1);
	assert(current_model().status == ASSOCIATION_READY &&
	    current_model().scenarios[1].bin == 3);
	model_cohort(30, 5, 3600, 0);
	assert(current_model().status == ASSOCIATION_READY &&
	    current_model().scenarios[2].open_upper);
	model_snapshot(&r);
	check_model_ui(&r, "[38, open)");
	model_cohort(29, 16, 64, 0);
	assert(current_model().status == ASSOCIATION_TOO_FEW);
	model_cohort(30, 4, 512, 0);
	assert(current_model().status == ASSOCIATION_TOO_FEW);
	model_cohort(30, 5, 64, 0);
	assert(current_model().status == ASSOCIATION_TOO_YOUNG);
	mono_ns = capture_start_ns + 1800000000000ULL;
	/* idle alone never qualifies */
	assert(current_model().status == ASSOCIATION_TOO_FEW);
	model_cohort(30, 10, 128, 0);
	struct association_result baseline = current_model();
	reset_case();
	for (second = 0; second <= 1152; second++) {
		uint32_t id;
		if (second % 128 == 0)
			for (id = 1; id <= 30; id++)
				model_emit(id, 3, second);
		/* 1-second cadence is high-volume, not subsecond */
		model_emit(31, 3, second);
	}
	drain();
	result = current_model();
	assert(result.status == ASSOCIATION_READY && result.sources == 31 &&
	    result.requests == 1453);
	assert(result.scenarios[1].bin == baseline.scenarios[1].bin &&
	    result.qps > baseline.qps * 4);
	assert(result.scenarios[1].lower > baseline.scenarios[1].lower * 4);
	model_snapshot(&r);
	check_model_ui(&r, "High-volume outliers");
	mono_ns += 6000000000ULL;
	check_model_ui(&r, "stale observed snapshot");
	model_snapshot(&r);
	r.polling.gap_epoch = 1;
	check_model_ui(&r, "known capture-loss");
	r.polling.gap_epoch = 0;
	r.polling.low_confidence[2] = 1;
	check_model_ui(&r, "low-confidence");
	r.polling.low_confidence[2] = 0;
	r.polling.requests[2] = 123456789012ULL;
	check_model_ui(&r, "e+10"); /* inferred output is rounded, not raw
				       request count */
	ui_context.page = 5;
	live_terminal_key(&terminal, 'm');
	assert(ui_context.population_model_view == 1);
	live_terminal_key(&terminal, 'p');
	assert(!ui_context.population_model_view &&
	    ui_context.population_poll_view == 1);
	live_terminal_key(&terminal, 'm');
	live_terminal_key(&terminal, 'b');
	assert(!ui_context.population_model_view &&
	    ui_context.population_bucket_view == 1);
	ui_context.population_poll_view = ui_context.population_bucket_view = 0;
	printf("ntpgeo model callback tests passed: %u callbacks, %u "
	       "cohorts/cases; source=%llu profile=%llu summary=%llu "
	       "snapshot=%llu result=%llu bytes; heavy requests=%llu\n",
	    callbacks, scenarios,
	    (unsigned long long)sizeof(struct live_source),
	    (unsigned long long)sizeof(struct poll_source),
	    (unsigned long long)sizeof(struct poll_summary),
	    (unsigned long long)sizeof(struct analysis_result),
	    (unsigned long long)sizeof(struct association_result),
	    (unsigned long long)result.requests);
}

int
main(int argc, char **argv)
{
	coordinator_clock.gettime = polling_test_clock;
	strlcpy(options.asn_mode, "off", sizeof(options.asn_mode));
	capture_state.io.handle = pcap_open_dead(DLT_EN10MB, 512);
	assert(capture_state.io.handle != NULL);
	capture_state.io.dlt = DLT_EN10MB;
	capture_state.io.stats_override = polling_test_pcap_stats;
	if (argc == 2 && strcmp(argv[1], "--model") == 0) {
		test_models();
		reset_case();
		pcap_close(capture_state.io.handle);
		capture_state.io.handle = NULL;
		return 0;
	}
	test_bins_and_cohorts();
	test_periodic_and_rollover();
	test_exclusions_and_modes();
	test_weights_and_stale_copy();
	test_pressure();
	test_schema_and_ui();
	printf("ntpgeo polling tests passed: %u callbacks, %u scenarios; "
	       "sizeof(source)=%llu profile=%llu input=%llu work=%llu "
	       "summary=%llu snapshot=%llu; queue=%llu batch=%llu bytes; "
	       "eligible=%llu recovered-overflows=%llu\n",
	    callbacks, scenarios,
	    (unsigned long long)sizeof(struct live_source),
	    (unsigned long long)sizeof(struct poll_source),
	    (unsigned long long)sizeof(struct poll_input),
	    (unsigned long long)sizeof(struct poll_work),
	    (unsigned long long)sizeof(struct poll_summary),
	    (unsigned long long)sizeof(struct analysis_result),
	    (unsigned long long)sizeof(polls.poll_dirty_queue),
	    (unsigned long long)(POLL_WORK_BATCH * sizeof(struct poll_work)),
	    (unsigned long long)votes(0),
	    (unsigned long long)polls.live_polling.overflows);
	reset_case();
	pcap_close(capture_state.io.handle);
	capture_state.io.handle = NULL;
	return 0;
}
