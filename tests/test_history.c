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
 * Production migrations, transactions, writer/drain and reporter queries.
 * In-memory or freshly created /tmp SQLite only; no capture or internet.
 */
#include "../src/coordinator.h"
#include "../src/history_query.h"
#include "coordinator_fixture.h"

static unsigned int checks;

static sqlite3_int64
scalar(const char *sql)
{
	sqlite3_stmt *st = NULL;
	assert(sqlite3_prepare_v2(history_session.database_state.handle, sql,
		   -1, &st, NULL) == SQLITE_OK);
	assert(sqlite3_step(st) == SQLITE_ROW);
	sqlite3_int64 value = sqlite3_column_int64(st, 0);
	sqlite3_finalize(st);
	return value;
}

static void
reset_db(void)
{
	db_writer_context_destroy(&history_session.db_writer_context);
	db_writer_context_init(&history_session.db_writer_context);
	db_close();
	strlcpy(options.db_path, ":memory:", sizeof(options.db_path));
	assert(db_open() == 0);
	workers_stop =
	    history_session.db_writer_context.queue.cancel_requested =
		history_session.db_writer_context.queue.stop_requested =
		    history_session.db_history_tainted = 0;
	history_session.db_writer_context.queue.busy =
	    history_session.inflight_set = 0;
	history_session.db_writer_context.queue.stop_requested = 0;
	history_session.db_writer_context.queue.cancel_requested = 0;
	history_session.db_writer_context.queue.head =
	    history_session.db_writer_context.queue.tail =
		history_session.db_writer_context.queue.count = 0;
	history_session.db_writer_context.queue.queued_bytes =
	    history_session.db_writer_context.queue.active_bytes =
		history_session.db_payload_highwater = 0;
	history_session.db_jobs_dropped = history_session.db_packets_lost =
	    history_session.db_write_failures =
		history_session.db_queue_rejections = 0;
	history_session.db_payload_rejections = 0;
	history_session.db_jobs_unqueued = history_session.db_packets_unqueued =
	    0;
	memset(&accounting.source_capacity, 0,
	    sizeof(accounting.source_capacity));
	accounting.source_tracking_alloc_failures =
	    accounting.asn_tracking_alloc_failures = 0;
	history_session.flush_successes = history_session.flush_failures = 0;
	history_session.session_history.active =
	    history_session.session_history.closing =
		history_session.session_history.shutdown = 0;
	memset(accounting.mem, 0, sizeof(accounting.mem));
	memset(accounting.mem_country_index, 0,
	    sizeof(accounting.mem_country_index));
	checks++;
}

static struct flush_job
job_at(const char *session, uint64_t minute, int complete)
{
	int i;
	struct flush_job job = {0};
	job.minute = minute;
	job.persist_sources = 1;
	job.packets = 5;
	strlcpy(job.countries[0].code, "US", CODELEN);
	job.countries[0].v4 = 2;
	job.countries[0].total = 2;
	strlcpy(job.countries[1].code, "GB", CODELEN);
	job.countries[1].v6 = 3;
	job.countries[1].total = 3;
	strlcpy(job.history.session, session, sizeof(job.history.session));
	job.history.minute = minute;
	job.history.session_start_us = minute * 60000000ULL;
	job.history.start_us =
	    minute * 60000000ULL + (complete ? 0 : 10000000ULL);
	job.history.end_us = (minute + 1) * 60000000ULL;
	job.history.duration_us = job.history.end_us - job.history.start_us;
	job.history.closed = 1;
	job.history.totals.seen = 6;
	job.history.totals.accounted = 5;
	job.history.totals.intervals = 3;
	job.history.totals.hist[4] = 3;
	job.history.totals.interval_sum = 192;
	job.history.protocol.requests = 5;
	job.history.protocol.outcomes[0] = 5;
	job.history.protocol.outcomes[3] = 1;
	job.history.protocol.versions[4] = 5;
	job.history.protocol.modes[3] = 5;
	job.group_count = job.source_count = 2;
	job.groups = calloc(2, sizeof(*job.groups));
	job.sources = calloc(2, sizeof(*job.sources));
	assert(job.groups != NULL && job.sources != NULL);
	for (i = 0; i < 2; i++) {
		struct live_source *src;
		struct history_group *g = &job.groups[i];
		g->family = i ? AF_INET6 : AF_INET;
		g->asn = i ? 200 : 100;
		g->used = 1;
		strlcpy(g->country, i ? "GB" : "US", CODELEN);
		g->counts.requests = (uint64_t)(i + 2);
		g->counts.outcomes[0] = (uint64_t)(i + 2);
		g->counts.versions[4] = (uint64_t)(i + 2);
		g->counts.modes[3] = (uint64_t)(i + 2);
		if (!i)
			g->counts.outcomes[3] = 1;
		src = &job.sources[i];
		src->used = 1;
		src->family = g->family;
		src->asn = g->asn;
		src->minute = minute;
		src->minute_packets = (uint64_t)(i + 2);
		strlcpy(src->country, g->country, CODELEN);
		src->addr4.s_addr = htonl(0xc0000201);
		src->addr6.s6_addr[15] = 1;
		src->minute_first_seen = (double)(minute * 60);
		src->minute_last_seen = (double)(minute * 60 + 59);
		src->interval_count = i ? 2 : 1;
		src->interval_sum = (double)src->interval_count * 64;
		src->interval_min = src->interval_max = 64;
		src->interval_hist[4] = src->interval_count;
	}
	return job;
}

static void
release_job(struct flush_job *job)
{
	free(job->sources);
	free(job->persist_rows);
	free(job->groups);
	memset(job, 0, sizeof(*job));
}

static void
test_migrations(void)
{
	char path[] = "/tmp/ntpgeo-history-schema.XXXXXX";
	int fd = mkstemp(path);
	assert(fd >= 0);
	close(fd);
	strlcpy(options.db_path, path, sizeof(options.db_path));
	assert(sqlite3_open(path, &history_session.database_state.handle) ==
	    SQLITE_OK);
	assert(
	    db_exec(
		"CREATE TABLE traffic(minute INTEGER,country TEXT,family "
		"INTEGER,packets INTEGER,PRIMARY KEY(minute,country,family));"
		"INSERT INTO traffic VALUES(7,'US',2,91);CREATE TABLE "
		"minute_stats(minute INTEGER PRIMARY KEY,packets "
		"INTEGER);INSERT INTO minute_stats VALUES(7,91);"
		"CREATE TABLE source_minute(minute INTEGER,family "
		"INTEGER,source BLOB,country TEXT,asn INTEGER,packets INTEGER,"
		"first_seen REAL,last_seen REAL,interval_count "
		"INTEGER,interval_sum REAL,interval_min REAL,interval_max "
		"REAL,interval_hist TEXT,PRIMARY KEY(minute,family,source));"
		"INSERT INTO source_minute "
		"VALUES(7,2,X'01020304','US',100,91,1,2,4,1,0,1,'1,2,3,4,5,6,7,"
		"8,9,10,11,12,13,14,15,16');") == 0);
	db_close();
	assert(db_open() == 0);
	assert(scalar("PRAGMA cache_size") == -32768);
	assert(scalar("PRAGMA synchronous") == 1);
	assert(scalar("SELECT packets FROM traffic") == 91 &&
	    scalar("SELECT packets FROM minute_stats") == 91);
	assert(scalar("SELECT interval_format FROM source_minute") == 0);
	assert(scalar("SELECT "
		      "interval_hist='1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16' "
		      "FROM source_minute") == 1);
	assert(scalar("SELECT version FROM schema_version") ==
	    HISTORY_SCHEMA_VERSION);
	db_close();
	assert(db_open() == 0 && scalar("SELECT COUNT(*) FROM traffic") == 1);
	assert(db_exec("UPDATE schema_version SET version=99") == 0);
	db_close();
	assert(db_open() == -1 && db_open_readonly() == -1);
	assert(sqlite3_open(path, &history_session.database_state.handle) ==
	    SQLITE_OK);
	assert(scalar("SELECT version FROM schema_version") == 99);
	assert(scalar("SELECT packets FROM traffic") == 91);
	assert(db_exec("UPDATE schema_version SET version=4294967297") == 0);
	db_close();
	/* must not truncate the future version to int 1 */
	assert(db_open() == -1);
	unlink(path);
	char broken[] = "/tmp/ntpgeo-history-rollback.XXXXXX";
	fd = mkstemp(broken);
	assert(fd >= 0);
	close(fd);
	strlcpy(options.db_path, broken, sizeof(options.db_path));
	assert(sqlite3_open(broken, &history_session.database_state.handle) ==
	    SQLITE_OK);
	assert(db_exec("CREATE TABLE source_minute(minute INTEGER,family "
		       "INTEGER,source BLOB,country TEXT,asn INTEGER);INSERT "
		       "INTO source_minute VALUES(3,2,X'01','US',1);") == 0);
	db_close();
	assert(db_open() == -1);
	assert(sqlite3_open(broken, &history_session.database_state.handle) ==
	    SQLITE_OK);
	assert(scalar("SELECT COUNT(*) FROM sqlite_master WHERE "
		      "name='schema_version'") == 0);
	assert(scalar("SELECT COUNT(*) FROM sqlite_master WHERE "
		      "name='traffic'") == 0);
	assert(scalar("SELECT COUNT(*) FROM source_minute") == 1);
	db_close();
	unlink(broken);
	checks++;
}

static void
test_live_deltas(void)
{
	struct flush_job final;
	int step;
	reset_db();
	session_flush_begin(&history_session, realtime_us(), monotonic_ns());
	for (step = 0; step < 2; step++) {
		struct flush_job job;
		strlcpy(accounting.mem[0].code, "US", CODELEN);
		accounting.mem[0].total = accounting.mem[0].v4 = 1;
		accounting.packet_counts.seen++;
		accounting.packets_accounted++;
		accounting.packet_counts.requests++;
		accounting.packet_counts.data++;
		assert(session_flush_record(&history_session, "US", 100,
			   AF_INET, PACKET_DATA, 4, 3) == 0);
		assert(session_flush_enqueue(&history_session, 0) == 0 &&
		    accounting.mem[0].total == 0 &&
		    history_session.session_history.group_count == 0);
		assert(db_writer_queue_take(&history_session.db_writer_context
						.queue,
			   &job) == 0);
		assert(job.history.protocol.requests == 1 &&
		    job.history.totals.accounted == 1 && job.group_count == 1);
		assert(db_write_job(&job) == 0);
		release_job(&job);
	}
	assert(scalar("SELECT requests FROM capture_minute") == 2 &&
	    scalar("SELECT requests FROM capture_dimension") == 2);
	assert(scalar("SELECT complete FROM capture_minute") == 0);
	strlcpy(accounting.mem[0].code, "US", CODELEN);
	accounting.mem[0].total = accounting.mem[0].v4 = 3;
	session_flush_record(&history_session, "US", 100, AF_INET, PACKET_DATA,
	    4, 3);
	history_session.db_writer_context.queue.count = DB_QUEUE_CAPACITY;
	assert(session_flush_enqueue(&history_session, 0) == -1 &&
	    accounting.mem[0].total == 3 &&
	    history_session.session_history.delta.requests == 1 &&
	    history_session.session_history.group_count == 1);
	history_session.db_writer_context.queue.count = 0;
	history_session.session_history.shutdown = 1;
	assert(session_flush_enqueue(&history_session, 1) == 0);
	assert(db_writer_queue_take(&history_session.db_writer_context.queue,
		   &final) == 0);
	assert(final.history.errors != 0 && final.history.closed &&
	    final.history.session_closed);
	assert(db_write_job(&final) == 0);
	release_job(&final);
	assert(scalar("SELECT closed FROM capture_session") == 1 &&
	    scalar("SELECT complete FROM capture_minute") == 0);
	history_session.session_history.active =
	    history_session.session_history.shutdown = 0;
}

static void
test_windows_filters_and_restart(void)
{
	uint64_t m;
	size_t i;
	reset_db();
	const uint64_t first = 30000;
	for (m = first; m < first + 5; m++) {
		struct flush_job job = job_at("run-a", m, 1);
		assert(db_write_job(&job) == 0);
		release_job(&job);
	}
	struct historical_result result;
	assert(report_historical(history_session.database_state.handle, 5, "",
		   -1, 0, &result) == 0);
	assert(result.start_minute == first && result.end_minute == first + 5 &&
	    result.complete_minutes == 5 && result.qps_available);
	assert(result.protocol.requests == 25 &&
	    result.protocol.outcomes[0] == 25 &&
	    result.protocol.outcomes[3] == 5);
	assert(result.protocol.versions[4] == 25 &&
	    result.protocol.modes[3] == 25 && result.countries == 2 &&
	    result.asns == 2);
	assert(result.request_qps == 25.0 / 300.0);
	assert(report_historical(history_session.database_state.handle, 5, "US",
		   100, AF_INET, &result) == 0 &&
	    result.protocol.requests == 10 && result.protocol.outcomes[3] == 5);
	assert(result.protocol.versions[4] == 10 &&
	    result.protocol.modes[3] == 10 && result.countries == 1 &&
	    result.asns == 1);
	assert(report_historical(history_session.database_state.handle, 5, "GB",
		   200, AF_INET6, &result) == 0 &&
	    result.protocol.requests == 15 && result.protocol.outcomes[3] == 0);
	assert(report_historical(history_session.database_state.handle, 5, "US",
		   200, AF_INET, &result) == 0 &&
	    result.protocol.requests == 0 && result.countries == 0 &&
	    result.qps_available);
	assert(scalar("SELECT SUM(count) FROM capture_interval") == 15);
	static const char *const windows[] = {"5m", "1h", "6h", "24h", "72h",
	    "7d"};
	for (i = 0; i < 6; i++) {
		unsigned int minutes = history_window_minutes(windows[i]);
		assert(minutes > 0);
		assert(report_historical(history_session.database_state.handle,
			   minutes, "", -1, 0, &result) == 0);
		assert(result.end_minute == first + 5 &&
		    result.start_minute == first + 5 - minutes);
		assert(result.missing_minutes == minutes - 5 &&
		    result.qps_available == (minutes == 5));
	}
	assert(history_window_minutes("15m") == 0);
	/*
	 * The minute still being written leaves the window: the five complete
	 * ones before it give the rate. Until 3.90.0 it kept the window, and
	 * the rate was N/A whenever capture ran.
	 */
	struct flush_job partial = job_at("run-a", first + 5, 0);
	partial.history.closed = 0;
	assert(db_write_job(&partial) == 0);
	release_job(&partial);
	assert(report_historical(history_session.database_state.handle, 5, "",
		   -1, 0, &result) == 0 &&
	    result.newest_left_out && result.end_minute == first + 5 &&
	    result.partial_minutes == 0 && result.protocol.requests == 25 &&
	    result.qps_available && result.request_qps == 25.0 / 300.0);
	assert(result.actual_end_us <= (first + 5) * 60000000ULL);
	/* Two runs in the newest minute: unfinished too. */
	struct flush_job restarted = job_at("run-b", first + 5, 0);
	restarted.history.session_closed = 1;
	assert(db_write_job(&restarted) == 0);
	release_job(&restarted);
	assert(scalar("SELECT COUNT(*) FROM capture_minute WHERE "
		      "minute=30005") == 2);
	assert(scalar("SELECT COUNT(*) FROM capture_session") == 2);
	assert(report_historical(history_session.database_state.handle, 5, "",
		   -1, 0, &result) == 0 &&
	    result.newest_left_out && result.protocol.requests == 25 &&
	    result.qps_available);
	/* At most one minute: a 6-minute window has none before it whole. */
	assert(report_historical(history_session.database_state.handle, 60,
		   "", -1, 0, &result) == 0 &&
	    !result.newest_left_out && !result.qps_available &&
	    result.end_minute == first + 6 && result.protocol.requests == 35);
	/*
	 * Schema 4 marks a minute whose old format tags were not 1 (see
	 * upgrade).
	 */
	assert(db_exec("UPDATE capture_minute SET errors=errors|256 WHERE "
		       "minute=30004") == 0);
	assert(report_historical(history_session.database_state.handle, 5, "",
		   -1, 0, &result) == 0 &&
	    result.incompatible_minutes == 1 && !result.qps_available &&
	    !result.newest_left_out && result.end_minute == first + 6);
	/* incompatible bucket's five requests excluded */
	assert(result.protocol.requests == 25);
	assert(db_exec("UPDATE capture_minute SET errors=errors&~256;UPDATE "
		       "capture_minute SET errors=errors|256 "
		       "WHERE run=(SELECT run FROM capture_session WHERE "
		       "session_id='run-a')") == 0);
	assert(report_historical(history_session.database_state.handle, 5, "",
		   -1, 0, &result) == 0 &&
	    result.incompatible_minutes == 5 && !result.qps_available);
	/* only independently compatible run-b survives */
	assert(result.protocol.requests == 5);
}

static void
test_transactions_retention_readonly(void)
{
	struct flush_job job;
	reset_db();
	job = job_at("reject", 200, 1);
	assert(db_exec("CREATE TRIGGER reject_history BEFORE INSERT ON "
		       "capture_dimension BEGIN SELECT RAISE(ABORT,'fixture "
		       "rejection'); END;") == 0);
	assert(db_write_job(&job) == -1 &&
	    scalar("SELECT COUNT(*) FROM traffic") == 0 &&
	    scalar("SELECT COUNT(*) FROM capture_minute") == 0);
	assert(db_exec("DROP TRIGGER reject_history") == 0);
	history_session.db_history_tainted = 1;
	assert(db_write_job(&job) == 0);
	assert(scalar("SELECT complete FROM capture_minute") == 0);
	release_job(&job);
	history_session.db_history_tainted = 0;
	uint64_t current = now_minute();
	/* Runs go a whole hour after the cutoff, with their hourly rows. */
	job = job_at("expired", current - RETENTION_MINUTES - 121, 1);
	assert(db_write_job(&job) == 0);
	release_job(&job);
	job = job_at("retained", current - RETENTION_MINUTES, 1);
	assert(db_write_job(&job) == 0);
	release_job(&job);
	assert(purge_old() == 0);
	assert(scalar("SELECT COUNT(*) FROM capture_session WHERE "
		      "session_id='expired'") == 0);
	assert(scalar("SELECT COUNT(*) FROM capture_minute") == 1 &&
	    scalar("SELECT COUNT(*) FROM capture_dimension") == 2);
	char path[] = "/tmp/ntpgeo-history-readonly.XXXXXX";
	int fd = mkstemp(path);
	assert(fd >= 0);
	close(fd);
	db_close();
	strlcpy(options.db_path, path, sizeof(options.db_path));
	assert(db_open() == 0);
	job = job_at("ro", 600, 1);
	assert(db_write_job(&job) == 0);
	release_job(&job);
	sqlite3_int64 version = scalar("PRAGMA schema_version"),
		      count = scalar("SELECT SUM(packets) FROM traffic");
	db_close();
	assert(db_open_readonly() == 0 &&
	    sqlite3_db_readonly(history_session.database_state.handle,
		"main") == 1);
	assert(sqlite3_exec(history_session.database_state.handle,
		   "UPDATE traffic SET packets=0", NULL, NULL,
		   NULL) == SQLITE_READONLY);
	assert(db_exec("CREATE TEMP TABLE memory_only AS SELECT * FROM "
		       "traffic") == 0 &&
	    scalar("SELECT COUNT(*) FROM memory_only") == 2);
	assert(scalar("PRAGMA schema_version") == version &&
	    scalar("SELECT SUM(packets) FROM traffic") == count);
	struct historical_result result;
	assert(report_historical(history_session.database_state.handle, 5, "US",
		   100, AF_INET, &result) == 0 &&
	    result.protocol.requests == 2);
	sqlite3 *writer = NULL;
	assert(sqlite3_open(path, &writer) == SQLITE_OK);
	assert(sqlite3_exec(writer, "UPDATE traffic SET packets=packets+2",
		   NULL, NULL, NULL) == SQLITE_OK);
	sqlite3_close(writer);
	assert(scalar("SELECT SUM(packets) FROM traffic") == 5); /* read
								    transaction
								    remains one
								    epoch */
	db_close();
	assert(db_open_readonly() == 0 &&
	    scalar("SELECT SUM(packets) FROM traffic") == 9);
	db_close();
	unlink(path);
}

/*
 * stats reads the poll intervals the writer stored, all addresses only:
 * five minutes of 3 intervals each, then one minute of an old format.
 */
static void
test_stats_intervals_filters(void)
{
	FILE *output;
	uint64_t m;
	int pass;
	char path[] = "/tmp/ntpgeo-history-stats.XXXXXX";
	int fd = mkstemp(path);
	assert(fd >= 0);
	close(fd);
	db_close();
	strlcpy(options.db_path, path, sizeof(options.db_path));
	assert(db_open() == 0);
	for (m = 30000; m < 30005; m++) {
		struct flush_job job = job_at("stats", m, 1);
		assert(db_write_job(&job) == 0);
		release_job(&job);
	}
	db_close();
	char text[8192];
	for (pass = 0; pass < 3; pass++) {
		if (pass == 1) {
			strlcpy(options.filter_country, "US", CODELEN);
			options.filter_asn = 100;
			options.filter_family = AF_INET;
		}
		if (pass == 2) {
			sqlite3 *writer;
			options.filter_country[0] = '\0';
			options.filter_asn = -1;
			options.filter_family = 0;
			assert(sqlite3_open(path, &writer) == SQLITE_OK);
			assert(sqlite3_exec(writer,
				   "UPDATE capture_minute SET errors=256 WHERE "
				   "minute=30004",
				   NULL, NULL, NULL) == SQLITE_OK);
			sqlite3_close(writer);
		}
		output = tmpfile();
		assert(output != NULL);
		fflush(stdout);
		int saved = dup(STDOUT_FILENO);
		assert(saved >= 0 && dup2(fileno(output), STDOUT_FILENO) >= 0);
		assert(sandboxed_stats("5m") == 0);
		fflush(stdout);
		assert(dup2(saved, STDOUT_FILENO) >= 0);
		close(saved);
		rewind(output);
		size_t length = fread(text, 1, sizeof(text) - 1, output);
		text[length] = '\0';
		fclose(output);
		if (pass == 0)
			assert(strstr(text, "Poll intervals: count=15 "
					    "median=[64,128)s") != NULL &&
			    strstr(text, "  [64,128)s: 15\n") != NULL);
		if (pass == 1)
			assert(strstr(text, "Poll intervals: N/A") != NULL &&
			    strstr(text, "  [64,128)s:") == NULL &&
			    strstr(text, "Observed requests: 10\n") != NULL);
		if (pass == 2)
			assert(strstr(text, "Poll intervals: count=12 ") !=
			    NULL);
	}
	unlink(path);
	checks++;
}

static void
push_job(struct flush_job job)
{
	if (job.payload_bytes == 0)
		job.payload_bytes = sizeof(job);
	assert(db_writer_queue_enqueue(&history_session.db_writer_context.queue,
		   &job) == 0);
}

static void
test_source_tracking_taint(void)
{
	int allocation_loss;
	for (allocation_loss = 0; allocation_loss < 2; allocation_loss++) {
		struct flush_job clean;
		int periodic;
		size_t i;
		reset_db();
		session_flush_begin(&history_session, realtime_us(),
		    monotonic_ns());
		if (allocation_loss)
			accounting.source_tracking_alloc_failures = 1;
		else
			accounting.source_capacity.limit_rejections = 1;
		for (periodic = 0; periodic < 2; periodic++) {
			struct flush_job job;
			assert(session_flush_enqueue(&history_session,
				   periodic) == 0);
			assert(
			    db_writer_queue_take(&history_session
						     .db_writer_context.queue,
				&job) == 0);
			assert(
			    job.history.errors & HISTORY_ERROR_SOURCE_TRACKING);
			assert(db_write_job(&job) == 0);
			release_job(&job);
			/*
			 * The accepted delta baseline must not erase cumulative
			 * source loss.
			 */
			history_session.session_history.errors = 0;
		}
		clean = job_at("tracking-coverage", 1500, 1);
		struct flush_job tainted = job_at("tracking-coverage", 1501, 1);
		tainted.history.errors = HISTORY_ERROR_SOURCE_TRACKING;
		for (i = 0; i < 2; i++) {
			clean.sources[i].minute_client_requests =
			    (uint64_t)i + 2;
			tainted.sources[i].minute_client_requests =
			    (uint64_t)i + 2;
		}
		assert(
		    db_write_job(&clean) == 0 && db_write_job(&tainted) == 0);
		assert(scalar("SELECT source_coverage FROM capture_minute "
			      "WHERE minute=1500") == 1);
		assert(scalar("SELECT source_coverage FROM capture_minute "
			      "WHERE minute=1501") == 0);
		assert(scalar("SELECT complete FROM capture_minute WHERE "
			      "minute=1501") == 0);
		release_job(&clean);
		release_job(&tainted);
	}
}

static void
test_queue_and_shutdown(void)
{
	uint64_t i;
	reset_db();
	accounting.mem_minute = now_minute();
	strlcpy(accounting.mem[0].code, "US", CODELEN);
	accounting.mem[0].total = accounting.mem[0].v4 = 9;
	history_session.db_writer_context.queue.count = DB_QUEUE_CAPACITY;
	assert(session_flush_enqueue(&history_session, 0) == -1 &&
	    accounting.mem[0].total == 9 &&
	    history_session.db_queue_rejections == 1);
	history_session.db_writer_context.queue.count = 0;
	history_session.db_writer_context.queue.queued_bytes =
	    DB_PAYLOAD_BYTE_LIMIT;
	assert(session_flush_enqueue(&history_session, 0) == -1 &&
	    accounting.mem[0].total == 9 &&
	    history_session.db_payload_rejections == 1);
	history_session.db_writer_context.queue.queued_bytes = 0;
	assert(session_flush_enqueue(&history_session, 0) == 0 &&
	    accounting.mem[0].total == 0);
	assert(db_shutdown(1000) == 0);
	assert(history_session.flush_successes == 1 &&
	    history_session.db_writer_context.queue.count == 0 &&
	    scalar("SELECT SUM(packets) FROM traffic") == 9);
	reset_db();
	for (i = 0; i < 3; i++)
		push_job(job_at("normal-final", 900 + i, 1));
	assert(db_shutdown(1000) == 0);
	assert(history_session.flush_successes == 3 &&
	    scalar("SELECT SUM(packets) FROM traffic") == 15 &&
	    scalar("SELECT COUNT(*) FROM capture_minute") == 3);
	reset_db();
	assert(
	    db_exec("CREATE TRIGGER fail_job BEFORE INSERT ON capture_minute "
		    "BEGIN SELECT RAISE(ABORT,'commit fixture'); END;") == 0);
	push_job(job_at("failed", 1000, 1));
	assert(db_shutdown(1000) == 0);
	assert(history_session.db_write_failures == 1 &&
	    history_session.db_jobs_dropped == 1 &&
	    history_session.db_packets_lost == 5 &&
	    scalar("SELECT COUNT(*) FROM capture_minute") == 0);
	/*
	 * Timeouts, the extra wait for a job still being written and the
	 * cancel apply to the writer process: tests/test_session_pump.c.
	 */
}

/* The rate report's figures for HOURS over the open database. */
static struct history_rate_result
rate_of(int hours)
{
	struct history_query query;
	struct history_rate_result result;

	history_query_attach(&query, history_session.database_state.handle);
	assert(history_query_rate(&query, hours, &result) == 0);
	history_query_close(&query);
	return result;
}

/*
 * rate: the minute still being written leaves the window and the rolling
 * rates, and a minute capture did not watch whole is not counted as one.
 * Until 3.90.0 the 1-minute rate divided the open minute's packets so far
 * by 60 seconds, and a restart's minute counted as whole.
 */
static void
test_rate_window(void)
{
	struct history_rate_result r;
	struct flush_job job;
	const uint64_t first = 50000;
	uint64_t m;

	reset_db();
	for (m = first; m < first + 60; m++) {
		job = job_at("rate-a", m, 1);
		assert(db_write_job(&job) == 0);
		release_job(&job);
	}
	job = job_at("rate-a", first + 60, 1);
	job.history.closed = 0;
	job.history.end_us -= 40000000ULL;
	job.history.duration_us -= 40000000ULL;
	job.countries[1].v6 = job.countries[1].total = 0;
	assert(db_write_job(&job) == 0);
	release_job(&job);
	r = rate_of(1);
	assert(r.newest_left_out && r.end == first + 60 && r.minutes == 60 &&
	    r.partial_minutes == 0 && r.total == 300);
	assert(r.rolling_minutes[0] == 1 && r.rolling_partial[0] == 0 &&
	    r.rolling_packets[0] == 5);
	assert(r.rolling_minutes[3] == 60 && r.rolling_packets[3] == 300);

	/* A restart's partial minute inside the window. */
	reset_db();
	for (m = first; m < first + 3; m++) {
		job = job_at("rate-b", m, 1);
		assert(db_write_job(&job) == 0);
		release_job(&job);
	}
	job = job_at("rate-c", first + 3, 0);
	assert(db_write_job(&job) == 0);
	release_job(&job);
	job = job_at("rate-c", first + 4, 1);
	assert(db_write_job(&job) == 0);
	release_job(&job);
	r = rate_of(1);
	assert(!r.newest_left_out && r.end == first + 5 &&
	    r.partial_minutes == 1 && r.total == 25);
	assert(r.rolling_minutes[0] == 1 && r.rolling_partial[0] == 0);
	assert(r.rolling_minutes[1] == 5 && r.rolling_partial[1] == 1);
}

int
main(void)
{
	test_migrations();
	test_live_deltas();
	test_windows_filters_and_restart();
	test_rate_window();
	test_transactions_retention_readonly();
	test_stats_intervals_filters();
	test_source_tracking_taint();
	test_queue_and_shutdown();
	printf("ntpgeo history tests passed: %u database scenarios; "
	       "history-group=%llu period=%llu totals=%llu job=%llu "
	       "result=%llu fixed-groups=%llu bytes\n",
	    checks, (unsigned long long)sizeof(struct history_group),
	    (unsigned long long)sizeof(struct history_period),
	    (unsigned long long)sizeof(struct history_totals),
	    (unsigned long long)sizeof(struct flush_job),
	    (unsigned long long)sizeof(struct historical_result),
	    (unsigned long long)sizeof(history_session.session_history.groups));
	db_close();
	return 0;
}
