#include <assert.h>
#ifdef NDEBUG
#error characterization requires enabled assertions
#endif

/*
 * Phase 1 only: exercise the real schema/writer without capture or live data.
 * One process per case, in a disposable directory supplied by the shell test.
 */
#include "../coordinator.h"
#include "coordinator_fixture.h"

#define FIXTURE_MINUTE 28000020ULL
static const char fixture_session[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

static sqlite3_int64
scalar_on(sqlite3 *database, const char *sql)
{
	sqlite3_stmt *statement = NULL;
	assert(sqlite3_prepare_v2(database, sql, -1, &statement, NULL) ==
	    SQLITE_OK);
	assert(sqlite3_step(statement) == SQLITE_ROW);
	sqlite3_int64 value = sqlite3_column_int64(statement, 0);
	assert(sqlite3_step(statement) == SQLITE_DONE);
	assert(sqlite3_finalize(statement) == SQLITE_OK);
	return value;
}

static sqlite3_int64
scalar(const char *sql)
{
	return scalar_on(history_session.database_state.handle, sql);
}

static struct flush_job
fixture_job(uint64_t minute)
{
	size_t i;
	struct flush_job job = {0};
	job.minute = minute;
	job.persist_sources = 1;
	job.group_count = job.source_count = 2;
	job.groups = calloc(2, sizeof(*job.groups));
	job.sources = calloc(2, sizeof(*job.sources));
	assert(job.groups != NULL && job.sources != NULL);
	strlcpy(job.history.session, fixture_session,
	    sizeof(job.history.session));
	job.history.minute = minute;
	job.history.session_start_us = FIXTURE_MINUTE * 60000000ULL;
	job.history.start_us = minute * 60000000ULL;
	job.history.end_us = (minute + 1) * 60000000ULL;
	job.history.duration_us = 60000000ULL;
	job.history.closed = 1;
	job.history.session_closed = minute == FIXTURE_MINUTE + 59;
	for (i = 0; i < 2; i++) {
		struct history_group *group = &job.groups[i];
		struct live_source *source = &job.sources[i];
		uint64_t packets = i == 0 ? 2 : 3;
		if (i == 0 && minute == FIXTURE_MINUTE + 59)
			packets++;
		group->used = 1;
		group->family = i == 0 ? AF_INET : AF_INET6;
		group->asn = i == 0 ? 100 : 200;
		strlcpy(group->country, i == 0 ? "US" : "GB", CODELEN);
		group->counts.requests = group->counts.outcomes[0] = packets;
		group->counts.versions[4] = group->counts.modes[3] = packets;
		strlcpy(job.countries[i].code, group->country, CODELEN);
		job.countries[i].total = packets;
		if (i == 0)
			job.countries[i].v4 = packets;
		else
			job.countries[i].v6 = packets;
		source->used = 1;
		source->family = group->family;
		source->asn = group->asn;
		source->addr4.s_addr = htonl(0xc0000201U);
		assert(inet_pton(AF_INET6, "2001:db8::1", &source->addr6) == 1);
		strlcpy(source->country, group->country, CODELEN);
		source->minute = minute;
		source->minute_packets = source->minute_client_requests =
		    packets;
		source->minute_first_seen = source->minute_client_first =
		    (double)(minute * 60);
		source->minute_last_seen = source->minute_client_last =
		    (double)(minute * 60) + (double)(packets - 1) * 8;
		source->minute_version_mask = 8;
		source->interval_count = packets - 1;
		source->interval_sum = (double)(packets - 1) * 8;
		source->interval_min = source->interval_max = 8;
		source->interval_hist[poll_bin(8)] = packets - 1;
		source->minute_first_interval_prev =
		    source->minute_client_first;
		source->minute_first_interval = 8;
		job.packets += packets;
		job.history.totals.intervals += packets - 1;
	}
	job.history.totals.seen = job.history.totals.accounted = job.packets;
	job.history.totals.hist[poll_bin(8)] = job.history.totals.intervals;
	job.history.totals.interval_sum =
	    (double)job.history.totals.intervals * 8;
	job.history.protocol.requests = job.history.protocol.outcomes[0] =
	    job.packets;
	job.history.protocol.versions[4] = job.history.protocol.modes[3] =
	    job.packets;
	job.payload_bytes =
	    sizeof(job) + 2 * sizeof(*job.sources) + 2 * sizeof(*job.groups);
	return job;
}

static void
legacy_fixture(int malformed)
{
	assert(sqlite3_open(options.db_path,
		   &history_session.database_state.handle) == SQLITE_OK);
	assert(db_exec("CREATE TABLE traffic(minute INTEGER,country "
		       "TEXT,family INTEGER,packets INTEGER,PRIMARY "
		       "KEY(minute,country,family));"
		       "CREATE TABLE minute_stats(minute INTEGER PRIMARY "
		       "KEY,packets INTEGER);") == 0);
	if (malformed) {
		assert(
		    db_exec("CREATE TABLE source_minute(minute INTEGER,family "
			    "INTEGER,source BLOB,country TEXT,asn INTEGER);"
			    "INSERT INTO source_minute "
			    "VALUES(28000020,2,X'C0000201','US',100);") == 0);
	} else {
		assert(
		    db_exec(
			"CREATE TABLE source_minute(minute INTEGER,family "
			"INTEGER,source BLOB,country TEXT,asn INTEGER,packets "
			"INTEGER,"
			"first_seen REAL,last_seen REAL,interval_count "
			"INTEGER,interval_sum REAL,interval_min "
			"REAL,interval_max REAL,"
			"interval_hist TEXT,PRIMARY KEY(minute,family,source));"
			"WITH RECURSIVE n(m) AS(VALUES(28000020) UNION ALL "
			"SELECT m+1 FROM n WHERE m<28000079) "
			"INSERT INTO source_minute SELECT "
			"m,2,X'C0000201','US',100,2,m*60,m*60+8,1,8,8,8,'1,0,0,"
			"0,0,0,0,0,0,0,0,0,0,0,0,0' FROM n;") == 0);
	}
	assert(
	    db_exec("WITH RECURSIVE n(m) AS(VALUES(28000020) UNION ALL SELECT "
		    "m+1 FROM n WHERE m<28000079) "
		    "INSERT INTO traffic SELECT m,'US',2,2 FROM n;INSERT INTO "
		    "minute_stats SELECT minute,packets FROM traffic;") == 0);
	assert(scalar("SELECT SUM(packets) FROM traffic") == 120);
	assert(scalar("SELECT COUNT(*) FROM sqlite_master WHERE "
		      "name='schema_version'") == 0);
}

/* Reject COMMIT itself, after all legacy/new rows and coverage were written. */
static int
reject_commit(void *argument)
{
	int *remaining = argument;
	if (*remaining == 0)
		return 0;
	(*remaining)--;
	return 1;
}

static void
failure_fixture(const char *scenario)
{
	struct db_writer_result drained;
	uint64_t i;
	int reject = strcmp(scenario, "failed-commit") == 0;
	int cancel = strcmp(scenario, "cancelled") == 0;
	int sql_failure = strcmp(scenario, "failed-write") == 0;
	uint64_t submitted = sql_failure ? 3U : 2U;
	uint64_t failed = cancel ? 0U : 1U;
	uint64_t committed = cancel ? 0U : submitted - failed;
	uint64_t lost = cancel ? 2U : failed;
	if (sql_failure)
		/*
		 * Minute 28000020 only: its hour's row also takes the next
		 * minutes, told apart by their first packet's time.
		 */
		assert(db_exec("CREATE TRIGGER reject_source BEFORE INSERT ON "
			       "source_hour WHEN NEW.minute=28000020 AND "
			       "NEW.first_seen<28000021*60 "
			       "BEGIN SELECT RAISE(ABORT,'characterization "
			       "source failure'); END;") == 0);
	if (reject)
		sqlite3_commit_hook(history_session.database_state.handle,
		    reject_commit, &reject);
	accounting.mem_minute = FIXTURE_MINUTE;
	accounting.mem[0].total = accounting.mem[0].v4 = 7;
	db_writer_context_set_processor(&history_session.db_writer_context,
	    session_flush_process, &history_session);
	/*
	 * Lock before start: cancellation and job admission cannot race the
	 * worker.
	 */
	ts_mutex_lock(&history_session.db_writer_context.queue.lock);
	assert(db_writer_start(&history_session.db_writer_context.queue,
		   db_writer_worker, &history_session.db_writer_context) == 0);
	/*
	 * A failed statement must not discard the following valid queued job.
	 */
	for (i = 0; i < submitted; i++) {
		struct flush_job job = fixture_job(FIXTURE_MINUTE + i);
		assert(db_writer_queue_enqueue(&history_session
						   .db_writer_context.queue,
			   &job) == 0);
	}
	if (cancel)
		history_session.db_writer_context.queue.cancel_requested = 1;
	ts_mutex_unlock(&history_session.db_writer_context.queue.lock);
	int drain_status = db_shutdown_with_result(5000, &drained);
	assert(drain_status == 0 && drained.worker_stopped &&
	    drained.drain_complete);
	assert(history_session.db_writer_context.queue.count == 0 &&
	    history_session.db_writer_context.queue.active_bytes == 0 &&
	    history_session.db_writer_context.queue.queued_bytes == 0);
	assert(accounting.mem_minute == FIXTURE_MINUTE &&
	    accounting.mem[0].total == 7 && accounting.mem[0].v4 == 7);
	assert(sqlite3_get_autocommit(history_session.database_state.handle) &&
	    reject == 0);
	sqlite3_commit_hook(history_session.database_state.handle, NULL, NULL);
	if (drained.submitted != submitted || drained.committed != committed) {
		fprintf(stderr,
		    "unexpected drain: submitted=%llu committed=%llu "
		    "failed=%llu discarded=%llu SQLite=%s\n",
		    (unsigned long long)drained.submitted,
		    (unsigned long long)drained.committed,
		    (unsigned long long)drained.failed,
		    (unsigned long long)drained.discarded,
		    sqlite3_errmsg(history_session.database_state.handle));
		diagnostic_flush(&diagnostic_events, stderr);
	}
	assert(
	    drained.submitted == submitted && drained.committed == committed);
	assert(drained.failed == failed);
	assert(drained.discarded == lost && drained.lost_packets == lost * 5);
	assert(history_session.db_jobs_dropped == drained.discarded &&
	    history_session.db_packets_lost == drained.lost_packets);
	assert(history_session.db_write_failures == drained.failed);
	assert(scalar("SELECT COUNT(*) FROM capture_minute WHERE "
		      "minute=28000020") == 0);
	assert(
	    scalar("SELECT COUNT(*) FROM traffic WHERE minute=28000020") == 0);
	assert(scalar("SELECT COUNT(*) FROM minute_stats WHERE "
		      "minute=28000020") == 0);
	assert(scalar("SELECT COUNT(*) FROM sqlite_master WHERE "
		      "name='source_minute'") == 0);
	/* No address row holds the failed minute's packets. */
	assert(scalar("SELECT COUNT(*) FROM source_rows WHERE "
		      "first_seen<28000021*60") == 0);
	assert(scalar("SELECT COUNT(*) FROM capture_dimension WHERE "
		      "minute=28000020") == 0);
	assert(scalar("SELECT COUNT(*) FROM capture_interval WHERE "
		      "minute=28000020") == 0);
	assert(scalar("SELECT COALESCE(SUM(complete),0) FROM capture_minute") ==
	    0);
	assert(scalar("SELECT COUNT(*) FROM capture_minute") ==
	    (sqlite3_int64)committed);
	assert(scalar("SELECT COALESCE(SUM(packets),0) FROM traffic") ==
	    (sqlite3_int64)(committed * 5));
	assert(scalar("SELECT COALESCE(SUM(packets),0) FROM minute_stats") ==
	    (sqlite3_int64)(committed * 5));
	/* Two addresses; the committed minutes share one hour's rows. */
	assert(scalar("SELECT COUNT(*) FROM source_rows") ==
	    (committed != 0 ? 2 : 0));
	assert(scalar("SELECT COUNT(*) FROM capture_dimension") ==
	    (sqlite3_int64)(committed * 2));
	assert(scalar("SELECT COUNT(*) FROM capture_interval") ==
	    (sqlite3_int64)committed);
	if (sql_failure)
		assert(scalar("SELECT COUNT(*) FROM capture_minute WHERE "
			      "minute=28000021") == 1);
	if (!cancel) {
		assert(scalar("SELECT lost_jobs FROM capture_session") ==
		    (sqlite3_int64)lost);
		assert(scalar("SELECT lost_packets FROM capture_session") ==
		    (sqlite3_int64)(lost * 5));
		assert(scalar("SELECT write_failures FROM capture_session") ==
		    (sqlite3_int64)failed);
		assert(scalar("SELECT MIN(source_coverage) FROM "
			      "capture_minute") == 1);
	}
	printf("drain_status=%d submitted=%llu committed=%llu failed=%llu "
	       "lost_jobs=%llu lost_packets=%llu retained_memory=7\n",
	    drain_status, (unsigned long long)drained.submitted,
	    (unsigned long long)drained.committed,
	    (unsigned long long)drained.failed,
	    (unsigned long long)drained.discarded,
	    (unsigned long long)drained.lost_packets);
	/*
	 * Renderer baseline from actual loss/drain counters, not wall-clock
	 * timings. This is not finish_capture_state() or a capture/timeout
	 * timing test.
	 */
	struct shutdown_result result = {.final_flush_submitted = 1,
	    .database_worker_stopped = drained.worker_stopped,
	    .database_drain_complete = drained.drain_complete,
	    .database_cancelled = drained.cancelled,
	    .flush_successes = history_session.flush_successes,
	    .flush_attempts = history_session.flush_successes +
		history_session.flush_failures,
	    .flush_failures = history_session.flush_failures,
	    .write_failures = history_session.db_write_failures,
	    .lost_jobs = history_session.db_jobs_dropped,
	    .lost_packets = history_session.db_packets_lost,
	    .payload_highwater = drained.payload_highwater};
	assert(shutdown_exit_status(&result) == 1 &&
	    !shutdown_persistence_complete(&result));
	printf("shutdown_exit=%d (renderer elapsed high-water fixed at zero)\n",
	    shutdown_exit_status(&result));
	assert(shutdown_report_database(stdout, &result,
		   SHUTDOWN_STYLE_PLAIN) == 0);
	diagnostic_flush(&diagnostic_events, stderr);
}

struct commit_gate {
	pthread_mutex_t lock;
	pthread_cond_t condition;
	int ready, release, result;
	struct flush_job job;
};

static int
pause_commit(void *argument)
{
	struct commit_gate *gate = argument;
	pthread_mutex_lock(&gate->lock);
	gate->ready = 1;
	pthread_cond_broadcast(&gate->condition);
	while (!gate->release)
		pthread_cond_wait(&gate->condition, &gate->lock);
	pthread_mutex_unlock(&gate->lock);
	return 0;
}

static void *
concurrent_write(void *argument)
{
	struct commit_gate *gate = argument;
	gate->result = db_write_job(&gate->job);
	return NULL;
}

static void
concurrent_fixture(void)
{
	sqlite3 *reader;
	struct flush_job first = fixture_job(FIXTURE_MINUTE);
	assert(db_write_job(&first) == 0);
	db_writer_job_destroy(&first);
	reader = NULL;
	assert(sqlite3_open_v2(options.db_path, &reader, SQLITE_OPEN_READONLY,
		   NULL) == SQLITE_OK);
	assert(sqlite3_exec(reader, "BEGIN", NULL, NULL, NULL) == SQLITE_OK);
	assert(scalar_on(reader, "SELECT SUM(packets) FROM traffic") == 5);
	struct commit_gate gate = {.lock = PTHREAD_MUTEX_INITIALIZER,
	    .condition = PTHREAD_COND_INITIALIZER};
	gate.job = fixture_job(FIXTURE_MINUTE + 1);
	sqlite3_commit_hook(history_session.database_state.handle, pause_commit,
	    &gate);
	pthread_t writer;
	assert(pthread_create(&writer, NULL, concurrent_write, &gate) == 0);
	pthread_mutex_lock(&gate.lock);
	while (!gate.ready)
		pthread_cond_wait(&gate.condition, &gate.lock);
	assert(scalar_on(reader, "SELECT SUM(packets) FROM traffic") == 5);
	assert(scalar_on(reader, "SELECT COUNT(*) FROM capture_minute") == 1);
	assert(scalar_on(reader, "SELECT COUNT(*) FROM source_rows") == 2);
	gate.release = 1;
	pthread_cond_broadcast(&gate.condition);
	pthread_mutex_unlock(&gate.lock);
	assert(pthread_join(writer, NULL) == 0 && gate.result == 0);
	assert(scalar_on(reader, "SELECT SUM(packets) FROM traffic") == 5);
	assert(sqlite3_exec(reader, "COMMIT;BEGIN", NULL, NULL, NULL) ==
	    SQLITE_OK);
	assert(scalar_on(reader, "SELECT SUM(packets) FROM traffic") == 10);
	assert(
	    scalar_on(reader, "SELECT SUM(packets) FROM minute_stats") == 10);
	assert(scalar_on(reader,
		   "SELECT COUNT(*) FROM capture_minute WHERE complete=1 AND "
		   "source_coverage=1") == 2);
	/* The second minute adds into the same hour's two rows. */
	assert(scalar_on(reader, "SELECT COUNT(*) FROM source_rows") == 2 &&
	    scalar_on(reader, "SELECT SUM(packets) FROM source_rows") == 10);
	assert(sqlite3_close(reader) == SQLITE_OK);
	sqlite3_commit_hook(history_session.database_state.handle, NULL, NULL);
	db_writer_job_destroy(&gate.job);
	pthread_cond_destroy(&gate.condition);
	pthread_mutex_destroy(&gate.lock);
	puts("reader packets: before=5 during-commit=5 "
	     "after-commit-same-snapshot=5 reopened=10; coverage atomic");
}

int
main(int argc, char **argv)
{
	const char *scenario;
	if (argc >= 3 && strcmp(argv[1], "--exec") == 0) {
		alarm(30);
		execv(argv[2], argv + 2);
		perror("characterization exec");
		return 127;
	}
	if (argc != 2) {
		fprintf(stderr,
		    "usage: %s CASE (creates fixture.db exclusively in current "
		    "disposable directory)\n",
		    argv[0]);
		return 2;
	}
	scenario = argv[1];
	int legacy = strcmp(scenario, "legacy") == 0 ||
	    strcmp(scenario, "legacy-migrated") == 0;
	int malformed = strcmp(scenario, "malformed") == 0;
	int partial = strcmp(scenario, "partial") == 0;
	int failure = strcmp(scenario, "failed-write") == 0 ||
	    strcmp(scenario, "failed-commit") == 0 ||
	    strcmp(scenario, "cancelled") == 0;
	if (!legacy && !malformed && !partial && !failure &&
	    strcmp(scenario, "empty") != 0 &&
	    strcmp(scenario, "schema-v2") != 0 &&
	    strcmp(scenario, "concurrent") != 0)
		return 2;
	alarm(30);
	strlcpy(options.db_path, "fixture.db", sizeof(options.db_path));
	int descriptor =
	    open(options.db_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
	assert(descriptor >= 0 && close(descriptor) == 0);
	db_writer_context_init(&history_session.db_writer_context);
	diagnostic_init(&diagnostic_events);
	if (legacy || malformed) {
		legacy_fixture(malformed);
		if (malformed) {
			db_close();
			assert(db_open() == -1);
			assert(sqlite3_open(options.db_path,
				   &history_session.database_state.handle) ==
			    SQLITE_OK);
			assert(scalar("SELECT COUNT(*) FROM sqlite_master "
				      "WHERE name='schema_version'") == 0);
			assert(scalar("SELECT COUNT(*) FROM sqlite_master "
				      "WHERE name='capture_minute'") == 0);
			assert(
			    scalar("SELECT COUNT(*) FROM source_minute") == 1);
			puts("migration_exit=-1 legacy_rows_preserved=60 "
			     "schema_and_coverage_rolled_back=yes; no worker "
			     "started");
		}
		if (strcmp(scenario, "legacy-migrated") == 0) {
			db_close();
			assert(db_open() == 0);
			assert(
			    scalar("SELECT version FROM schema_version") == 5);
			assert(scalar("SELECT SUM(packets) FROM source_minute "
				      "WHERE interval_format=0") == 120);
			assert(scalar("SELECT COUNT(*) FROM source_rows") == 0);
		}
	} else {
		assert(db_open() == 0);
		if (failure)
			failure_fixture(scenario);
		else if (strcmp(scenario, "concurrent") == 0)
			concurrent_fixture();
		else if (strcmp(scenario, "empty") != 0) {
			struct historical_result result;
			uint64_t i;
			for (i = 0; i < 60; i++) {
				struct flush_job job;
				if (partial && i == 57)
					continue;
				job = fixture_job(FIXTURE_MINUTE + i);
				if (partial && i == 58)
					job.history.errors =
					    HISTORY_ERROR_SOURCE_TRACKING;
				if (partial && i == 59) {
					job.history.duration_us = 40000000ULL;
					job.history.end_us =
					    job.history.start_us +
					    job.history.duration_us;
				}
				assert(db_write_job(&job) == 0);
				db_writer_job_destroy(&job);
			}
			assert(scalar("SELECT SUM(packets) FROM traffic") ==
			    (partial ? 296 : 301));
			assert(scalar("SELECT SUM(complete) FROM "
				      "capture_minute") == (partial ? 57 : 60));
			assert(scalar("SELECT SUM(source_coverage) FROM "
				      "capture_minute") == (partial ? 58 : 60));
			assert(report_historical(history_session.database_state
						     .handle,
				   5, "", -1, 0, &result) == 0);
			assert(result.complete_minutes == (partial ? 2U : 5U));
			assert(result.partial_minutes == (partial ? 2U : 0U));
			assert(result.missing_minutes == (partial ? 1U : 0U));
			assert(
			    result.protocol.requests == (partial ? 21U : 26U));
			assert(result.qps_available == !partial);
		}
		printf("capture_minutes=%lld complete=%lld "
		       "source_coverage=%lld source_rows=%lld\n",
		    scalar("SELECT COUNT(*) FROM capture_minute"),
		    scalar(
			"SELECT COALESCE(SUM(complete),0) FROM capture_minute"),
		    scalar("SELECT COALESCE(SUM(source_coverage),0) FROM "
			   "capture_minute"),
		    scalar("SELECT COUNT(*) FROM source_rows"));
	}
	sqlite3_stmt *check = NULL;
	assert(sqlite3_prepare_v2(history_session.database_state.handle,
		   "PRAGMA integrity_check", -1, &check, NULL) == SQLITE_OK);
	assert(sqlite3_step(check) == SQLITE_ROW &&
	    strcmp((const char *)sqlite3_column_text(check, 0), "ok") == 0);
	assert(sqlite3_step(check) == SQLITE_DONE &&
	    sqlite3_finalize(check) == SQLITE_OK);
	printf("case=%s traffic_rows=%lld packets=%lld minute_markers=%lld "
	       "sqlite=%s\n",
	    scenario, scalar("SELECT COUNT(*) FROM traffic"),
	    scalar("SELECT COALESCE(SUM(packets),0) FROM traffic"),
	    scalar("SELECT COUNT(*) FROM minute_stats"), sqlite3_libversion());
	db_close();
	diagnostic_destroy(&diagnostic_events);
	db_writer_context_destroy(&history_session.db_writer_context);
	return 0;
}
