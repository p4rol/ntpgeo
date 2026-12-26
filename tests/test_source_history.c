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

#include "../src/coordinator.h"
#include "coordinator_fixture.h"
#include "history_v2_schema.h"

static sqlite3_int64
value(const char *sql)
{
	sqlite3_stmt *st = NULL;
	if (sqlite3_prepare_v2(history_session.database_state.handle, sql, -1,
		&st, NULL) != SQLITE_OK)
		fprintf(stderr, "%s: %s\n", sql,
		    sqlite3_errmsg(history_session.database_state.handle));
	assert(st != NULL);
	assert(sqlite3_step(st) == SQLITE_ROW);
	sqlite3_int64 result = sqlite3_column_int64(st, 0);
	sqlite3_finalize(st);
	return result;
}

static int
covered(uint64_t start, uint64_t end)
{
	struct history_query query;
	history_query_attach(&query, history_session.database_state.handle);
	int rc = history_query_source_coverage(&query, start, end);
	history_query_close(&query);
	return rc;
}

/* The stats figures of the last WINDOW minutes, from the open database. */
static int
historical(unsigned int window, const char *country, int asn, int family,
    struct historical_result *result)
{
	return report_historical(history_session.database_state.handle, window,
	    country, asn, family, result);
}

static void
fresh(void)
{
	db_writer_context_destroy(&history_session.db_writer_context);
	db_writer_context_init(&history_session.db_writer_context);
	db_close();
	strlcpy(options.db_path, ":memory:", sizeof(options.db_path));
	assert(db_open() == 0);
	history_session.db_history_tainted =
	    history_session.db_writer_context.queue.cancel_requested =
		history_session.db_writer_context.queue.stop_requested =
		    workers_stop = 0;
	history_session.db_writer_context.queue.busy =
	    history_session.inflight_set = 0;
	history_session.db_writer_context.queue.stop_requested = 0;
	history_session.db_writer_context.queue.cancel_requested = 0;
	history_session.db_writer_context.queue.head =
	    history_session.db_writer_context.queue.tail =
		history_session.db_writer_context.queue.count = 0;
	history_session.db_jobs_dropped = history_session.db_packets_lost =
	    history_session.db_write_failures =
		history_session.flush_successes = 0;
	history_session.db_jobs_unqueued = history_session.db_packets_unqueued =
	    0;
}

static struct live_source
row(uint64_t minute, uint32_t id, uint64_t requests, double first, double last,
    unsigned int period)
{
	struct live_source source = {0};
	source.used = 1;
	source.family = AF_INET;
	source.addr4.s_addr = htonl(0xc0000000U + id);
	source.minute = minute;
	source.minute_packets = source.minute_client_requests = requests;
	strlcpy(source.country, id % 2 ? "US" : "GB", CODELEN);
	source.asn = id % 2 ? 100 : 200;
	source.minute_first_seen = source.minute_client_first = first;
	source.minute_last_seen = source.minute_client_last = last;
	source.minute_version_mask = 8;
	source.version_mask = 15;
	if (requests > 1) {
		source.interval_count = requests - 1;
		source.interval_sum = (double)(requests - 1) * period;
		source.interval_hist[poll_bin(period)] = requests - 1;
		source.minute_first_interval_prev = first;
		source.minute_first_interval = period;
	}
	return source;
}

static void
period_row(const char *session, uint64_t minute, int complete,
    int source_coverage)
{
	char sql[2048];
	snprintf(sql, sizeof(sql),
	    "INSERT OR IGNORE INTO "
	    "capture_session(session_id,start_us,end_us,closed) "
	    "VALUES('%s',%llu,%llu,1)",
	    session, (unsigned long long)(minute * 60000000ULL),
	    (unsigned long long)((minute + 1) * 60000000ULL));
	assert(db_exec(sql) == 0);
	snprintf(sql, sizeof(sql),
	    "INSERT INTO "
	    "capture_minute(minute,run,start_us,end_us,duration_us,closed,"
	    "complete,errors,seen,rejected,ignored,pre_truncated,accounted,"
	    "requests,data,control,private,invalid,truncated,interval_count,"
	    "interval_sum,source_format,source_coverage) "
	    "SELECT "
	    "%llu,run,%llu,%llu,60000000,1,%d,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,%d "
	    "FROM capture_session WHERE session_id='%s'",
	    (unsigned long long)minute,
	    (unsigned long long)(minute * 60000000ULL),
	    (unsigned long long)((minute + 1) * 60000000ULL), complete,
	    source_coverage, session);
	assert(db_exec(sql) == 0);
}

/* The same minute in a schema 1-3 file; metric_format 1 unless given. */
static void
period_row_v2(const char *session, uint64_t minute, int metric_format)
{
	char sql[2048];
	snprintf(sql, sizeof(sql),
	    "INSERT OR IGNORE INTO capture_session "
	    "VALUES('%s',1,1,1,%llu,%llu,1,0,0,0)",
	    session, (unsigned long long)(minute * 60000000ULL),
	    (unsigned long long)((minute + 1) * 60000000ULL));
	assert(db_exec(sql) == 0);
	snprintf(sql, sizeof(sql),
	    "INSERT INTO "
	    "capture_minute(session_id,minute,start_us,end_us,duration_us,"
	    "closed,complete,metric_format,interval_format,errors,seen,"
	    "rejected,ignored,pre_truncated,accounted,requests,data,control,"
	    "private,invalid,truncated,interval_count,interval_sum,interval_"
	    "hist,source_format,source_coverage) "
	    "VALUES('%s',%llu,%llu,%llu,60000000,1,1,%d,1,0,0,0,0,0,0,0,0,0,0,"
	    "0,0,0,0,'',1,1)",
	    session, (unsigned long long)minute,
	    (unsigned long long)(minute * 60000000ULL),
	    (unsigned long long)((minute + 1) * 60000000ULL), metric_format);
	assert(db_exec(sql) == 0);
	snprintf(sql, sizeof(sql),
	    "INSERT INTO capture_dimension "
	    "VALUES('%s',%llu,'US',100,2,5,5,0,0,0,0,0,0,0,5,0,0,5,0,0,0,0)",
	    session, (unsigned long long)minute);
	assert(db_exec(sql) == 0);
}

static void
test_migration_and_snapshot(void)
{
	struct live_source a;
	char path[] = "/tmp/ntpgeo-source-v1.XXXXXX";
	int fd = mkstemp(path);
	assert(fd >= 0);
	close(fd);
	strlcpy(options.db_path, path, sizeof(options.db_path));
	assert(sqlite3_open(path, &history_session.database_state.handle) ==
	    SQLITE_OK);
	assert(db_exec(history_v2_schema_sql) == 0);
	assert(db_exec("INSERT INTO schema_version VALUES(1,1);INSERT INTO "
		       "capture_session VALUES('old',1,1,1,0,0,1,0,0,0)") == 0);
	db_close();
	assert(
	    db_open() == 0 && value("SELECT version FROM schema_version") == 5);
	assert(value("SELECT run FROM capture_session WHERE "
		     "session_id='old'") == 1);
	assert(value("SELECT COUNT(*) FROM sqlite_master WHERE name IN "
		     "('capture_run','source_minute','old_session')") == 0);
	assert(value("SELECT instr(sql,'WITHOUT ROWID') FROM sqlite_master "
		     "WHERE name='source_history'") > 0);
	assert(value("SELECT COUNT(*) FROM sqlite_master WHERE "
		     "name='capture_source'") == 0);
	assert(value("SELECT COUNT(*) FROM pragma_table_info('capture_minute') "
		     "WHERE name='source_format'") == 1);
	db_close();
	assert(db_open() == 0 &&
	    value("SELECT COUNT(*) FROM capture_session") == 1);
	a = row(100, 1, 5, 6000, 6256, 64);
	assert(
	    db_source_history("a", &a) == 0 && db_source_history("a", &a) == 0);
	/*
	 * Minutes add into their hour's row (each minute is written once in
	 * capture); hourly rows store every value, without "same as" NULLs.
	 */
	assert(value("SELECT SUM(client_requests) FROM source_rows") == 10 &&
	    value("SELECT version_mask FROM source_rows") == 8);
	assert(value("SELECT (last_seen IS NULL)+(client_first IS "
		     "NULL)+(client_last IS NULL) FROM source_hour") == 0);
	assert(value("SELECT client_first=first_seen AND client_last=6256 AND "
		     "first_interval=64 FROM source_rows") == 1);
	a.minute_client_requests = 6;
	a.minute_packets = 6;
	a.interval_count = 5;
	a.interval_hist[4] = 5;
	a.interval_sum = 320;
	assert(db_source_history("a", &a) == 0 &&
	    value("SELECT SUM(client_requests) FROM source_rows") == 16);
	assert(db_source_history("b", &a) == 0 &&
	    value("SELECT COUNT(*) FROM source_rows") == 2);
	assert(value("SELECT COUNT(DISTINCT run) FROM source_rows") == 2 &&
	    value("SELECT COUNT(*) FROM capture_session") == 3);
	assert(db_exec("UPDATE schema_version SET version=6") == 0);
	db_close();
	assert(db_open() == -1 && db_open_readonly() == -1);
	unlink(path);
}

/* ntpgeo stats WINDOW, sandboxed as the command runs, into TEXT. */
static void
stats_text(const char *window, char *text, size_t size)
{
	int saved;
	FILE *output = tmpfile();
	assert(output != NULL);
	fflush(stdout);
	saved = dup(STDOUT_FILENO);
	assert(saved >= 0 && dup2(fileno(output), STDOUT_FILENO) >= 0);
	assert(sandboxed_stats(window) == 0);
	fflush(stdout);
	assert(dup2(saved, STDOUT_FILENO) >= 0);
	close(saved);
	rewind(output);
	size_t length = fread(text, 1, size - 1, output);
	text[length] = '\0';
	fclose(output);
}

/*
 * A schema-1 file with the per-minute address rows an old version wrote:
 * the upgrade keeps them until retention empties them, and no report reads
 * them since 3.94.0.
 */
static void
test_migrated_legacy_rows(void)
{
	struct historical_result result;
	db_close();
	char path[] = "/tmp/ntpgeo-source-legacy.XXXXXX";
	int fd = mkstemp(path);
	assert(fd >= 0);
	close(fd);
	strlcpy(options.db_path, path, sizeof(options.db_path));
	assert(sqlite3_open(path, &history_session.database_state.handle) ==
		SQLITE_OK &&
	    db_exec(history_v2_schema_sql) == 0);
	assert(db_exec(
		   "INSERT INTO schema_version VALUES(1,1);"
		   "CREATE TABLE source_minute(minute INTEGER NOT NULL,family "
		   "INTEGER NOT NULL,source BLOB NOT NULL,"
		   "country TEXT NOT NULL,asn INTEGER NOT NULL,packets INTEGER "
		   "NOT NULL,first_seen REAL NOT NULL,last_seen REAL NOT NULL,"
		   "interval_count INTEGER NOT NULL,interval_sum REAL NOT "
		   "NULL,interval_min REAL NOT NULL,interval_max REAL NOT NULL,"
		   "interval_hist TEXT NOT NULL,PRIMARY "
		   "KEY(minute,family,source));"
		   "WITH RECURSIVE n(m) AS(VALUES(30000) UNION ALL SELECT m+1 "
		   "FROM n WHERE m<30001) "
		   "INSERT INTO source_minute SELECT "
		   "m,2,X'C0000001','US',100,2,m*60,m*60+8,1,8,8,8,'0,0,0,0,0,"
		   "0,0,0,0,0,0' FROM n "
		   "UNION ALL SELECT "
		   "m,2,X'C0000002','GB',200,9,m*60,m*60+32,8,32,4,4,'0,0,0,0,"
		   "0,0,0,0,0,0,0' FROM n") == 0);
	db_close();
	assert(
	    db_open() == 0 && value("SELECT version FROM schema_version") == 5);
	assert(value("SELECT COUNT(*) FROM source_minute") == 4 &&
	    value("SELECT COUNT(*) FROM source_rows") == 0);
	db_close();
	/* stats has no minute rows to read: an empty window, not a failure. */
	assert(db_open_readonly() == 0 &&
	    historical(60, "", -1, 0, &result) == 0 &&
	    result.covered_minutes == 0 && !result.sources_available);
	assert(value("SELECT SUM(packets) FROM source_minute") == 22);
	db_close();
	unlink(path);
}

/*
 * The busiest addresses' share over six complete hours: one address with 601
 * packets and 100 with 5. Filters, the unfinished newest minute, a row
 * outside the window and incomplete address coverage.
 */
static void
test_window_concentration_filters(void)
{
	struct historical_result result;
	uint64_t m;
	uint32_t id;
	fresh();
	uint64_t start = 30000, end = start + 360;
	double begin = (double)(start * 60);
	const char *session = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
	for (m = start; m < end; m++)
		period_row(session, m, 1, 1);
	for (id = 1; id <= 101; id++) {
		unsigned int period = id == 1 ? 16 : 1024;
		uint64_t requests = id == 1 ? 601 : 5;
		struct live_source source =
		    row(start + 2, id, requests, begin + 100,
			begin + 100 + (double)(requests - 1) * period, period);
		assert(db_source_history(session, &source) == 0);
	}
	assert(covered(start, end) == 1);
	assert(historical(360, "", -1, 0, &result) == 0 &&
	    result.qps_available && result.sources_available);
	assert(result.sources == 101 && result.associations == 101 &&
	    result.address_packets == 1101);
	assert(result.top_packets[0] == 601 + 9 * 5 &&
	    result.top_packets[1] == 601 + 99 * 5 &&
	    result.top_packets[2] == 1101);
	/* No interval rows were written: zero, not N/A. */
	assert(result.intervals_available && result.intervals == 0);
	/* GB, network 200, IPv4: the 50 even addresses. */
	assert(historical(360, "GB", 200, AF_INET, &result) == 0 &&
	    result.sources == 50 && result.address_packets == 250);
	assert(result.top_packets[0] == 50 && result.top_packets[1] == 250 &&
	    result.top_packets[2] == 250 && !result.intervals_available);
	assert(historical(360, "US", 200, AF_INET, &result) == 0 &&
	    result.sources_available && result.sources == 0 &&
	    result.address_packets == 0 && result.top_packets[0] == 0);
	/*
	 * The minute still being written leaves the window, and the figures
	 * stay. Until 3.90.0 they read N/A whenever capture ran.
	 */
	period_row(session, end, 0, 0);
	assert(db_exec("UPDATE capture_minute SET closed=0,"
		       "end_us=start_us+20000000,duration_us=20000000 "
		       "WHERE minute=30360") == 0);
	assert(historical(360, "", -1, 0, &result) == 0 &&
	    result.newest_left_out && result.sources_available &&
	    result.end_minute == end && result.top_packets[0] == 646);
	assert(db_exec("DELETE FROM capture_minute WHERE minute=30360") == 0);
	/* A row whose last packet came before the window is not counted. */
	struct live_source previous =
	    row(start - 1, 2, 2, begin - 100, begin - 36, 64);
	assert(db_source_history(session, &previous) == 0);
	assert(historical(360, "", -1, 0, &result) == 0 &&
	    result.sources == 101 && result.address_packets == 1101);
	/* Without complete address rows in every minute, no address figures. */
	assert(db_exec("UPDATE capture_minute SET source_coverage=0 WHERE "
		       "minute=30001") == 0);
	assert(covered(start, end) == 0);
	assert(historical(360, "", -1, 0, &result) == 0 &&
	    result.qps_available && !result.sources_available);
	assert(db_exec("UPDATE capture_minute SET source_coverage=1") == 0);
	/*
	 * An incompatible minute (old format tags) is never complete coverage.
	 */
	assert(db_exec("UPDATE capture_minute SET errors=256 WHERE "
		       "minute=30002") == 0);
	assert(covered(start, end) == 0);
	assert(db_exec("UPDATE capture_minute SET errors=0") == 0);
	/* Two runs in one minute: coverage is not complete. */
	const char *other = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
	period_row(other, start, 0, 1);
	struct live_source repeat =
	    row(start, 2, 5, begin + 1, begin + 257, 64);
	assert(db_source_history(other, &repeat) == 0);
	assert(covered(start, end) == 0);
}

#define V2_A "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define V2_B "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

#define V2_C "cccccccccccccccccccccccccccccccc"

/*
 * A schema-2 file as 3.7.0 left it: old per-run tables, both address copies,
 * text histograms, 75 minutes of run A (three move chunks) and 11 of run B,
 * whose minute 30025 carries an old metric format, and three interval rows.
 */
static void
schema2_file(const char *path)
{
	uint64_t m;
	strlcpy(options.db_path, path, sizeof(options.db_path));
	assert(sqlite3_open(path, &history_session.database_state.handle) ==
	    SQLITE_OK);
	assert(db_exec(history_v2_schema_sql) == 0 &&
	    db_exec(history_v2_source_schema_sql) == 0);
	assert(db_exec("CREATE TABLE traffic(minute INTEGER NOT NULL,country "
		       "TEXT NOT NULL,family INTEGER NOT NULL,"
		       "packets INTEGER NOT NULL,PRIMARY "
		       "KEY(minute,country,family));"
		       "CREATE TABLE minute_stats(minute INTEGER PRIMARY "
		       "KEY,packets INTEGER NOT NULL);") == 0);
	assert(db_exec(
		   "ALTER TABLE capture_minute ADD COLUMN source_format "
		   "INTEGER NOT NULL DEFAULT 0;"
		   "ALTER TABLE capture_minute ADD COLUMN source_coverage "
		   "INTEGER NOT NULL DEFAULT 0;"
		   "INSERT INTO schema_version VALUES(1,2);"
		   "CREATE TABLE source_minute(minute INTEGER NOT NULL,family "
		   "INTEGER NOT NULL,source BLOB NOT NULL,"
		   "country TEXT NOT NULL,asn INTEGER NOT NULL,packets INTEGER "
		   "NOT NULL,first_seen REAL NOT NULL,last_seen REAL NOT NULL,"
		   "interval_count INTEGER NOT NULL,interval_sum REAL NOT "
		   "NULL,interval_min REAL NOT NULL,interval_max REAL NOT NULL,"
		   "interval_hist TEXT NOT NULL,PRIMARY "
		   "KEY(minute,family,source));") == 0);
	for (m = 30000; m < 30075; m++)
		period_row_v2(V2_A, m, 1);
	for (m = 30020; m < 30031; m++)
		period_row_v2(V2_B, m, m == 30025 ? 0 : 1);
	assert(
	    db_exec("WITH RECURSIVE n(m) AS(VALUES(30000) UNION ALL SELECT m+1 "
		    "FROM n WHERE m<30074) "
		    "INSERT INTO capture_source SELECT '" V2_A
		    "',m,2,X'C0000001','US',100,5,5,m*60+1,m*60+33,m*60+1,m*60+"
		    "33,1,4,32,'0,0,0,4,0,0,0,0,0,0,0',8,0,m*60-7,8 FROM n "
		    "UNION ALL SELECT '" V2_A
		    "',m,2,X'C0000002','GB',200,1,1,m*60+10,m*60+10,m*60+10,m*"
		    "60+10,1,0,0,'0,0,0,0,0,0,0,0,0,0,0',4,0,0,0 FROM n "
		    "UNION ALL SELECT '" V2_A
		    "',m,10,X'20010DB8000000000000000000000001','US',100,3,2,m*"
		    "60+5,m*60+50,m*60+6,m*60+40,1,1,30,'0,0,0,0,1,0,0,0,0,0,0'"
		    ",8,1,m*60-30,30 FROM n;"
		    "INSERT INTO capture_source VALUES('" V2_A
		    "',30010,2,X'C0000003','US',100,2,2,600601,600602,600601,"
		    "600602,0,1,1,'1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16',8,0,"
		    "0,1);"
		    "WITH RECURSIVE n(m) AS(VALUES(30020) UNION ALL SELECT m+1 "
		    "FROM n WHERE m<30030) "
		    "INSERT INTO capture_source SELECT '" V2_B
		    "',m,2,X'C0000002','GB',200,2,2,m*60+3,m*60+19,m*60+3,m*60+"
		    "19,1,1,16,'0,0,1,0,0,0,0,0,0,0,0',8,0,m*60-13,16 FROM n;"
		    "INSERT INTO source_minute SELECT "
		    "minute,family,source,country,asn,packets,first_seen,last_"
		    "seen,interval_count,interval_sum,0,0,interval_hist "
		    "FROM capture_source WHERE session_id='" V2_A "';") == 0);
	/* Poll intervals: a bin of format 1, one of format 0, one in B. */
	assert(db_exec("INSERT INTO capture_interval VALUES('" V2_A
		       "',30050,3,1,4),('" V2_A "',30051,5,0,2),('" V2_B
		       "',30025,2,1,7)") == 0);
	db_close();
}

struct report_snapshot {
	struct historical_result stats[2];
	struct history_status_result status;
};

/* Everything the reports compute from per-run and address rows. */
static void
report_snapshot(struct report_snapshot *r)
{
	struct history_query query;
	memset(r, 0, sizeof(*r));
	assert(db_open_readonly() == 0);
	assert(historical(60, "", -1, 0, &r->stats[0]) == 0);
	assert(historical(60, "US", 100, AF_INET, &r->stats[1]) == 0);
	history_query_attach(&query, history_session.database_state.handle);
	assert(history_query_status(&query, &r->status) == 0);
	history_query_close(&query);
	db_close();
}

static void
assert_same_reports(const struct report_snapshot *a,
    const struct report_snapshot *b)
{
	assert(memcmp(a->stats, b->stats, sizeof(a->stats)) == 0);
	assert(a->status.source_count == b->status.source_count &&
	    a->status.traffic_rows == b->status.traffic_rows);
}

static void
test_old_schema_upgrade(void)
{
	struct report_snapshot before, half, during, after;
	char path[] = "/tmp/ntpgeo-source-v2.XXXXXX";
	int fd = mkstemp(path);
	assert(fd >= 0);
	close(fd);
	fresh();
	db_close();
	schema2_file(path);
	/* Reports read a schema-2 file without changing it. */
	report_snapshot(&before);
	/*
	 * Run A's bins of format 1 only; run B's minute 30025 has an old
	 * metric format, so its bins are left out.
	 */
	assert(before.stats[0].intervals_available &&
	    before.stats[0].intervals == 4 &&
	    before.stats[0].interval_hist[3] == 4);
	assert(!before.stats[1].intervals_available);
	assert(before.stats[0].incompatible_minutes == 1 &&
	    before.stats[0].partial_minutes == 11 &&
	    before.stats[0].protocol.requests == 350);
	assert(before.status.source_count == 237 &&
	    before.status.schema_version == 2 &&
	    before.status.session_count == 2);
	/*
	 * 3.8.0 stopped part way: run B moved under capture_run key 1, and a
	 * run C whose session purge removed still has an address row (outside
	 * every report window).
	 */
	assert(sqlite3_open(path, &history_session.database_state.handle) ==
	    SQLITE_OK);
	assert(db_exec(history_v3_run_schema_sql) == 0 &&
	    db_exec(history_source_schema_sql) == 0);
	assert(
	    db_exec(
		"INSERT INTO capture_run VALUES(1,'" V2_B "'),(2,'" V2_C "');"
		"INSERT INTO source_history SELECT "
		"1,minute,family,source,country,asn,packets,client_requests,"
		"first_seen,last_seen,"
		"client_first,client_last,interval_format,interval_count,"
		"interval_sum,interval_hist,version_mask,poll_flags,"
		"first_interval_prev,first_interval FROM capture_source WHERE "
		"session_id='" V2_B "';"
		"DELETE FROM capture_source WHERE session_id='" V2_B "';"
		"INSERT INTO source_history "
		"VALUES(2,29000,2,X'C0000009','US',100,1,1,1740000000,NULL,"
		"NULL,NULL,1,0,0,X'',8,0,0,NULL);") == 0);
	db_close();
	report_snapshot(&half);
	assert(half.status.source_count == 238);
	half.status.source_count--;
	assert_same_reports(&before, &half);
	/* A per-run upgrade that cannot finish leaves the file as it was. */
	assert(sqlite3_open(path, &history_session.database_state.handle) ==
		SQLITE_OK &&
	    db_exec("CREATE TABLE old_session(x)") == 0);
	db_close();
	assert(db_open() == -1);
	assert(sqlite3_open(path, &history_session.database_state.handle) ==
	    SQLITE_OK);
	assert(value("SELECT version FROM schema_version") == 2 &&
	    value("SELECT COUNT(*) FROM capture_run") == 2);
	assert(
	    value("SELECT COUNT(*) FROM pragma_table_info('capture_session') "
		  "WHERE name='session_format'") == 1);
	assert(db_exec("DROP TABLE old_session") == 0);
	/* Stop the address move in run A's second chunk. */
	assert(db_exec("CREATE TRIGGER stop_upgrade BEFORE INSERT ON "
		       "source_history WHEN NEW.minute=30040 "
		       "BEGIN SELECT RAISE(ABORT,'upgrade stopped by test'); "
		       "END;") == 0);
	db_close();
	assert(
	    db_open() == 0 && value("SELECT version FROM schema_version") == 5);
	assert(value("SELECT COUNT(*) FROM sqlite_master WHERE name IN "
		     "('capture_run','source_minute','old_session','old_minute'"
		     ")") == 0);
	assert(value("SELECT run FROM capture_session WHERE session_id='" V2_B
		     "'") == 1);
	assert(value("SELECT run FROM capture_session WHERE session_id='" V2_C
		     "'") == 2);
	assert(value("SELECT run FROM capture_session WHERE session_id='" V2_A
		     "'") == 3);
	assert(value("SELECT start_us=29000*60000000 AND end_us=29001*60000000 "
		     "AND closed FROM capture_session WHERE run=2") == 1);
	assert(
	    value("SELECT COUNT(*) FROM capture_minute WHERE errors&256") == 1);
	assert(value("SELECT COUNT(*) FROM source_history") == 11 + 1 + 91 &&
	    value("SELECT COUNT(*) FROM capture_source") == 135);
	db_close();
	report_snapshot(&during);
	assert(during.status.schema_version == 5 &&
	    during.status.session_count == 3);
	during.status.source_count--;
	assert_same_reports(&before, &during);
	/* The next start finishes the move. */
	assert(sqlite3_open(path, &history_session.database_state.handle) ==
		SQLITE_OK &&
	    db_exec("DROP TRIGGER stop_upgrade") == 0);
	db_close();
	assert(
	    db_open() == 0 && value("SELECT version FROM schema_version") == 5);
	assert(value("SELECT COUNT(*) FROM sqlite_master WHERE name LIKE "
		     "'capture_source%'") == 0);
	assert(value("SELECT COUNT(*) FROM source_history") == 238 &&
	    value("SELECT COUNT(*) FROM capture_session") == 3);
	/* Packed histograms; old text that does not parse is kept as text. */
	assert(value("SELECT COUNT(*) FROM source_history WHERE "
		     "typeof(interval_hist)='text'") == 1 + 11);
	assert(value("SELECT COUNT(*) FROM source_history WHERE "
		     "interval_hist=X'0304'") == 75);
	db_close();
	report_snapshot(&after);
	after.status.source_count--;
	assert_same_reports(&before, &after);
	unlink(path);
}

/*
 * A finished 3.8.0 file: capture_run keys, source_history, no capture_source
 * and no legacy copy. Read as it is, then upgraded, it reports the same.
 */
static void
test_schema3_read_and_upgrade(void)
{
	struct report_snapshot v2, v3, v4;
	char path[] = "/tmp/ntpgeo-source-v3.XXXXXX";
	int fd = mkstemp(path);
	assert(fd >= 0);
	close(fd);
	fresh();
	db_close();
	schema2_file(path);
	report_snapshot(&v2);
	assert(sqlite3_open(path, &history_session.database_state.handle) ==
	    SQLITE_OK);
	assert(db_exec(history_v3_run_schema_sql) == 0 &&
	    db_exec(history_source_schema_sql) == 0);
	assert(db_exec(
		   "INSERT INTO capture_run(session_id) SELECT session_id FROM "
		   "capture_session ORDER BY session_id;"
		   "INSERT INTO source_history SELECT "
		   "r.run,c.minute,c.family,c.source,c.country,c.asn,c.packets,"
		   "c.client_requests,"
		   "c.first_seen,c.last_seen,c.client_first,c.client_last,c."
		   "interval_format,c.interval_count,c.interval_sum,"
		   "c.interval_hist,c.version_mask,c.poll_flags,c.first_"
		   "interval_prev,c.first_interval "
		   "FROM capture_source c JOIN capture_run r USING(session_id);"
		   "DROP TABLE capture_source;DROP TABLE source_minute;UPDATE "
		   "schema_version SET version=3;") == 0);
	db_close();
	report_snapshot(&v3);
	assert(v3.status.schema_version == 3 && v3.stats[0].intervals == 4);
	assert_same_reports(&v2, &v3);
	assert(
	    db_open() == 0 && value("SELECT version FROM schema_version") == 5);
	db_close();
	report_snapshot(&v4);
	assert_same_reports(&v2, &v4);
	unlink(path);
}

static struct flush_job
source_job(const char *session, uint64_t minute)
{
	struct flush_job job = {0};
	job.minute = minute;
	job.packets = 5;
	job.persist_sources = 1;
	strlcpy(job.countries[0].code, "US", CODELEN);
	job.countries[0].total = job.countries[0].v4 = 5;
	job.sources = calloc(1, sizeof(*job.sources));
	assert(job.sources);
	job.source_count = 1;
	job.sources[0] = row(minute, 1, 5, (double)(minute * 60),
	    (double)(minute * 60 + 32), 8);
	strlcpy(job.history.session, session, sizeof(job.history.session));
	job.history.minute = minute;
	job.history.start_us = job.history.session_start_us =
	    minute * 60000000ULL;
	job.history.end_us = (minute + 1) * 60000000ULL;
	job.history.duration_us = 60000000ULL;
	job.history.closed = 1;
	job.history.totals.accounted = job.history.totals.seen = 5;
	job.history.protocol.requests = job.history.protocol.outcomes[0] = 5;
	return job;
}

static void
test_source_transactions_retention_drain(void)
{
	struct flush_job job;
	uint64_t i;
	fresh();
	job = source_job("rollback", 100);
	assert(db_exec("CREATE TRIGGER reject_source BEFORE INSERT ON "
		       "source_hour BEGIN SELECT RAISE(ABORT,'source "
		       "fixture'); END") == 0);
	assert(db_write_job(&job) == -1 &&
	    value("SELECT COUNT(*) FROM sqlite_master WHERE "
		  "name='source_minute'") == 0 &&
	    value("SELECT COUNT(*) FROM traffic") == 0);
	assert(value("SELECT COUNT(*) FROM source_rows") == 0 &&
	    value("SELECT COUNT(*) FROM capture_minute") == 0);
	assert(db_exec("DROP TRIGGER reject_source") == 0);
	history_session.db_writer_context.queue.cancel_requested = 1;
	assert(db_write_job(&job) == -1 &&
	    value("SELECT COUNT(*) FROM source_rows") == 0);
	history_session.db_writer_context.queue.cancel_requested = 0;
	assert(db_write_job(&job) == 0);
	assert(
	    value("SELECT complete*source_coverage FROM capture_minute") == 1);
	free(job.sources);
	job = source_job("mismatch", 101);
	job.history.protocol.requests = 6;
	assert(db_write_job(&job) == 0 &&
	    value("SELECT source_coverage FROM capture_minute WHERE "
		  "minute=101") == 0);
	free(job.sources);
	uint64_t cutoff = now_minute() - RETENTION_MINUTES;
	/* Hourly rows and their runs go a whole hour after the cutoff. */
	job = source_job("expired", cutoff - 121);
	assert(db_write_job(&job) == 0);
	free(job.sources);
	job = source_job("retained", cutoff);
	assert(db_write_job(&job) == 0);
	free(job.sources);
	assert(
	    purge_old() == 0 && value("SELECT COUNT(*) FROM source_rows") == 1);
	assert(value("SELECT COUNT(*) FROM capture_session WHERE "
		     "session_id='expired'") == 0);
	assert(value("SELECT COUNT(*) FROM capture_session WHERE "
		     "session_id='retained'") == 1);
	fresh();
	for (i = 0; i < 3; i++) {
		struct flush_job drain = source_job("drain", now_minute() + i);
		if (i == 2) {
			drain.history.session_closed = 1;
			drain.history.duration_us = 40000000ULL;
			drain.history.end_us =
			    drain.history.start_us + 40000000ULL;
		}
		assert(db_writer_queue_enqueue(&history_session
						   .db_writer_context.queue,
			   &drain) == 0);
	}
	assert(db_shutdown(1000) == 0 && history_session.flush_successes == 3 &&
	    history_session.db_writer_context.queue.count == 0);
	/* Three minutes of one address: one hourly row, two at an hour. */
	assert(value("SELECT COUNT(*) FROM source_rows") >= 1 &&
	    value("SELECT COUNT(*) FROM source_rows") <= 2 &&
	    value("SELECT SUM(client_requests) FROM source_rows") == 15);
	assert(value("SELECT closed FROM capture_session WHERE "
		     "session_id='drain'") == 1);
	assert(value("SELECT complete FROM capture_minute WHERE minute=(SELECT "
		     "MAX(minute) FROM capture_minute)") == 0);
	assert(value("SELECT source_coverage FROM capture_minute WHERE "
		     "minute=(SELECT MAX(minute) FROM capture_minute)") == 1);
	fresh();
	struct flush_job cancelled = source_job("cancelled", now_minute());
	history_session.db_writer_context.queue.cancel_requested = 1;
	assert(db_writer_queue_enqueue(&history_session.db_writer_context.queue,
		   &cancelled) == 0);
	struct db_writer_result cancellation_result;
	int drain_rc = db_shutdown_with_result(1000, &cancellation_result);
	if (drain_rc != 0 || cancellation_result.discarded != 1 ||
	    cancellation_result.lost_packets != 5 ||
	    history_session.db_writer_context.queue.count != 0)
		fprintf(stderr,
		    "cancelled drain mismatch rc=%d jobs=%llu packets=%llu "
		    "queue=%zu result_discarded=%llu result_lost=%llu\n",
		    drain_rc,
		    (unsigned long long)history_session.db_jobs_dropped,
		    (unsigned long long)history_session.db_packets_lost,
		    history_session.db_writer_context.queue.count,
		    (unsigned long long)cancellation_result.discarded,
		    (unsigned long long)cancellation_result.lost_packets);
	assert(drain_rc == 0 && cancellation_result.discarded == 1 &&
	    cancellation_result.lost_packets == 5 &&
	    history_session.db_writer_context.queue.count == 0);
	assert(value("SELECT COUNT(*) FROM source_rows") == 0);
}

/*
 * ntpgeo stats as the command prints it: an hour of complete minutes, with
 * no address rows, then with three addresses and poll intervals.
 */
static void
test_stats_text(void)
{
	static const uint64_t packets[3] = {5, 4, 2};
	uint64_t minute;
	uint32_t id;
	fresh();
	db_close();
	char path[] = "/tmp/ntpgeo-source-stats.XXXXXX";
	int fd = mkstemp(path);
	assert(fd >= 0);
	close(fd);
	strlcpy(options.db_path, path, sizeof(options.db_path));
	assert(db_open() == 0);
	for (minute = 30000; minute < 30060; minute++)
		period_row("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", minute, 1, 1);
	db_close();
	char text[8192];
	stats_text("1h", text, sizeof(text));
	assert(strstr(text, "Addresses=0 run-specific associations=0") &&
	    strstr(text, "Address concentration: top10=0 (0.00%) top100=0 "
			 "(0.00%) top1000=0 (0.00%) of 0 data packets in their "
			 "address rows\n"));
	assert(strstr(text, "Poll intervals: count=0 median=N/A") &&
	    !strstr(text, "population"));
	assert(db_open() == 0);
	for (id = 1; id <= 3; id++) {
		struct live_source source = row(30010, id, packets[id - 1],
		    30010.0 * 60 + 1, 30010.0 * 60 + 9, 8);
		assert(db_source_history("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			   &source) == 0);
	}
	assert(db_exec("INSERT INTO capture_interval VALUES(30010,1,0,1),"
		       "(30010,1,3,2)") == 0);
	db_close();
	stats_text("1h", text, sizeof(text));
	assert(strstr(text, "Addresses=3 run-specific associations=3") &&
	    strstr(text, "Address concentration: top10=11 (100.00%) "
			 "top100=11 (100.00%) top1000=11 (100.00%) of 11 data "
			 "packets in their address rows\n"));
	assert(strstr(text, "Poll intervals: count=3 median=[32,64)s "
			    "(accepted intervals, all addresses)\n") &&
	    strstr(text, "  <8s: 1\n") && strstr(text, "  [32,64)s: 2\n") &&
	    strstr(text, "  >=3600s: 0\n"));
	/* Intervals are not stored by country, network or family. */
	strlcpy(options.filter_country, "US", CODELEN);
	stats_text("1h", text, sizeof(text));
	assert(strstr(text, "Poll intervals: N/A (stored for all addresses "
			    "only, not by country, network or family)\n") &&
	    !strstr(text, "  <8s:"));
	/* 1 and 3 are odd: US. */
	assert(strstr(text, "Addresses=2 ") &&
	    strstr(text, "top10=7 (100.00%)"));
	options.filter_country[0] = '\0';
	unlink(path);
}

static void
test_minute_fields(void)
{
	int slot;
	struct sockaddr_in sa = {0};
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(0xc0000201);
	strlcpy(options.asn_mode, "off", sizeof(options.asn_mode));
	accounting.mem_minute = now_minute();
	slot = accounting_live_country_slot(&accounting, "US");
	assert(slot >= 0);
	accounting.live_mem[slot].total = 1;
	capture_state.io.handle = pcap_open_dead(DLT_EN10MB, 512);
	assert(capture_state.io.handle != NULL);
	capture_state.io.dlt = DLT_EN10MB;
	accounting.packet_mono_tick = 1000;
	accounting.packet_timestamp = 100;
	polls.packet_poll_late = 0;
	accounting_track_source(&accounting, (struct sockaddr *)&sa, "US",
	    time(NULL), 1, 4);
	struct live_source *source =
	    accounting_source_for(&accounting, (struct sockaddr *)&sa);
	assert(source && source->minute_client_requests == 1 &&
	    source->minute_version_mask == 8);
	accounting.packet_mono_tick = 1064;
	accounting.packet_timestamp = 164;
	accounting_track_source(&accounting, (struct sockaddr *)&sa, "US",
	    time(NULL), 0, 2);
	assert(source->minute_client_requests == 1 &&
	    source->minute_version_mask == 10);
	source->minute = accounting.mem_minute - 1;
	accounting.packet_mono_tick = 1128;
	accounting.packet_timestamp = 228;
	accounting_track_source(&accounting, (struct sockaddr *)&sa, "US",
	    time(NULL), 1, 1);
	assert(source->minute_client_requests == 1 &&
	    source->minute_client_first == 228 &&
	    source->minute_client_last == 228 &&
	    source->minute_version_mask == 1);
	assert(source->interval_count == 1 &&
	    source->minute_first_interval_prev == 100 &&
	    source->minute_first_interval == 128);
	pcap_close(capture_state.io.handle);
	capture_state.io.handle = NULL;
	live_source_dispose();
}

int
main(void)
{
	test_migration_and_snapshot();
	test_migrated_legacy_rows();
	test_window_concentration_filters();
	test_source_transactions_retention_drain();
	test_stats_text();
	test_old_schema_upgrade();
	test_schema3_read_and_upgrade();
	test_minute_fields();
	printf("ntpgeo session source-history tests passed: schema4 "
	       "layout/old-schema upgrade/legacy rows/restart/replacement/"
	       "concentration/filter/window/intervals/rollback/retention/"
	       "final-drain/stats text/minute metadata; source=%llu "
	       "snapshot=%llu stats-result=%llu bytes\n",
	    (unsigned long long)sizeof(struct live_source),
	    (unsigned long long)sizeof(struct analysis_result),
	    (unsigned long long)sizeof(struct historical_result));
	db_close();
	return 0;
}
