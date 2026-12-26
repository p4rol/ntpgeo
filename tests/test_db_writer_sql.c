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

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../src/analysis_types.h"
#include "../src/database.h"
#include "../src/db_writer.h"
#include "../src/db_writer_sql.h"
#include "../src/source_persist.h"
#include "../src/source_persist_types.h"

struct fixture {
	struct database database;
	struct db_writer_sql sql;
	int cancel, taint;
	struct db_writer_sql_losses losses;
	struct live_source legacy_source;
	unsigned int snapshots, projections;
	int taint_on_snapshot, cancel_on_snapshot;
};

static sqlite3_int64
scalar(sqlite3 *db, const char *query)
{
	sqlite3_stmt *st = NULL;
	sqlite3_int64 value;
	assert(sqlite3_prepare_v2(db, query, -1, &st, NULL) == SQLITE_OK);
	assert(sqlite3_step(st) == SQLITE_ROW);
	value = sqlite3_column_int64(st, 0);
	assert(sqlite3_step(st) == SQLITE_DONE);
	assert(sqlite3_finalize(st) == SQLITE_OK);
	return value;
}

static void
loss_snapshot(void *context, struct db_writer_sql_losses *losses)
{
	struct fixture *f = context;
	f->snapshots++;
	*losses = f->losses;
	if (f->taint_on_snapshot)
		f->taint = 1;
	if (f->cancel_on_snapshot)
		f->cancel = 1;
}

static int
legacy_row(void *context, const struct flush_job *job, size_t index,
    struct source_persist_row *row)
{
	struct fixture *f = context;
	assert(index < job->source_count && job->sources != NULL);
	f->projections++;
	source_persist_project(row, &job->sources[index]);
	return 0;
}

static void
fixture_open(struct fixture *f)
{
	struct db_writer_sql_runtime runtime;
	memset(f, 0, sizeof(*f));
	f->cancel = 0;
	f->taint = 0;
	database_init(&f->database, ":memory:");
	assert(database_open(&f->database) == 0);
	db_writer_sql_attach(&f->sql, f->database.handle, &f->database.status);
	memset(&runtime, 0, sizeof(runtime));
	runtime.cancel_requested = &f->cancel;
	runtime.history_tainted = &f->taint;
	runtime.snapshot_losses = loss_snapshot;
	runtime.loss_context = f;
	runtime.source_row = legacy_row;
	runtime.source_context = f;
	db_writer_sql_set_runtime(&f->sql, &runtime);
	assert(db_writer_sql_prepare(&f->sql) == 0);
}

static void
fixture_close(struct fixture *f)
{
	db_writer_sql_detach(&f->sql);
	assert(sqlite3_next_stmt(f->database.handle, NULL) == NULL);
	assert(database_close(&f->database) == 0);
	assert(
	    f->database.handle == NULL && f->database.status.database == NULL);
}

static void
make_job(struct flush_job *job, struct source_persist_row *row,
    struct history_group *group, uint64_t minute, uint64_t packets)
{
	memset(job, 0, sizeof(*job));
	memset(row, 0, sizeof(*row));
	memset(group, 0, sizeof(*group));
	job->minute = minute;
	job->packets = packets;
	memcpy(job->countries[0].code, "US", 3);
	job->countries[0].v4 = job->countries[0].total = packets;
	job->persist_sources = 1;
	job->persist_rows = row;
	job->source_count = 1;
	job->groups = group;
	job->group_count = 1;
	memcpy(job->history.session, "test-session", 13);
	job->history.minute = minute;
	job->history.start_us = minute * 60000000ULL;
	job->history.end_us = (minute + 1) * 60000000ULL;
	job->history.duration_us = 60000000ULL;
	job->history.session_start_us = 60000000ULL;
	job->history.closed = 1;
	job->history.totals.seen = job->history.totals.accounted = packets;
	job->history.protocol.requests = job->history.protocol.outcomes[0] =
	    packets;
	job->history.totals.intervals = job->history.totals.hist[2] = packets;
	job->history.totals.interval_sum = (double)packets * 4.0;
	row->family = AF_INET;
	row->addr4.s_addr = 0x0100007f;
	memcpy(row->country, "US", 3);
	row->asn = 64512;
	row->minute = minute;
	row->minute_packets = row->minute_client_requests = packets;
	row->minute_first_seen = row->minute_client_first =
	    (double)(minute * 60);
	row->minute_last_seen = row->minute_client_last =
	    (double)(minute * 60 + 59);
	row->interval_count = row->interval_hist[2] = packets;
	row->interval_sum = (double)packets * 4.0;
	row->interval_min = row->interval_max = 4.0;
	row->minute_version_mask = 8;
	row->poll_flags = 3;
	row->minute_first_interval_prev = 17.0;
	row->minute_first_interval = 4.0;
	memcpy(group->country, "US", 3);
	group->asn = row->asn;
	group->family = AF_INET;
	group->counts = job->history.protocol;
	group->counts.versions[4] = group->counts.modes[3] = packets;
}

static void
test_rows_and_jobs(void)
{
	struct fixture f, other;
	struct flush_job job;
	struct source_persist_row row;
	struct history_group group;
	fixture_open(&f);
	fixture_open(&other);
	assert(f.sql.stmt_upsert != other.sql.stmt_upsert);
	f.losses.dropped = 2;
	f.losses.lost_packets = 19;
	f.losses.write_failures = 1;
	make_job(&job, &row, &group, 10, 3);
	assert(db_writer_sql_process(&f.sql, &job) == 0);
	assert(f.database.status.last_error == SQLITE_OK &&
	    f.database.status.last_result == SQLITE_DONE);
	assert(scalar(f.database.handle,
		   "SELECT complete FROM capture_minute") == 1);
	assert(scalar(f.database.handle,
		   "SELECT source_coverage FROM capture_minute") == 1);
	assert(scalar(f.database.handle,
		   "SELECT lost_jobs*100+lost_packets*10+write_failures FROM "
		   "capture_session") == 391);
	assert(f.snapshots == 1 && f.sql.stmt_source_history != NULL);
	assert(
	    scalar(other.database.handle, "SELECT count(*) FROM traffic") == 0);
	job.packets = job.countries[0].v4 = job.countries[0].total = 2;
	job.history.totals.seen = job.history.totals.accounted = 2;
	job.history.protocol.requests = job.history.protocol.outcomes[0] = 2;
	job.history.totals.intervals = job.history.totals.hist[2] = 2;
	job.history.totals.interval_sum = 8.0;
	group.counts = job.history.protocol;
	group.counts.versions[4] = group.counts.modes[3] = 2;
	row.minute_packets = row.minute_client_requests = 5;
	row.interval_count = row.interval_hist[2] = 5;
	row.interval_sum = 20.0;
	assert(db_writer_sql_write_job(&f.sql, &job) == 0);
	assert(scalar(f.database.handle, "SELECT packets FROM traffic") == 5);
	assert(
	    scalar(f.database.handle, "SELECT packets FROM minute_stats") == 5);
	assert(scalar(f.database.handle,
		   "SELECT count(*) FROM sqlite_master WHERE "
		   "name='source_minute'") == 0);
	/* A minute's address rows add into its hour's row: 3 + 5. */
	assert(
	    scalar(f.database.handle, "SELECT packets FROM source_rows") == 8);
	assert(scalar(f.database.handle,
		   "SELECT accounted FROM capture_minute") == 5);
	assert(scalar(f.database.handle,
		   "SELECT source_format*10+source_coverage FROM "
		   "capture_minute") == 11);
	assert(scalar(f.database.handle,
		   "SELECT requests+v4+m3 FROM capture_dimension") == 15);
	assert(scalar(f.database.handle,
		   "SELECT count FROM capture_interval WHERE bin=2") == 5);
	assert(scalar(f.database.handle,
		   "SELECT first_interval_prev*10+first_interval FROM "
		   "source_rows") == 174);
	/*
	 * Bin 2 holds 3 + 5; hourly rows store every time explicitly, and
	 * client_first and client_last equal the packet times.
	 */
	assert(scalar(f.database.handle,
		   "SELECT interval_hist=X'0208' FROM source_hour") == 1);
	assert(scalar(f.database.handle,
		   "SELECT (last_seen IS NULL)*8+(client_first IS "
		   "NULL)*4+(client_last IS NULL)*2+(first_interval IS NULL) "
		   "FROM source_hour") == 0);
	assert(scalar(f.database.handle,
		   "SELECT client_first=first_seen AND client_last=last_seen "
		   "AND last_seen=first_seen+59 FROM source_rows") == 1);
	row.family = AF_INET6;
	memset(&row.addr6, 1, sizeof(row.addr6));
	assert(db_writer_sql_source_history_row(&f.sql, "test-session", &row) ==
	    0);
	assert(scalar(f.database.handle,
		   "SELECT count(*) FROM source_rows WHERE "
		   "length(source)=16") == 1);
	row.minute_packets = 0;
	assert(db_writer_sql_source_history_row(&f.sql, "test-session", &row) ==
	    0);
	fixture_close(&other);
	fixture_close(&f);
}

static void
test_runtime_and_legacy(void)
{
	struct fixture f;
	struct flush_job job;
	struct source_persist_row row;
	struct history_group group;
	fixture_open(&f);
	make_job(&job, &row, &group, 10, 3);
	job.persist_rows = NULL;
	job.sources = &f.legacy_source;
	f.legacy_source.family = row.family;
	f.legacy_source.addr4 = row.addr4;
	memcpy(f.legacy_source.country, row.country, sizeof(row.country));
	f.legacy_source.asn = row.asn;
	f.legacy_source.minute = row.minute;
	f.legacy_source.minute_packets = row.minute_packets;
	f.legacy_source.minute_client_requests = row.minute_client_requests;
	f.legacy_source.minute_first_seen = row.minute_first_seen;
	f.legacy_source.minute_last_seen = row.minute_last_seen;
	f.legacy_source.minute_client_first = row.minute_client_first;
	f.legacy_source.minute_client_last = row.minute_client_last;
	f.legacy_source.interval_count = row.interval_count;
	f.legacy_source.interval_sum = row.interval_sum;
	memcpy(f.legacy_source.interval_hist, row.interval_hist,
	    sizeof(row.interval_hist));
	f.legacy_source.minute_version_mask =
	    (unsigned char)row.minute_version_mask;
	f.legacy_source.poll.flags = (unsigned char)row.poll_flags;
	f.taint_on_snapshot = 1;
	assert(db_writer_sql_write_job(&f.sql, &job) == 0);
	assert(f.projections == 1 && f.snapshots == 1);
	assert(scalar(f.database.handle,
		   "SELECT complete FROM capture_minute") == 0);
	assert(scalar(f.database.handle, "SELECT errors FROM capture_minute") ==
	    2);
	assert(scalar(f.database.handle,
		   "SELECT source_coverage FROM capture_minute") == 1);
	make_job(&job, &row, &group, 11, 3);
	job.history.errors = HISTORY_ERROR_SOURCE_TRACKING;
	assert(db_writer_sql_write_job(&f.sql, &job) == 0);
	assert(scalar(f.database.handle,
		   "SELECT source_coverage FROM capture_minute WHERE "
		   "minute=11") == 0);
	make_job(&job, &row, &group, 12, 3);
	f.cancel_on_snapshot = 1;
	assert(db_writer_sql_write_job(&f.sql, &job) == -1);
	assert(f.database.status.last_error == SQLITE_INTERRUPT);
	assert(sqlite3_get_autocommit(f.database.handle) &&
	    !f.sql.transaction_active);
	assert(scalar(f.database.handle,
		   "SELECT count(*) FROM minute_stats WHERE minute=12") == 0);
	assert(db_writer_sql_cancel_progress(&f.sql));
	f.cancel = 0;
	f.cancel_on_snapshot = 0;
	db_writer_sql_set_runtime(&f.sql, NULL);
	job.persist_rows = NULL;
	assert(db_writer_sql_write_job(&f.sql, &job) == -1);
	assert(f.database.status.last_error == SQLITE_MISUSE);
	assert(scalar(f.database.handle,
		   "SELECT count(*) FROM traffic WHERE minute=12") == 0);
	fixture_close(&f);
}

static int
reject_commit(void *unused)
{
	(void)unused;
	return 1;
}

static int
taint_during_prepare(void *context, int action, const char *table,
    const char *column, const char *schema, const char *trigger)
{
	struct fixture *f = context;
	(void)column;
	(void)schema;
	(void)trigger;
	if (action == SQLITE_INSERT && table != NULL &&
	    strcmp(table, "capture_minute") == 0)
		f->taint = 1;
	return SQLITE_OK;
}

static void
test_live_taint_positions(void)
{
	struct fixture f;
	struct flush_job job;
	struct source_persist_row row;
	struct history_group group;
	fixture_open(&f);
	make_job(&job, &row, &group, 10, 3);
	assert(sqlite3_set_authorizer(f.database.handle, taint_during_prepare,
		   &f) == SQLITE_OK);
	assert(db_writer_sql_write_job(&f.sql, &job) == 0);
	/* Taint changes between computing complete and binding errors. */
	assert(scalar(f.database.handle,
		   "SELECT complete FROM capture_minute") == 1);
	assert(scalar(f.database.handle, "SELECT errors FROM capture_minute") ==
	    2);
	assert(
	    sqlite3_set_authorizer(f.database.handle, NULL, NULL) == SQLITE_OK);
	fixture_close(&f);
}

static void
test_failures(void)
{
	int old_limit;
	int i;
	struct fixture f;
	struct flush_job job;
	struct source_persist_row row;
	struct history_group group;
	fixture_open(&f);
	make_job(&job, &row, &group, 10, 3);
	sqlite3_commit_hook(f.database.handle, reject_commit, NULL);
	assert(db_writer_sql_process(&f.sql, &job) == -1);
	assert(f.database.status.last_error == SQLITE_CONSTRAINT);
	assert(f.database.status.last_result == SQLITE_ERROR);
	assert(!f.sql.transaction_active &&
	    sqlite3_get_autocommit(f.database.handle));
	assert(scalar(f.database.handle, "SELECT count(*) FROM traffic") == 0);
	assert(scalar(f.database.handle,
		   "SELECT count(*) FROM capture_session") == 0);
	sqlite3_commit_hook(f.database.handle, NULL, NULL);
	/*
	 * The run inserted by the rejected transaction is gone; so is its
	 * cache.
	 */
	assert(!f.sql.run_valid);
	assert(db_writer_sql_process(&f.sql, &job) == 0);
	assert(scalar(f.database.handle,
		   "SELECT count(*) FROM source_hour JOIN capture_session "
		   "USING(run)") == 1);
	assert(
	    database_exec(&f.database,
		"CREATE TRIGGER fail_history BEFORE INSERT ON capture_minute "
		"BEGIN SELECT RAISE(ABORT,'injected'); END;") == 0);
	job.minute = row.minute = job.history.minute = 11;
	assert(db_writer_sql_process(&f.sql, &job) == -1);
	assert(scalar(f.database.handle,
		   "SELECT count(*) FROM traffic WHERE minute=11") == 0);
	assert(scalar(f.database.handle,
		   "SELECT count(*) FROM source_rows WHERE minute=11") == 0);
	assert(database_exec(&f.database, "DROP TRIGGER fail_history;") == 0);
	/* Eleven full-width counts pack to 121 bytes. */
	for (i = 0; i < POLL_BINS; i++)
		row.interval_hist[i] = UINT64_MAX;
	old_limit = sqlite3_limit(f.database.handle, SQLITE_LIMIT_LENGTH, 100);
	assert(db_writer_sql_source_history_row(&f.sql, "test-session", &row) ==
	    -1);
	assert(f.database.status.last_error == SQLITE_TOOBIG);
	sqlite3_limit(f.database.handle, SQLITE_LIMIT_LENGTH, old_limit);
	assert(db_writer_sql_source_history_row(&f.sql, "test-session", &row) ==
	    0);
	/* Added into the hour's row, saturated: 121 bytes. */
	assert(scalar(f.database.handle,
		   "SELECT length(interval_hist) FROM source_hour WHERE "
		   "minute=0") == 121);
	f.cancel = 1;
	assert(db_writer_sql_process(&f.sql, &job) == -1);
	assert(f.database.status.last_error == SQLITE_INTERRUPT);
	/*
	 * process must remove its handler even while the cancel flag stays set.
	 */
	assert(scalar(f.database.handle,
		   "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 "
		   "FROM n WHERE x<10000) SELECT max(x) FROM n") == 10000);
	f.cancel = 0;
	assert(sqlite3_get_autocommit(f.database.handle));
	assert(scalar(f.database.handle,
		   "SELECT count(*) FROM minute_stats WHERE minute=11") == 0);
	assert(db_writer_sql_begin(&f.sql) == 0);
	assert(db_writer_sql_upsert(&f.sql, 20, "GB", AF_INET, 7) == 0);
	db_writer_sql_detach(&f.sql);
	assert(scalar(f.database.handle,
		   "SELECT count(*) FROM traffic WHERE minute=20") == 0);
	assert(sqlite3_next_stmt(f.database.handle, NULL) == NULL);
	assert(database_close(&f.database) == 0);
}

static void
test_cached_failure_recovery(void)
{
	size_t i;
	static const char *const tables[] = {"traffic", "minute_stats",
	    "capture_session", "source_hour"};
	for (i = 0; i < sizeof(tables) / sizeof(tables[0]); i++) {
		struct fixture f;
		struct flush_job job;
		struct source_persist_row row;
		struct history_group group;
		char trigger[256];
		fixture_open(&f);
		make_job(&job, &row, &group, 10, 3);
		(void)snprintf(trigger, sizeof(trigger),
		    "CREATE TRIGGER fail_cached BEFORE INSERT ON %s BEGIN "
		    "SELECT RAISE(ABORT,'injected'); END;",
		    tables[i]);
		assert(database_exec(&f.database, trigger) == 0);
		assert(db_writer_sql_process(&f.sql, &job) == -1);
		assert(f.database.status.last_error != SQLITE_OK);
		assert(scalar(f.database.handle,
			   "SELECT count(*) FROM traffic") == 0);
		assert(scalar(f.database.handle,
			   "SELECT count(*) FROM capture_minute") == 0);
		assert(database_exec(&f.database,
			   "DROP TRIGGER fail_cached;") == 0);
		/*
		 * The first valid job after the fault must commit, with no
		 * extra loss.
		 */
		assert(db_writer_sql_process(&f.sql, &job) == 0);
		assert(scalar(f.database.handle,
			   "SELECT packets FROM source_rows") == 3);
		assert(scalar(f.database.handle,
			   "SELECT packets FROM traffic") == 3);
		assert(scalar(f.database.handle,
			   "SELECT source_coverage FROM capture_minute") == 1);
		/* The next hour: a second address row. */
		make_job(&job, &row, &group, 70, 4);
		assert(db_writer_sql_process(&f.sql, &job) == 0);
		assert(scalar(f.database.handle,
			   "SELECT SUM(packets) FROM traffic") == 7);
		assert(scalar(f.database.handle,
			   "SELECT COUNT(*) FROM source_rows") == 2);
		fixture_close(&f);
	}
}

static void
test_retention(void)
{
	struct fixture f;
	struct flush_job job;
	struct source_persist_row row;
	struct history_group group;
	fixture_open(&f);
	make_job(&job, &row, &group, 600, 3);
	assert(db_writer_sql_write_job(&f.sql, &job) == 0);
	make_job(&job, &row, &group, 660, 2);
	assert(db_writer_sql_write_job(&f.sql, &job) == 0);
	assert(database_exec(&f.database,
		   "CREATE TRIGGER fail_purge BEFORE DELETE ON capture_minute "
		   "BEGIN SELECT RAISE(ABORT,'injected'); END;") == 0);
	/*
	 * Batches commit one by one: address rows, before capture_minute,
	 * are gone; tables after it are untouched; the rest is retried.
	 */
	assert(db_writer_sql_purge(&f.sql, 660) == -1);
	assert(scalar(f.database.handle, "SELECT count(*) FROM traffic") == 2);
	assert(
	    scalar(f.database.handle, "SELECT count(*) FROM source_rows") == 1);
	assert(database_exec(&f.database, "DROP TRIGGER fail_purge;") == 0);
	assert(db_writer_sql_purge(&f.sql, 660) == 0);
	assert(scalar(f.database.handle, "SELECT minute FROM traffic") == 660);
	assert(scalar(f.database.handle,
		   "SELECT count(*) FROM capture_session WHERE run=(SELECT run "
		   "FROM source_hour)") == 1);
	assert(scalar(f.database.handle, "SELECT minute FROM minute_stats") ==
	    660);
	assert(scalar(f.database.handle, "SELECT minute FROM capture_minute") ==
	    660);
	assert(
	    scalar(f.database.handle, "SELECT minute FROM source_rows") == 660);
	assert(scalar(f.database.handle,
		   "SELECT minute FROM capture_dimension") == 660);
	assert(scalar(f.database.handle,
		   "SELECT minute FROM capture_interval") == 660);
	assert(scalar(f.database.handle,
		   "SELECT count(*) FROM capture_session") == 1);
	/* The run goes an hour after its last minute's cutoff. */
	assert(db_writer_sql_purge(&f.sql, 780) == 0);
	assert(scalar(f.database.handle,
		   "SELECT count(*) FROM capture_session") == 0);
	fixture_close(&f);
}

/*
 * Two minutes of one address in one hour: one row with the counts added,
 * the earliest first and latest last times, and the histograms added; a
 * minute without client requests leaves the client times alone.
 */
static void
test_hourly_rows(void)
{
	struct fixture f;
	struct flush_job job;
	struct source_persist_row row;
	struct history_group group;

	fixture_open(&f);
	make_job(&job, &row, &group, 600, 3);
	assert(db_writer_sql_write_job(&f.sql, &job) == 0);
	make_job(&job, &row, &group, 601, 2);
	assert(db_writer_sql_write_job(&f.sql, &job) == 0);
	make_job(&job, &row, &group, 602, 1);
	row.minute_client_requests = 0;
	row.minute_client_first = row.minute_client_last = 0;
	assert(db_writer_sql_write_job(&f.sql, &job) == 0);
	assert(
	    scalar(f.database.handle, "SELECT count(*) FROM source_hour") == 1);
	assert(scalar(f.database.handle,
		   "SELECT minute*1000+span FROM source_rows") == 600060);
	assert(
	    scalar(f.database.handle,
		"SELECT packets*100+client_requests FROM source_rows") == 605);
	assert(scalar(f.database.handle,
		   "SELECT first_seen=600*60 AND last_seen=602*60+59 AND "
		   "client_first=600*60 AND client_last=601*60+59 FROM "
		   "source_rows") == 1);
	assert(scalar(f.database.handle,
		   "SELECT interval_hist=X'0206' AND interval_count=6 FROM "
		   "source_hour") == 1);
	/*
	 * Each minute's coverage is its own rows against its own totals; the
	 * third minute's rows lack its one client request.
	 */
	assert(
	    scalar(f.database.handle,
		"SELECT group_concat(source_coverage,'') FROM (SELECT "
		"source_coverage FROM capture_minute ORDER BY minute)") == 110);
	fixture_close(&f);
}

static void
test_database(void)
{
	sqlite3_stmt *held;
	struct database database, reader;
	int version;
	char path[] = "/tmp/ntpgeo-sql-test.XXXXXXXX";
	int fd = mkstemp(path);
	assert(fd >= 0);
	close(fd);
	database_init(&database, path);
	assert(sqlite3_open(path, &database.handle) == SQLITE_OK);
	assert(
	    database_schema_version(&database, &version) == 0 && version == 0);
	assert(database_exec(&database,
		   "CREATE TABLE source_minute(minute INTEGER,family "
		   "INTEGER,source BLOB,country TEXT,asn INTEGER,packets "
		   "INTEGER,first_seen REAL,last_seen REAL,interval_count "
		   "INTEGER,interval_sum REAL,interval_min REAL,interval_max "
		   "REAL,interval_hist TEXT,PRIMARY "
		   "KEY(minute,family,source));INSERT INTO source_minute "
		   "VALUES(1,2,X'01020304','US',1,2,0,1,0,0,0,0,'0,0,0,0,0,0,0,"
		   "0,0,0,0,0,0,0,0,0');") == 0);
	assert(database_close(&database) == 0);
	assert(database_open(&database) == 0);
	assert(
	    database_schema_version(&database, &version) == 0 && version == 5);
	assert(scalar(database.handle,
		   "SELECT interval_format FROM source_minute") == 0);
	assert(database_exec(&database,
		   "UPDATE source_minute SET interval_format=1;") == -1);
	assert(database_source_interval_schema(&database) == 0);
	assert(database_exec(&database, "BEGIN;") == 0);
	assert(database_source_interval_schema(&database) == 0);
	assert(!sqlite3_get_autocommit(database.handle));
	database_rollback_if_active(&database);
	assert(sqlite3_get_autocommit(database.handle));
	database_init(&reader, path);
	assert(database_open_readonly(&reader) == 0 && reader.readonly);
	assert(!sqlite3_get_autocommit(reader.handle));
	assert(database_exec(&reader, "INSERT INTO minute_stats VALUES(2,4)") ==
	    -1);
	assert(database_close(&reader) == 0);
	assert(database_exec(&database,
		   "UPDATE schema_version SET version=999;") == 0);
	assert(database_schema_version(&database, &version) == -1);
	assert(database_close(&database) == 0);
	assert(database_open(&database) == -1 && database.handle == NULL);
	assert(database_open_readonly(&reader) == -1 && reader.handle == NULL);
	assert(unlink(path) == 0);
	assert(database_open_readonly(&reader) == -1 && reader.handle == NULL);
	assert(access(path, F_OK) == -1);
	database_init(&database, ":memory:");
	assert(database_open(&database) == 0);
	held = NULL;
	assert(sqlite3_prepare_v2(database.handle, "SELECT 1", -1, &held,
		   NULL) == SQLITE_OK);
	assert(database_close(&database) == -1 && database.handle != NULL);
	sqlite3_finalize(held);
	assert(database_close(&database) == 0);
}

/*
 * Sizes by stat/statvfs: file and WAL, a missing WAL, a missing file, and
 * the low-disk threshold (under 1 GB or under 10% free).
 */
static void
test_usage(void)
{
	int i;
	struct database_usage usage;
	char path[] = "/tmp/ntpgeo-usage-test.XXXXXXXX", wal[64];
	int fd = mkstemp(path);
	assert(fd >= 0);
	char block[4096] = {0};
	for (i = 0; i < 3; i++)
		assert(
		    write(fd, block, sizeof(block)) == (ssize_t)sizeof(block));
	close(fd);
	database_usage(path, &usage);
	assert(usage.file_known && usage.file_bytes == 3 * sizeof(block) &&
	    usage.wal_bytes == 0);
	assert(usage.disk_known && usage.total_bytes >= usage.free_bytes &&
	    usage.total_bytes != 0);
	snprintf(wal, sizeof(wal), "%s-wal", path);
	fd = open(wal, O_WRONLY | O_CREAT | O_EXCL, 0600);
	assert(fd >= 0 && write(fd, block, 100) == 100 && close(fd) == 0);
	database_usage(path, &usage);
	assert(usage.file_bytes == 3 * sizeof(block) && usage.wal_bytes == 100);
	assert(unlink(wal) == 0 && unlink(path) == 0);
	database_usage(path, &usage);
	assert(!usage.file_known && usage.file_bytes == 0 && usage.disk_known);
	database_usage("/no/such/directory/ntpgeo.db", &usage);
	assert(!usage.file_known && !usage.disk_known &&
	    !database_disk_low(&usage));
	database_usage("", &usage);
	assert(!usage.file_known && !usage.disk_known);
	struct database_usage low = {.disk_known = 1,
	    .free_bytes = 999999999,
	    .total_bytes = 500000000000ULL};
	assert(database_disk_low(&low));
	low.free_bytes = 2000000000;
	low.total_bytes = 30000000000ULL;
	assert(database_disk_low(&low)); /* 6.7% free */
	low.free_bytes = 25000000000ULL;
	assert(!database_disk_low(&low));
	low.disk_known = 0;
	low.free_bytes = 0;
	assert(!database_disk_low(&low)); /* unknown is not low */
}

/*
 * A job can mark an earlier minute of its run (3.88.0): drops found early
 * in the next minute, or a pause that began in it. The earlier row gets
 * the bits and is no longer complete, in the job's transaction; the writer
 * says whether the job's own minute is complete, and whether the amendment
 * took a complete minute away.
 */
static void
test_amend(void)
{
	struct fixture f;
	struct flush_job job;
	struct source_persist_row row;
	struct history_group group;

	fixture_open(&f);
	make_job(&job, &row, &group, 1000, 3);
	assert(db_writer_sql_process(&f.sql, &job) == 0);
	assert(f.sql.minute_complete && !f.sql.amend_uncompleted);
	make_job(&job, &row, &group, 1001, 3);
	job.history.amend_minute = 1000;
	job.history.amend_errors = 8;
	assert(db_writer_sql_process(&f.sql, &job) == 0);
	assert(f.sql.minute_complete && f.sql.amend_uncompleted);
	assert(scalar(f.database.handle,
		   "SELECT errors*10+complete FROM capture_minute WHERE "
		   "minute=1000") == 80);
	assert(scalar(f.database.handle,
		   "SELECT errors*10+complete FROM capture_minute WHERE "
		   "minute=1001") == 1);
	/* Again: the bits add up, and nothing complete is taken. */
	make_job(&job, &row, &group, 1002, 3);
	job.history.amend_minute = 1000;
	job.history.amend_errors = 64;
	assert(db_writer_sql_process(&f.sql, &job) == 0);
	assert(!f.sql.amend_uncompleted);
	assert(scalar(f.database.handle,
		   "SELECT errors FROM capture_minute WHERE "
		   "minute=1000") == 72);
	/* A minute with no row: nothing to mark, and no failure. */
	make_job(&job, &row, &group, 1010, 3);
	job.history.amend_minute = 1009;
	job.history.amend_errors = 8;
	assert(db_writer_sql_process(&f.sql, &job) == 0);
	assert(!f.sql.amend_uncompleted && scalar(f.database.handle,
		   "SELECT count(*) FROM capture_minute WHERE minute=1009") ==
	    0);
	/* A minute that is not complete is said so. */
	make_job(&job, &row, &group, 1011, 3);
	job.history.errors = 16;
	assert(db_writer_sql_process(&f.sql, &job) == 0);
	assert(!f.sql.minute_complete);
	fixture_close(&f);
}

int
main(void)
{
	test_usage();
	test_rows_and_jobs();
	test_amend();
	test_runtime_and_legacy();
	test_live_taint_positions();
	test_failures();
	test_cached_failure_recovery();
	test_retention();
	test_hourly_rows();
	test_database();
	puts("writer SQL tests passed: contexts, rows, deltas, coverage, "
	     "hooks, failures, retention, migrations, readonly");
	return 0;
}
