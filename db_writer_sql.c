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

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "db_writer.h"
#include "db_writer_sql.h"
#include "source_persist_types.h"
#include "log.h"

static void db_writer_sql_hist_add(sqlite3_context *, int, sqlite3_value **);

static int
db_writer_sql_error(struct db_writer_sql *sql, int rc)
{
	if (sql != NULL && sql->context != NULL)
		db_sql_context_set_error(sql->context, rc,
		    sql->database ? sqlite3_errmsg(sql->database) :
				    "database is closed");
	return -1;
}

#define SQL_TRY(call)                \
	do {                         \
		rc = (call);         \
		if (rc != SQLITE_OK) \
			goto fail;   \
	} while (0)

static int
db_writer_sql_exec(struct db_writer_sql *sql, const char *statement)
{
	char *error = NULL;
	int rc;
	if (sql == NULL || sql->database == NULL)
		return -1;
	rc = sqlite3_exec(sql->database, statement, NULL, NULL, &error);
	if (rc != SQLITE_OK) {
		if (sql->context != NULL)
			db_sql_context_set_error(sql->context, rc,
			    error != NULL ? error :
					    sqlite3_errmsg(sql->database));
		sqlite3_free(error);
		return -1;
	}
	return 0;
}

void
db_writer_sql_attach(struct db_writer_sql *sql, sqlite3 *database,
    struct db_sql_context *context)
{
	if (sql == NULL)
		return;
	memset(sql, 0, sizeof(*sql));
	sql->database = database;
	sql->context = context;
}

void
db_writer_sql_set_runtime(struct db_writer_sql *sql,
    const struct db_writer_sql_runtime *runtime)
{
	if (sql == NULL)
		return;
	if (runtime != NULL)
		sql->runtime = *runtime;
	else
		memset(&sql->runtime, 0, sizeof(sql->runtime));
}

static void
db_writer_sql_finalize(struct db_writer_sql *sql)
{
	sqlite3_finalize(sql->stmt_upsert);
	sql->stmt_upsert = NULL;
	sqlite3_finalize(sql->stmt_minute);
	sql->stmt_minute = NULL;
	sqlite3_finalize(sql->stmt_source_history);
	sql->stmt_source_history = NULL;
	sql->run_valid = 0;
}

int
db_writer_sql_prepare(struct db_writer_sql *sql)
{
	int rc;
	const char *label;
	if (sql == NULL || sql->database == NULL)
		return -1;
	label = " ntpgeo_hist_add";
	SQL_TRY(sqlite3_create_function(sql->database, "ntpgeo_hist_add", 2,
	    SQLITE_UTF8 | SQLITE_DETERMINISTIC, NULL, db_writer_sql_hist_add,
	    NULL, NULL));
	label = "";
	if (sql->stmt_upsert == NULL) {
		SQL_TRY(sqlite3_prepare_v2(sql->database,
		    "INSERT INTO traffic(minute,country,family,packets) "
		    "VALUES(?,?,?,?) "
		    "ON CONFLICT(minute,country,family) DO UPDATE SET "
		    "packets=packets+excluded.packets",
		    -1, &sql->stmt_upsert, NULL));
	}
	label = " minute_stats";
	if (sql->stmt_minute == NULL) {
		SQL_TRY(sqlite3_prepare_v2(sql->database,
		    "INSERT INTO minute_stats(minute,packets) VALUES(?,?) "
		    "ON CONFLICT(minute) DO UPDATE SET "
		    "packets=minute_stats.packets+excluded.packets",
		    -1, &sql->stmt_minute, NULL));
	}
	return 0;
fail:
	log_warnx("sqlite prepare%s: %s", label, sqlite3_errmsg(sql->database));
	db_writer_sql_error(sql, rc);
	db_writer_sql_finalize(sql);
	return -1;
}

int
db_writer_sql_begin(struct db_writer_sql *sql)
{
	if (db_writer_sql_exec(sql, "BEGIN IMMEDIATE;") == -1)
		return -1;
	sql->transaction_active = 1;
	if (sql->context != NULL)
		sql->context->transaction_active = 1;
	return 0;
}

int
db_writer_sql_commit(struct db_writer_sql *sql)
{
	if (sql == NULL || !sql->transaction_active)
		return -1;
	if (db_writer_sql_exec(sql, "COMMIT;") == -1)
		return -1;
	sql->transaction_active = 0;
	if (sql->context != NULL)
		sql->context->transaction_active = 0;
	return 0;
}

int
db_writer_sql_rollback(struct db_writer_sql *sql)
{
	if (sql == NULL || !sql->transaction_active)
		return 0;
	/* The cached run may have been inserted by this transaction. */
	sql->run_valid = 0;
	/* SQLITE_INTERRUPT and RAISE(ROLLBACK) may already have rolled back. */
	if (sql->database != NULL && sqlite3_get_autocommit(sql->database)) {
		sql->transaction_active = 0;
		if (sql->context != NULL)
			sql->context->transaction_active = 0;
		return 0;
	}
	if (db_writer_sql_exec(sql, "ROLLBACK;") == -1)
		return -1;
	sql->transaction_active = 0;
	if (sql->context != NULL)
		sql->context->transaction_active = 0;
	return 0;
}

void
db_writer_sql_detach(struct db_writer_sql *sql)
{
	if (sql == NULL)
		return;
	(void)db_writer_sql_rollback(sql);
	db_writer_sql_finalize(sql);
	memset(sql, 0, sizeof(*sql));
}

static int
db_writer_sql_rebind(sqlite3_stmt *statement)
{
	/*
	 * reset reports the previous step's error even though it resets the VM.
	 */
	int result = sqlite3_reset(statement);
	if (result == SQLITE_MISUSE)
		return result;
	return sqlite3_clear_bindings(statement);
}

int
db_writer_sql_upsert(struct db_writer_sql *sql, uint64_t minute,
    const char *country, int family, uint64_t packets)
{
	sqlite3_stmt *st;
	int rc;
	if (packets == 0)
		return 0;
	if (sql == NULL || sql->database == NULL)
		return -1;
	st = sql->stmt_upsert;
	if (st == NULL)
		return db_writer_sql_error(sql, SQLITE_MISUSE);
	SQL_TRY(db_writer_sql_rebind(st));
	SQL_TRY(sqlite3_bind_int64(st, 1, (sqlite3_int64)minute));
	SQL_TRY(sqlite3_bind_text(st, 2, country, -1, SQLITE_TRANSIENT));
	SQL_TRY(sqlite3_bind_int(st, 3, family));
	SQL_TRY(sqlite3_bind_int64(st, 4, (sqlite3_int64)packets));
	rc = sqlite3_step(st);
	if (rc != SQLITE_DONE) {
		log_warnx("sqlite insert: %s", sqlite3_errmsg(sql->database));
		return db_writer_sql_error(sql, rc);
	}
	return 0;
fail:
	log_warnx("sqlite bind: %s", sqlite3_errmsg(sql->database));
	return db_writer_sql_error(sql, rc);
}

int
db_writer_sql_mark_minute(struct db_writer_sql *sql, uint64_t minute,
    uint64_t packets)
{
	sqlite3_stmt *st;
	int rc;
	if (sql == NULL || sql->database == NULL)
		return -1;
	st = sql->stmt_minute;
	if (st == NULL)
		return db_writer_sql_error(sql, SQLITE_MISUSE);
	SQL_TRY(db_writer_sql_rebind(st));
	SQL_TRY(sqlite3_bind_int64(st, 1, (sqlite3_int64)minute));
	SQL_TRY(sqlite3_bind_int64(st, 2, (sqlite3_int64)packets));
	rc = sqlite3_step(st);
	if (rc != SQLITE_DONE) {
		log_warnx("sqlite minute_stats: %s",
		    sqlite3_errmsg(sql->database));
		return db_writer_sql_error(sql, rc);
	}
	return 0;
fail:
	log_warnx("sqlite minute_stats bind: %s",
	    sqlite3_errmsg(sql->database));
	return db_writer_sql_error(sql, rc);
}

/*
 * The run key for a session. A job writes its session row first; a bare
 * address row (tests) inserts a placeholder that the next job completes.
 */
int
db_writer_sql_run(struct db_writer_sql *sql, const char *session,
    sqlite3_int64 *run)
{
	sqlite3_stmt *st = NULL;
	int rc;
	if (sql == NULL || sql->database == NULL || session == NULL ||
	    run == NULL || strlen(session) >= sizeof(sql->run_session))
		return -1;
	if (sql->run_valid && strcmp(sql->run_session, session) == 0) {
		*run = sql->run;
		return 0;
	}
	SQL_TRY(sqlite3_prepare_v2(sql->database,
	    "INSERT INTO capture_session(session_id,start_us) VALUES(?,0) ON "
	    "CONFLICT(session_id) DO NOTHING",
	    -1, &st, NULL));
	SQL_TRY(sqlite3_bind_text(st, 1, session, -1, SQLITE_STATIC));
	if ((rc = sqlite3_step(st)) != SQLITE_DONE)
		goto fail;
	sqlite3_finalize(st);
	SQL_TRY(sqlite3_prepare_v2(sql->database,
	    "SELECT run FROM capture_session WHERE session_id=?", -1, &st,
	    NULL));
	SQL_TRY(sqlite3_bind_text(st, 1, session, -1, SQLITE_STATIC));
	if ((rc = sqlite3_step(st)) != SQLITE_ROW)
		goto fail;
	sql->run = *run = sqlite3_column_int64(st, 0);
	sqlite3_finalize(st);
	(void)snprintf(sql->run_session, sizeof(sql->run_session), "%s",
	    session);
	sql->run_valid = 1;
	return 0;
fail:
	sqlite3_finalize(st);
	return db_writer_sql_error(sql,
	    rc == SQLITE_DONE ? SQLITE_CORRUPT : rc);
}

/*
 * ntpgeo_hist_add(a, b): the sum of two packed interval histograms, for
 * adding a minute into its hour's row.
 */
static void
db_writer_sql_hist_add(sqlite3_context *context, int argc, sqlite3_value **argv)
{
	uint64_t a[HIST_BINS], b[HIST_BINS];
	unsigned char packed[HISTORY_HIST_PACKED_MAX];
	size_t size;
	int i;

	(void)argc;
	if (history_hist_unpack(sqlite3_value_blob(argv[0]),
		(size_t)sqlite3_value_bytes(argv[0]), a) == -1 ||
	    history_hist_unpack(sqlite3_value_blob(argv[1]),
		(size_t)sqlite3_value_bytes(argv[1]), b) == -1) {
		sqlite3_result_error(context, "malformed interval histogram",
		    -1);
		return;
	}
	/* Saturate: per-address counts never come near it. */
	for (i = 0; i < HIST_BINS; i++)
		a[i] = a[i] > UINT64_MAX - b[i] ? UINT64_MAX : a[i] + b[i];
	size = history_hist_pack(a, packed);
	sqlite3_result_blob(context, packed, (int)size, SQLITE_TRANSIENT);
}

/*
 * A minute is added into its hour's row. The SET expressions see the
 * row before this minute; client times count only minutes with client
 * requests, and the first interval is the hour's first.
 */
static const char source_hour_upsert_sql[] =
    "INSERT INTO source_hour(run,minute,family,source,country,asn,"
    "packets,client_requests,first_seen,last_seen,client_first,"
    "client_last,interval_format,interval_count,interval_sum,"
    "interval_hist,version_mask,poll_flags,first_interval_prev,"
    "first_interval) "
    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
    "ON CONFLICT(minute,run,family,source) DO UPDATE SET "
    "country=excluded.country,asn=excluded.asn,"
    "packets=packets+excluded.packets,"
    "client_requests=client_requests+excluded.client_requests,"
    "first_seen=MIN(first_seen,excluded.first_seen),"
    "last_seen=MAX(last_seen,excluded.last_seen),"
    "client_first=CASE WHEN excluded.client_requests=0 THEN "
    "client_first WHEN client_requests=0 THEN excluded.client_first "
    "ELSE MIN(client_first,excluded.client_first) END,"
    "client_last=CASE WHEN excluded.client_requests=0 THEN "
    "client_last WHEN client_requests=0 THEN excluded.client_last "
    "ELSE MAX(client_last,excluded.client_last) END,"
    "interval_count=interval_count+excluded.interval_count,"
    "interval_sum=interval_sum+excluded.interval_sum,"
    "interval_hist=ntpgeo_hist_add(interval_hist,"
    "excluded.interval_hist),"
    "version_mask=version_mask|excluded.version_mask,"
    "poll_flags=poll_flags|excluded.poll_flags,"
    "first_interval_prev=CASE WHEN interval_count=0 THEN "
    "excluded.first_interval_prev ELSE first_interval_prev END,"
    "first_interval=CASE WHEN interval_count=0 THEN "
    "excluded.first_interval ELSE first_interval END";

int
db_writer_sql_source_history_row(struct db_writer_sql *sql, const char *session,
    const struct source_persist_row *src)
{
	unsigned char hist[HISTORY_HIST_PACKED_MAX];
	sqlite3_stmt *st;
	sqlite3_int64 run;
	size_t hist_size;
	int rc, b = 1;
	if (sql == NULL || sql->database == NULL || src == NULL ||
	    session == NULL)
		return -1;
	if (src->minute_packets == 0)
		return 0;
	if (db_writer_sql_run(sql, session, &run) == -1)
		return -1;
	hist_size = history_hist_pack(src->interval_hist, hist);
	if (sql->stmt_source_history == NULL) {
		rc = sqlite3_prepare_v2(sql->database, source_hour_upsert_sql,
		    -1, &sql->stmt_source_history, NULL);
		if (rc != SQLITE_OK)
			return db_writer_sql_error(sql, rc);
	}
	st = sql->stmt_source_history;
	SQL_TRY(db_writer_sql_rebind(st));
	SQL_TRY(sqlite3_bind_int64(st, b++, run));
	SQL_TRY(sqlite3_bind_int64(st, b++,
	    (sqlite3_int64)(src->minute / 60 * 60)));
	SQL_TRY(sqlite3_bind_int(st, b++, src->family));
	SQL_TRY(sqlite3_bind_blob(st, b++,
	    src->family == AF_INET ? (const void *)&src->addr4 :
				     (const void *)&src->addr6,
	    src->family == AF_INET ? 4 : 16, SQLITE_TRANSIENT));
	SQL_TRY(sqlite3_bind_text(st, b++, src->country, -1, SQLITE_TRANSIENT));
	SQL_TRY(sqlite3_bind_int64(st, b++, src->asn));
	SQL_TRY(
	    sqlite3_bind_int64(st, b++, (sqlite3_int64)src->minute_packets));
	SQL_TRY(sqlite3_bind_int64(st, b++,
	    (sqlite3_int64)src->minute_client_requests));
	/* Explicit values: hourly rows are merged, so no "same as" NULLs. */
	SQL_TRY(sqlite3_bind_double(st, b++, src->minute_first_seen));
	SQL_TRY(sqlite3_bind_double(st, b++, src->minute_last_seen));
	SQL_TRY(sqlite3_bind_double(st, b++, src->minute_client_first));
	SQL_TRY(sqlite3_bind_double(st, b++, src->minute_client_last));
	SQL_TRY(sqlite3_bind_int(st, b++, POLL_FORMAT_VERSION));
	SQL_TRY(
	    sqlite3_bind_int64(st, b++, (sqlite3_int64)src->interval_count));
	SQL_TRY(sqlite3_bind_double(st, b++, src->interval_sum));
	SQL_TRY(
	    sqlite3_bind_blob(st, b++, hist, (int)hist_size, SQLITE_TRANSIENT));
	SQL_TRY(sqlite3_bind_int(st, b++, (int)src->minute_version_mask));
	SQL_TRY(sqlite3_bind_int(st, b++, (int)src->poll_flags));
	SQL_TRY(sqlite3_bind_double(st, b++, src->minute_first_interval_prev));
	SQL_TRY(sqlite3_bind_double(st, b++, src->minute_first_interval));
	rc = sqlite3_step(st);
	if (rc == SQLITE_DONE)
		return 0;
fail:
	return db_writer_sql_error(sql, rc);
}

static int
db_writer_sql_tainted(const struct db_writer_sql *sql)
{
	return sql->runtime.history_tainted != NULL &&
	    *sql->runtime.history_tainted != 0;
}

int
db_writer_sql_cancel_progress(void *context)
{
	struct db_writer_sql *sql = context;
	if (sql == NULL)
		return 0;
	if (sql->runtime.cancel_requested != NULL &&
	    *sql->runtime.cancel_requested != 0)
		return 1;
	return sql->runtime.cancel_poll != NULL &&
	    sql->runtime.cancel_poll(sql->runtime.cancel_context);
}

/* The session row comes first: its run keys everything else in the job. */
static int
db_writer_sql_write_session(struct db_writer_sql *sql,
    const struct flush_job *job, sqlite3_int64 *run)
{
	sqlite3_stmt *st = NULL;
	struct db_writer_sql_losses losses = {0};
	const struct history_period *h = &job->history;
	int rc;
	/* start_us 0 is a placeholder from db_writer_sql_run(). */
	const char *statement =
	    "INSERT INTO "
	    "capture_session(session_id,start_us,end_us,closed,lost_jobs,lost_"
	    "packets,write_failures) "
	    "VALUES(?,?,?,?,?,?,?) ON CONFLICT(session_id) DO UPDATE SET "
	    "start_us=CASE WHEN start_us=0 THEN excluded.start_us ELSE "
	    "start_us END,end_us=MAX(COALESCE(end_us,0),excluded.end_us),"
	    "closed=MAX(closed,excluded.closed),lost_jobs=excluded.lost_jobs,"
	    "lost_packets=excluded.lost_packets,write_failures=excluded.write_"
	    "failures";
	SQL_TRY(sqlite3_prepare_v2(sql->database, statement, -1, &st, NULL));
	SQL_TRY(sqlite3_bind_text(st, 1, h->session, -1, SQLITE_STATIC));
	SQL_TRY(sqlite3_bind_int64(st, 2, (sqlite3_int64)h->session_start_us));
	SQL_TRY(sqlite3_bind_int64(st, 3, (sqlite3_int64)h->end_us));
	SQL_TRY(sqlite3_bind_int(st, 4, h->session_closed));
	if (sql->runtime.snapshot_losses != NULL)
		sql->runtime.snapshot_losses(sql->runtime.loss_context,
		    &losses);
	SQL_TRY(sqlite3_bind_int64(st, 5, (sqlite3_int64)losses.dropped));
	SQL_TRY(sqlite3_bind_int64(st, 6, (sqlite3_int64)losses.lost_packets));
	SQL_TRY(
	    sqlite3_bind_int64(st, 7, (sqlite3_int64)losses.write_failures));
	rc = sqlite3_step(st);
	if (rc != SQLITE_DONE)
		goto fail;
	sqlite3_finalize(st);
	return db_writer_sql_run(sql, h->session, run);
fail:
	db_writer_sql_error(sql, rc);
	sqlite3_finalize(st);
	return -1;
}

/* The minute's totals, added to its row for the run. */
static int
db_writer_sql_minute_row(struct db_writer_sql *sql,
    const struct flush_job *job, sqlite3_int64 run)
{
	sqlite3_stmt *st = NULL;
	const struct history_period *h = &job->history;
	int rc, b, complete, i;
	size_t n;
	const char *statement;
	complete = h->closed && job->persist_sources && h->errors == 0 &&
	    !db_writer_sql_tainted(sql) &&
	    h->start_us == h->minute * 60000000ULL &&
	    h->end_us == (h->minute + 1) * 60000000ULL &&
	    h->duration_us == 60000000ULL;
	statement =
	    "INSERT INTO "
	    "capture_minute(minute,run,start_us,end_us,duration_us,closed,"
	    "complete,errors,"
	    "seen,rejected,ignored,pre_truncated,accounted,requests,data,"
	    "control,private,invalid,truncated,interval_count,interval_sum) "
	    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
	    "ON CONFLICT(minute,run) DO UPDATE SET "
	    "end_us=MAX(end_us,excluded.end_us),duration_us=MAX(duration_us,"
	    "excluded.duration_us),"
	    "closed=MAX(closed,excluded.closed),complete=CASE WHEN "
	    "(errors|excluded.errors)=0 THEN excluded.complete ELSE 0 "
	    "END,errors=errors|excluded.errors,"
	    "seen=seen+excluded.seen,rejected=rejected+excluded.rejected,"
	    "ignored=ignored+excluded.ignored,pre_truncated=pre_truncated+"
	    "excluded.pre_truncated,"
	    "accounted=accounted+excluded.accounted,requests=requests+excluded."
	    "requests,data=data+excluded.data,control=control+excluded.control,"
	    "private=private+excluded.private,invalid=invalid+excluded.invalid,"
	    "truncated=truncated+excluded.truncated,"
	    "interval_count=interval_count+excluded.interval_count,interval_"
	    "sum=interval_sum+excluded.interval_sum";
	SQL_TRY(sqlite3_prepare_v2(sql->database, statement, -1, &st, NULL));
	b = 1;
	SQL_TRY(sqlite3_bind_int64(st, b++, (sqlite3_int64)h->minute));
	SQL_TRY(sqlite3_bind_int64(st, b++, run));
	SQL_TRY(sqlite3_bind_int64(st, b++, (sqlite3_int64)h->start_us));
	SQL_TRY(sqlite3_bind_int64(st, b++, (sqlite3_int64)h->end_us));
	SQL_TRY(sqlite3_bind_int64(st, b++, (sqlite3_int64)h->duration_us));
	SQL_TRY(sqlite3_bind_int(st, b++, h->closed));
	SQL_TRY(sqlite3_bind_int(st, b++, complete));
	SQL_TRY(sqlite3_bind_int64(st, b++,
	    (sqlite3_int64)(h->errors |
		(db_writer_sql_tainted(sql) ? 2U : 0U))));
	uint64_t values[] = {h->totals.seen, h->totals.rejected,
	    h->totals.ignored, h->totals.pre_truncated, h->totals.accounted,
	    h->protocol.requests};
	for (n = 0; n < sizeof(values) / sizeof(values[0]); n++)
		SQL_TRY(sqlite3_bind_int64(st, b++, (sqlite3_int64)values[n]));
	for (i = 0; i < 5; i++)
		SQL_TRY(sqlite3_bind_int64(st, b++,
		    (sqlite3_int64)h->protocol.outcomes[i]));
	SQL_TRY(
	    sqlite3_bind_int64(st, b++, (sqlite3_int64)h->totals.intervals));
	SQL_TRY(sqlite3_bind_double(st, b++, h->totals.interval_sum));
	rc = sqlite3_step(st);
	if (rc != SQLITE_DONE)
		goto fail;
	sqlite3_finalize(st);
	return 0;
fail:
	db_writer_sql_error(sql, rc);
	sqlite3_finalize(st);
	return -1;
}

/* Each country, network and family's protocol counts for the minute. */
static int
db_writer_sql_dimension_rows(struct db_writer_sql *sql,
    const struct flush_job *job, sqlite3_int64 run)
{
	sqlite3_stmt *st = NULL;
	int rc, b;
	size_t n;
	const char *statement =
	    "INSERT INTO capture_dimension "
	    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON "
	    "CONFLICT(minute,run,country,asn,family) "
	    "DO UPDATE SET "
	    "requests=requests+excluded.requests,data=data+excluded.data,"
	    "control=control+excluded.control,private=private+excluded.private,"
	    "invalid=invalid+excluded.invalid,truncated=truncated+excluded."
	    "truncated,v1=v1+excluded.v1,v2=v2+excluded.v2,v3=v3+excluded.v3,"
	    "v4=v4+excluded.v4,"
	    "m1=m1+excluded.m1,m2=m2+excluded.m2,m3=m3+excluded.m3,m4=m4+"
	    "excluded.m4,m5=m5+excluded.m5,m6=m6+excluded.m6,m7=m7+excluded.m7";
	SQL_TRY(sqlite3_prepare_v2(sql->database, statement, -1, &st, NULL));
	for (n = 0; n < job->group_count; n++) {
		int k;
		int v;
		int m;
		const struct history_group *g = &job->groups[n];
		SQL_TRY(sqlite3_reset(st));
		SQL_TRY(sqlite3_clear_bindings(st));
		b = 1;
		SQL_TRY(sqlite3_bind_int64(st, b++,
		    (sqlite3_int64)job->history.minute));
		SQL_TRY(sqlite3_bind_int64(st, b++, run));
		SQL_TRY(
		    sqlite3_bind_text(st, b++, g->country, -1, SQLITE_STATIC));
		SQL_TRY(sqlite3_bind_int64(st, b++, g->asn));
		SQL_TRY(sqlite3_bind_int(st, b++, g->family));
		SQL_TRY(sqlite3_bind_int64(st, b++,
		    (sqlite3_int64)g->counts.requests));
		for (k = 0; k < 5; k++)
			SQL_TRY(sqlite3_bind_int64(st, b++,
			    (sqlite3_int64)g->counts.outcomes[k]));
		for (v = 1; v <= 4; v++)
			SQL_TRY(sqlite3_bind_int64(st, b++,
			    (sqlite3_int64)g->counts.versions[v]));
		for (m = 1; m <= 7; m++)
			SQL_TRY(sqlite3_bind_int64(st, b++,
			    (sqlite3_int64)g->counts.modes[m]));
		rc = sqlite3_step(st);
		if (rc != SQLITE_DONE)
			goto fail;
	}
	sqlite3_finalize(st);
	return 0;
fail:
	db_writer_sql_error(sql, rc);
	sqlite3_finalize(st);
	return -1;
}

/* The minute's poll intervals by bin, the empty bins left out. */
static int
db_writer_sql_interval_rows(struct db_writer_sql *sql,
    const struct history_period *h, sqlite3_int64 run)
{
	sqlite3_stmt *st = NULL;
	int rc, i;

	SQL_TRY(sqlite3_prepare_v2(sql->database,
	    "INSERT INTO capture_interval VALUES(?,?,?,?) ON "
	    "CONFLICT(minute,run,bin) DO UPDATE SET count=count+excluded.count",
	    -1, &st, NULL));
	for (i = 0; i < 11; i++)
		if (h->totals.hist[i]) {
			SQL_TRY(sqlite3_reset(st));
			SQL_TRY(sqlite3_clear_bindings(st));
			SQL_TRY(sqlite3_bind_int64(st, 1,
			    (sqlite3_int64)h->minute));
			SQL_TRY(sqlite3_bind_int64(st, 2, run));
			SQL_TRY(sqlite3_bind_int(st, 3, i));
			SQL_TRY(sqlite3_bind_int64(st, 4,
			    (sqlite3_int64)h->totals.hist[i]));
			rc = sqlite3_step(st);
			if (rc != SQLITE_DONE)
				goto fail;
		}
	sqlite3_finalize(st);
	return 0;
fail:
	db_writer_sql_error(sql, rc);
	sqlite3_finalize(st);
	return -1;
}

/* A minute row's complete flag, 0 when there is no row. */
static int
db_writer_sql_complete_of(struct db_writer_sql *sql, uint64_t minute,
    sqlite3_int64 run, int *complete)
{
	sqlite3_stmt *st = NULL;
	int rc;

	*complete = 0;
	SQL_TRY(sqlite3_prepare_v2(sql->database,
	    "SELECT complete FROM capture_minute WHERE minute=?1 AND run=?2",
	    -1, &st, NULL));
	SQL_TRY(sqlite3_bind_int64(st, 1, (sqlite3_int64)minute));
	SQL_TRY(sqlite3_bind_int64(st, 2, run));
	rc = sqlite3_step(st);
	if (rc == SQLITE_ROW)
		*complete = sqlite3_column_int(st, 0) != 0;
	else if (rc != SQLITE_DONE)
		goto fail;
	sqlite3_finalize(st);
	return 0;
fail:
	db_writer_sql_error(sql, rc);
	sqlite3_finalize(st);
	return -1;
}

/*
 * An earlier minute of the run, found to have been hit after it was
 * written (drops sampled late, a pause that began in it): its row gets the
 * bits and is no longer complete. Noted when it was complete until now.
 */
static int
db_writer_sql_amend(struct db_writer_sql *sql, const struct flush_job *job,
    sqlite3_int64 run)
{
	const struct history_period *h = &job->history;
	sqlite3_stmt *st = NULL;
	int rc, was;

	if (h->amend_errors == 0)
		return 0;
	if (db_writer_sql_complete_of(sql, h->amend_minute, run, &was) == -1)
		return -1;
	SQL_TRY(sqlite3_prepare_v2(sql->database,
	    "UPDATE capture_minute SET errors=errors|?1,complete=0 "
	    "WHERE minute=?2 AND run=?3",
	    -1, &st, NULL));
	SQL_TRY(sqlite3_bind_int64(st, 1, (sqlite3_int64)h->amend_errors));
	SQL_TRY(sqlite3_bind_int64(st, 2, (sqlite3_int64)h->amend_minute));
	SQL_TRY(sqlite3_bind_int64(st, 3, run));
	if ((rc = sqlite3_step(st)) != SQLITE_DONE)
		goto fail;
	sqlite3_finalize(st);
	sql->amend_uncompleted = was;
	return 0;
fail:
	db_writer_sql_error(sql, rc);
	sqlite3_finalize(st);
	return -1;
}

int
db_writer_sql_write_history(struct db_writer_sql *sql,
    const struct flush_job *job, sqlite3_int64 run)
{
	if (sql == NULL || sql->database == NULL || job == NULL)
		return -1;
	if (!job->history.session[0])
		return 0;
	if (db_writer_sql_minute_row(sql, job, run) == -1 ||
	    db_writer_sql_dimension_rows(sql, job, run) == -1 ||
	    db_writer_sql_interval_rows(sql, &job->history, run) == -1 ||
	    db_writer_sql_amend(sql, job, run) == -1 ||
	    db_writer_sql_complete_of(sql, job->minute, run,
		&sql->minute_complete) == -1)
		return -1;
	return 0;
}

/*
 * The minute's address rows, each added to its hourly row, and their
 * packets and requests summed for the coverage check.
 */
static int
db_writer_sql_job_sources(struct db_writer_sql *sql,
    const struct flush_job *job, uint64_t *row_packets,
    uint64_t *row_requests)
{
	size_t i;

	for (i = 0; i < job->source_count; i++) {
		struct source_persist_row projected;
		const struct source_persist_row *src;
		if (job->persist_rows != NULL)
			src = &job->persist_rows[i];
		else {
			if (sql->runtime.source_row == NULL ||
			    sql->runtime.source_row(sql->runtime.source_context,
				job, i, &projected) != 0) {
				db_writer_sql_error(sql, SQLITE_MISUSE);
				return -1;
			}
			src = &projected;
		}
		if (db_writer_sql_source_history_row(sql, job->history.session,
			src) == -1)
			return -1;
		*row_packets += src->minute_packets;
		*row_requests += src->minute_client_requests;
	}
	return 0;
}

/*
 * Complete when the minute's address rows add up to its totals; they are
 * summed by the caller, since hourly rows hold more than this minute.
 */
static int
db_writer_sql_coverage(struct db_writer_sql *sql, const struct flush_job *job,
    sqlite3_int64 run, uint64_t row_packets, uint64_t row_requests)
{
	sqlite3_stmt *coverage = NULL;
	int rc;
	const char *statement =
	    "UPDATE capture_minute SET "
	    "source_format=1,source_coverage=CASE WHEN (errors & ?3)=0 "
	    "AND accounted=?4 AND requests=?5 THEN 1 ELSE 0 END "
	    "WHERE minute=?2 AND run=?1";

	SQL_TRY(sqlite3_prepare_v2(sql->database, statement, -1, &coverage,
	    NULL));
	SQL_TRY(sqlite3_bind_int64(coverage, 1, run));
	SQL_TRY(sqlite3_bind_int64(coverage, 2, (sqlite3_int64)job->minute));
	SQL_TRY(sqlite3_bind_int64(coverage, 3, HISTORY_ERROR_SOURCE_TRACKING));
	SQL_TRY(sqlite3_bind_int64(coverage, 4, (sqlite3_int64)row_packets));
	SQL_TRY(sqlite3_bind_int64(coverage, 5, (sqlite3_int64)row_requests));
	rc = sqlite3_step(coverage);
	if (rc != SQLITE_DONE)
		goto fail;
	sqlite3_finalize(coverage);
	return 0;
fail:
	db_writer_sql_error(sql, rc);
	sqlite3_finalize(coverage);
	return -1;
}

int
db_writer_sql_write_job(struct db_writer_sql *sql, const struct flush_job *job)
{
	size_t i;
	sqlite3_int64 run = 0;
	uint64_t row_packets = 0, row_requests = 0;
	/* Address rows exist only with a session: they are keyed by its run. */
	int sources;
	if (sql == NULL || sql->database == NULL || job == NULL)
		return -1;
	sources = job->persist_sources && job->history.session[0];
	sql->minute_complete = sql->amend_uncompleted = 0;
	if (db_writer_sql_begin(sql) == -1)
		return -1;
	if (job->history.session[0] &&
	    db_writer_sql_write_session(sql, job, &run) == -1)
		goto rollback;
	for (i = 0; i < NCOUNTRY; i++) {
		if (job->countries[i].total == 0)
			continue;
		if (db_writer_sql_upsert(sql, job->minute,
			job->countries[i].code, AF_INET,
			job->countries[i].v4) == -1 ||
		    db_writer_sql_upsert(sql, job->minute,
			job->countries[i].code, AF_INET6,
			job->countries[i].v6) == -1)
			goto rollback;
	}
	if (sources &&
	    db_writer_sql_job_sources(sql, job, &row_packets, &row_requests) ==
		-1)
		goto rollback;
	if (db_writer_sql_mark_minute(sql, job->minute, job->packets) == -1 ||
	    db_writer_sql_write_history(sql, job, run) == -1)
		goto rollback;
	if (sources &&
	    db_writer_sql_coverage(sql, job, run, row_packets, row_requests) ==
		-1)
		goto rollback;
	if (db_writer_sql_cancel_progress(sql)) {
		db_writer_sql_error(sql, SQLITE_INTERRUPT);
		goto rollback;
	}
	if (db_writer_sql_commit(sql) == -1)
		goto rollback;
	return 0;
rollback:
	/*
	 * Keep the failing statement/COMMIT result even if rollback is
	 * interrupted.
	 */
	if (sql->context != NULL) {
		int error = sql->context->last_error,
		    result = sql->context->last_result;
		(void)db_writer_sql_rollback(sql);
		sql->context->last_error = error;
		sql->context->last_result = result;
	} else
		(void)db_writer_sql_rollback(sql);
	return -1;
}

/*
 * The oldest minute still kept, for Health; 0 when none or on error. Not part
 * of a job: a failure here never fails the minute.
 */
void
db_writer_sql_oldest(struct db_writer_sql *sql)
{
	sqlite3_stmt *st = NULL;

	sql->oldest_minute = 0;
	if (sqlite3_prepare_v2(sql->database,
		"SELECT MIN(minute) FROM capture_minute", -1, &st,
		NULL) == SQLITE_OK &&
	    sqlite3_step(st) == SQLITE_ROW)
		sql->oldest_minute = (uint64_t)sqlite3_column_int64(st, 0);
	sqlite3_finalize(st);
}

/*
 * After a minute is written: retention, in batches, for at most
 * DB_WRITER_PURGE_MS. What is left is deleted after the next minutes. A
 * failure is logged and left for the next minute; the job stays written.
 */
static void
db_writer_sql_purge_due(struct db_writer_sql *sql, uint64_t cutoff)
{
	struct timespec start, now;
	int64_t elapsed_ms;

	clock_gettime(CLOCK_MONOTONIC, &start);
	sql->purge_behind = 1;
	do {
		if (db_writer_sql_purge_step(sql, cutoff,
			DB_WRITER_PURGE_BATCH) != 1) {
			sql->purge_behind = 0;
			return;
		}
		clock_gettime(CLOCK_MONOTONIC, &now);
		elapsed_ms = (int64_t)(now.tv_sec - start.tv_sec) * 1000 +
		    (now.tv_nsec - start.tv_nsec) / 1000000;
	} while (elapsed_ms < DB_WRITER_PURGE_MS);
}

int
db_writer_sql_process(void *context, struct flush_job *job)
{
	struct db_writer_sql *sql = context;
	int rc, result;
	uint64_t retention;
	if (sql == NULL || sql->database == NULL)
		return -1;
	retention = sql->retention_minutes != 0 ? sql->retention_minutes :
						  HISTORY_RETENTION_MINUTES;
	db_sql_context_reset_error(sql->context);
	rc = sqlite3_busy_timeout(sql->database, 100);
	if (rc != SQLITE_OK)
		return db_writer_sql_error(sql, rc);
	sqlite3_progress_handler(sql->database, 1000,
	    db_writer_sql_cancel_progress, sql);
	result = db_writer_sql_write_job(sql, job);
	if (result == 0 && job->minute > retention)
		db_writer_sql_purge_due(sql, job->minute - retention);
	sqlite3_progress_handler(sql->database, 0, NULL, NULL);
	if (sql->context != NULL)
		sql->context->last_result =
		    result == 0 ? SQLITE_DONE : SQLITE_ERROR;
	return result;
}

static int
db_writer_sql_purge_result(struct db_writer_sql *sql, int result)
{
	if (result == -1)
		log_warnx("sqlite: %s", sqlite3_errmsg(sql->database));
	return result;
}

static int
db_writer_sql_purge_legacy(struct db_writer_sql *sql, uint64_t cutoff)
{
	char statement[160];
	sqlite3_stmt *st = NULL;
	int rc, found;
	rc = sqlite3_prepare_v2(sql->database,
	    "SELECT 1 FROM sqlite_master WHERE type='table' AND "
	    "name='source_minute'",
	    -1, &st, NULL);
	if (rc == SQLITE_OK)
		rc = sqlite3_step(st);
	found = rc == SQLITE_ROW;
	sqlite3_finalize(st);
	if (rc != SQLITE_ROW && rc != SQLITE_DONE)
		return db_writer_sql_error(sql, rc);
	if (!found)
		return 0;
	(void)snprintf(statement, sizeof(statement),
	    "DELETE FROM source_minute WHERE minute < %llu;",
	    (unsigned long long)cutoff);
	if (db_writer_sql_exec(sql, statement) == -1)
		return -1;
	rc = sqlite3_prepare_v2(sql->database,
	    "SELECT EXISTS(SELECT 1 FROM source_minute)", -1, &st, NULL);
	if (rc == SQLITE_OK)
		rc = sqlite3_step(st);
	found = rc == SQLITE_ROW && sqlite3_column_int(st, 0) != 0;
	sqlite3_finalize(st);
	if (rc != SQLITE_ROW)
		return db_writer_sql_error(sql, rc);
	return found ? 0 : db_writer_sql_exec(sql, "DROP TABLE source_minute;");
}

/*
 * Tables with history by minute, the key of each row, and the minutes a row
 * covers: an hourly row goes when its whole hour is older than the cutoff.
 */
static const struct {
	const char *table, *key;
	uint64_t span;
} purge_tables[] = {
    {"source_history", "run,minute,family,source", 1},
    {"source_hour", "minute,run,family,source", 60},
    {"capture_dimension", "minute,run,country,asn,family", 1},
    {"capture_interval", "minute,run,bin", 1},
    {"capture_minute", "minute,run", 1},
    {"traffic", "rowid", 1},
    {"minute_stats", "minute", 1},
};

static int
db_writer_sql_table_exists(struct db_writer_sql *sql, const char *table)
{
	sqlite3_stmt *st = NULL;
	int rc, found;

	if (sqlite3_prepare_v2(sql->database,
		"SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
		-1, &st, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(st, 1, table, -1, SQLITE_STATIC);
	rc = sqlite3_step(st);
	found = rc == SQLITE_ROW;
	sqlite3_finalize(st);
	return rc == SQLITE_ROW || rc == SQLITE_DONE ? found : -1;
}

/* Deletes at most limit rows of one table older than cutoff. */
static int
db_writer_sql_purge_table(struct db_writer_sql *sql, size_t index,
    uint64_t cutoff, size_t limit)
{
	char statement[256];
	sqlite3_stmt *st = NULL;
	int rc, exists;

	if ((exists = db_writer_sql_table_exists(sql,
		 purge_tables[index].table)) <= 0)
		return exists;
	(void)snprintf(statement, sizeof(statement),
	    "DELETE FROM %s WHERE (%s) IN (SELECT %s FROM %s WHERE "
	    "minute<?1 LIMIT ?2)",
	    purge_tables[index].table, purge_tables[index].key,
	    purge_tables[index].key, purge_tables[index].table);
	if ((rc = sqlite3_prepare_v2(sql->database, statement, -1, &st,
		 NULL)) != SQLITE_OK)
		return db_writer_sql_error(sql, rc);
	sqlite3_bind_int64(st, 1,
	    (sqlite3_int64)(cutoff >= purge_tables[index].span - 1 ?
		    cutoff - (purge_tables[index].span - 1) :
		    0));
	sqlite3_bind_int64(st, 2, (sqlite3_int64)limit);
	rc = sqlite3_step(st);
	sqlite3_finalize(st);
	if (rc != SQLITE_DONE)
		return db_writer_sql_error(sql, rc);
	return sqlite3_changes(sql->database);
}

/*
 * One bounded step of retention, in its own transaction: up to limit rows
 * of the first table with history older than cutoff; once none is left,
 * the runs nothing refers to any more. 1 when rows were deleted (more may
 * remain), 0 when nothing is left, -1 on error.
 */
int
db_writer_sql_purge_step(struct db_writer_sql *sql, uint64_t cutoff,
    size_t limit)
{
	char statement[512];
	size_t i;
	int deleted = 0, legacy;

	if (sql == NULL || sql->database == NULL)
		return -1;
	sql->run_valid = 0;
	if (db_writer_sql_purge_result(sql, db_writer_sql_begin(sql)) == -1)
		return -1;
	for (i = 0;
	    deleted == 0 && i < sizeof(purge_tables) / sizeof(purge_tables[0]);
	    i++)
		if ((deleted = db_writer_sql_purge_table(sql, i, cutoff,
			 limit)) == -1)
			goto rollback;
	if (deleted == 0) {
		/* Legacy rows age out like everything else. */
		if (db_writer_sql_purge_legacy(sql, cutoff) == -1 ||
		    (legacy = db_writer_sql_table_exists(sql,
			 "source_history")) == -1)
			goto rollback;
		/*
		 * A run goes once no minute or per-minute address row uses its
		 * key and it ended an hour before the cutoff: its hourly rows
		 * start no later than its end, so they are gone by then.
		 */
		(void)snprintf(statement, sizeof(statement),
		    "DELETE FROM capture_session WHERE end_us IS NOT NULL AND "
		    "end_us<=%llu AND run NOT IN (SELECT run FROM "
		    "capture_minute)%s;",
		    (unsigned long long)(cutoff > 60 ? cutoff - 60 : 0) *
			60000000ULL,
		    legacy ? " AND NOT EXISTS(SELECT 1 FROM source_history h "
			     "WHERE h.run=capture_session.run)" :
			     "");
		if (db_writer_sql_purge_result(sql,
			db_writer_sql_exec(sql, statement)) == -1)
			goto rollback;
	}
	if (db_writer_sql_purge_result(sql, db_writer_sql_commit(sql)) == -1)
		goto rollback;
	return deleted > 0;
rollback:
	log_warnx("purge failed cutoff=%llu", (unsigned long long)cutoff);
	(void)db_writer_sql_purge_result(sql, db_writer_sql_rollback(sql));
	return -1;
}

int
db_writer_sql_purge(struct db_writer_sql *sql, uint64_t cutoff)
{
	int rc;

	do
		rc = db_writer_sql_purge_step(sql, cutoff,
		    DB_WRITER_PURGE_BATCH);
	while (rc == 1);
	return rc;
}

#undef SQL_TRY
