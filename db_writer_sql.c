#include "db_writer_sql.h"

#include <sys/socket.h>
#include <stdio.h>
#include <string.h>

#include "source_persist_types.h"
#include "db_writer.h"

static int
db_writer_sql_error(struct db_writer_sql *sql, int rc)
{
	if (sql != NULL && sql->context != NULL)
		db_sql_context_set_error(sql->context, rc,
		    sql->database ? sqlite3_errmsg(sql->database) : "database is closed");
	return -1;
}

#define SQL_TRY(call) do { rc = (call); if (rc != SQLITE_OK) goto fail; } while (0)

static int
db_writer_sql_exec(struct db_writer_sql *sql, const char *statement)
{
	char *error = NULL;
	int rc;
	if (sql == NULL || sql->database == NULL) return -1;
	rc = sqlite3_exec(sql->database, statement, NULL, NULL, &error);
	if (rc != SQLITE_OK) {
		if (sql->context != NULL)
			db_sql_context_set_error(sql->context, rc,
			    error != NULL ? error : sqlite3_errmsg(sql->database));
		sqlite3_free(error);
		return -1;
	}
	return 0;
}

void
db_writer_sql_attach(struct db_writer_sql *sql, sqlite3 *database,
    struct db_sql_context *context)
{
	if (sql == NULL) return;
	memset(sql, 0, sizeof(*sql));
	sql->database = database;
	sql->context = context;
}

void
db_writer_sql_set_runtime(struct db_writer_sql *sql,
    const struct db_writer_sql_runtime *runtime)
{
	if (sql == NULL) return;
	if (runtime != NULL) sql->runtime = *runtime;
	else memset(&sql->runtime, 0, sizeof(sql->runtime));
}

static void
db_writer_sql_finalize(struct db_writer_sql *sql)
{
	sqlite3_finalize(sql->stmt_upsert); sql->stmt_upsert = NULL;
	sqlite3_finalize(sql->stmt_minute); sql->stmt_minute = NULL;
	sqlite3_finalize(sql->stmt_source_minute); sql->stmt_source_minute = NULL;
	sqlite3_finalize(sql->stmt_source_history); sql->stmt_source_history = NULL;
}

int
db_writer_sql_prepare(struct db_writer_sql *sql)
{
	int rc;
	const char *label = "";
	if (sql == NULL || sql->database == NULL) return -1;
	if (sql->stmt_upsert == NULL) {
		SQL_TRY(sqlite3_prepare_v2(sql->database,
		    "INSERT INTO traffic(minute,country,family,packets) "
		    "VALUES(?,?,?,?) "
		    "ON CONFLICT(minute,country,family) DO UPDATE SET "
		    "packets=packets+excluded.packets", -1, &sql->stmt_upsert, NULL));
	}
	label = " minute_stats";
	if (sql->stmt_minute == NULL) {
		SQL_TRY(sqlite3_prepare_v2(sql->database,
		    "INSERT INTO minute_stats(minute,packets) VALUES(?,?) "
		    "ON CONFLICT(minute) DO UPDATE SET "
		    "packets=minute_stats.packets+excluded.packets", -1, &sql->stmt_minute, NULL));
	}
	label = " source_minute";
	if (sql->stmt_source_minute == NULL) {
		SQL_TRY(sqlite3_prepare_v2(sql->database,
		    "INSERT INTO source_minute(minute,family,source,country,asn,packets,first_seen,last_seen,"
		    "interval_count,interval_sum,interval_min,interval_max,interval_hist,interval_format) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
		    "ON CONFLICT(minute,family,source) DO UPDATE SET country=excluded.country,asn=excluded.asn,"
		    "packets=excluded.packets,first_seen=excluded.first_seen,last_seen=excluded.last_seen,"
		    "interval_count=excluded.interval_count,interval_sum=excluded.interval_sum,"
		    "interval_min=excluded.interval_min,interval_max=excluded.interval_max,interval_hist=excluded.interval_hist,"
		    "interval_format=excluded.interval_format", -1, &sql->stmt_source_minute, NULL));
	}
	return 0;
fail:
	fprintf(stderr, "ntpgeo: sqlite prepare%s: %s\n", label, sqlite3_errmsg(sql->database));
	db_writer_sql_error(sql, rc);
	db_writer_sql_finalize(sql);
	return -1;
}

int
db_writer_sql_begin(struct db_writer_sql *sql)
{
	if (db_writer_sql_exec(sql, "BEGIN IMMEDIATE;") == -1) return -1;
	sql->transaction_active = 1;
	if (sql->context != NULL) sql->context->transaction_active = 1;
	return 0;
}

int
db_writer_sql_commit(struct db_writer_sql *sql)
{
	if (sql == NULL || !sql->transaction_active) return -1;
	if (db_writer_sql_exec(sql, "COMMIT;") == -1) return -1;
	sql->transaction_active = 0;
	if (sql->context != NULL) sql->context->transaction_active = 0;
	return 0;
}

int
db_writer_sql_rollback(struct db_writer_sql *sql)
{
	if (sql == NULL || !sql->transaction_active) return 0;
	/* SQLITE_INTERRUPT and RAISE(ROLLBACK) may already have rolled back. */
	if (sql->database != NULL && sqlite3_get_autocommit(sql->database)) {
		sql->transaction_active = 0;
		if (sql->context != NULL) sql->context->transaction_active = 0;
		return 0;
	}
	if (db_writer_sql_exec(sql, "ROLLBACK;") == -1) return -1;
	sql->transaction_active = 0;
	if (sql->context != NULL) sql->context->transaction_active = 0;
	return 0;
}

int
db_writer_sql_interrupt(struct db_writer_sql *sql)
{
	if (sql == NULL || sql->database == NULL) return -1;
	sqlite3_interrupt(sql->database);
	return 0;
}

void
db_writer_sql_detach(struct db_writer_sql *sql)
{
	if (sql == NULL) return;
	(void)db_writer_sql_rollback(sql);
	db_writer_sql_finalize(sql);
	memset(sql, 0, sizeof(*sql));
}

static int
db_writer_sql_rebind(sqlite3_stmt *statement)
{
	/* reset reports the previous step's error even though it resets the VM. */
	int result = sqlite3_reset(statement);
	if (result == SQLITE_MISUSE) return result;
	return sqlite3_clear_bindings(statement);
}

int
db_writer_sql_upsert(struct db_writer_sql *sql, uint64_t minute,
    const char *country, int family, uint64_t packets)
{
	sqlite3_stmt *st;
	int rc;
	if (packets == 0) return 0;
	if (sql == NULL || sql->database == NULL) return -1;
	st = sql->stmt_upsert;
	if (st == NULL) return db_writer_sql_error(sql, SQLITE_MISUSE);
	SQL_TRY(db_writer_sql_rebind(st));
	SQL_TRY(sqlite3_bind_int64(st, 1, (sqlite3_int64)minute));
	SQL_TRY(sqlite3_bind_text(st, 2, country, -1, SQLITE_TRANSIENT));
	SQL_TRY(sqlite3_bind_int(st, 3, family));
	SQL_TRY(sqlite3_bind_int64(st, 4, (sqlite3_int64)packets));
	rc = sqlite3_step(st);
	if (rc != SQLITE_DONE) {
		fprintf(stderr, "ntpgeo: sqlite insert: %s\n", sqlite3_errmsg(sql->database));
		return db_writer_sql_error(sql, rc);
	}
	return 0;
fail:
	fprintf(stderr, "ntpgeo: sqlite bind: %s\n", sqlite3_errmsg(sql->database));
	return db_writer_sql_error(sql, rc);
}

int
db_writer_sql_mark_minute(struct db_writer_sql *sql, uint64_t minute, uint64_t packets)
{
	sqlite3_stmt *st;
	int rc;
	if (sql == NULL || sql->database == NULL) return -1;
	st = sql->stmt_minute;
	if (st == NULL) return db_writer_sql_error(sql, SQLITE_MISUSE);
	SQL_TRY(db_writer_sql_rebind(st));
	SQL_TRY(sqlite3_bind_int64(st, 1, (sqlite3_int64)minute));
	SQL_TRY(sqlite3_bind_int64(st, 2, (sqlite3_int64)packets));
	rc = sqlite3_step(st);
	if (rc != SQLITE_DONE) {
		fprintf(stderr, "ntpgeo: sqlite minute_stats: %s\n", sqlite3_errmsg(sql->database));
		return db_writer_sql_error(sql, rc);
	}
	return 0;
fail:
	fprintf(stderr, "ntpgeo: sqlite minute_stats bind: %s\n", sqlite3_errmsg(sql->database));
	return db_writer_sql_error(sql, rc);
}

static int
db_writer_sql_histogram(const struct source_persist_row *src, char *hist, size_t size)
{
	size_t used = 0;
	for (int i = 0; i < HIST_BINS; i++) {
		int n = snprintf(hist + used, size - used, "%s%llu", i ? "," : "",
		    (unsigned long long)src->interval_hist[i]);
		if (n < 0 || (size_t)n >= size - used) return -1;
		used += (size_t)n;
	}
	return 0;
}

int
db_writer_sql_source_minute_row(struct db_writer_sql *sql, const struct source_persist_row *src)
{
	char hist[256];
	sqlite3_stmt *st;
	int rc;
	if (sql == NULL || sql->database == NULL || src == NULL) return -1;
	if (src->minute_packets == 0) return 0;
	st = sql->stmt_source_minute;
	if (st == NULL) return db_writer_sql_error(sql, SQLITE_MISUSE);
	if (db_writer_sql_histogram(src, hist, sizeof(hist)) == -1)
		return db_writer_sql_error(sql, SQLITE_TOOBIG);
	SQL_TRY(db_writer_sql_rebind(st));
	SQL_TRY(sqlite3_bind_int64(st, 1, (sqlite3_int64)src->minute));
	SQL_TRY(sqlite3_bind_int(st, 2, src->family));
	SQL_TRY(sqlite3_bind_blob(st, 3, src->family == AF_INET ? (const void *)&src->addr4 : (const void *)&src->addr6,
	    src->family == AF_INET ? (int)sizeof(src->addr4) : (int)sizeof(src->addr6), SQLITE_TRANSIENT));
	SQL_TRY(sqlite3_bind_text(st, 4, src->country, -1, SQLITE_TRANSIENT));
	SQL_TRY(sqlite3_bind_int64(st, 5, (sqlite3_int64)src->asn));
	SQL_TRY(sqlite3_bind_int64(st, 6, (sqlite3_int64)src->minute_packets));
	SQL_TRY(sqlite3_bind_double(st, 7, src->minute_first_seen));
	SQL_TRY(sqlite3_bind_double(st, 8, src->minute_last_seen));
	SQL_TRY(sqlite3_bind_int64(st, 9, (sqlite3_int64)src->interval_count));
	SQL_TRY(sqlite3_bind_double(st, 10, src->interval_sum));
	SQL_TRY(sqlite3_bind_double(st, 11, src->interval_count ? src->interval_min : 0.0));
	SQL_TRY(sqlite3_bind_double(st, 12, src->interval_count ? src->interval_max : 0.0));
	SQL_TRY(sqlite3_bind_text(st, 13, hist, -1, SQLITE_TRANSIENT));
	SQL_TRY(sqlite3_bind_int(st, 14, POLL_FORMAT_VERSION));
	rc = sqlite3_step(st);
	if (rc == SQLITE_DONE) return 0;
fail:
	return db_writer_sql_error(sql, rc);
}

int
db_writer_sql_source_history_row(struct db_writer_sql *sql, const char *session,
    const struct source_persist_row *src)
{
	char hist[256];
	sqlite3_stmt *st;
	int rc, b = 1;
	const char *statement = "INSERT INTO capture_source VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
	    "ON CONFLICT(session_id,minute,family,source) DO UPDATE SET country=excluded.country,asn=excluded.asn,"
	    "packets=excluded.packets,client_requests=excluded.client_requests,first_seen=excluded.first_seen,last_seen=excluded.last_seen,"
	    "client_first=excluded.client_first,client_last=excluded.client_last,interval_format=excluded.interval_format,"
	    "interval_count=excluded.interval_count,interval_sum=excluded.interval_sum,interval_hist=excluded.interval_hist,"
	    "version_mask=excluded.version_mask,poll_flags=excluded.poll_flags,first_interval_prev=excluded.first_interval_prev,first_interval=excluded.first_interval";
	if (sql == NULL || sql->database == NULL || src == NULL || session == NULL) return -1;
	if (src->minute_packets == 0) return 0;
	if (db_writer_sql_histogram(src, hist, sizeof(hist)) == -1)
		return db_writer_sql_error(sql, SQLITE_TOOBIG);
	if (sql->stmt_source_history == NULL) {
		rc = sqlite3_prepare_v2(sql->database, statement, -1, &sql->stmt_source_history, NULL);
		if (rc != SQLITE_OK) return db_writer_sql_error(sql, rc);
	}
	st = sql->stmt_source_history;
	SQL_TRY(db_writer_sql_rebind(st));
	SQL_TRY(sqlite3_bind_text(st, b++, session, -1, SQLITE_TRANSIENT));
	SQL_TRY(sqlite3_bind_int64(st, b++, (sqlite3_int64)src->minute));
	SQL_TRY(sqlite3_bind_int(st, b++, src->family));
	SQL_TRY(sqlite3_bind_blob(st, b++, src->family == AF_INET ? (const void *)&src->addr4 : (const void *)&src->addr6,
	    src->family == AF_INET ? 4 : 16, SQLITE_TRANSIENT));
	SQL_TRY(sqlite3_bind_text(st, b++, src->country, -1, SQLITE_TRANSIENT));
	SQL_TRY(sqlite3_bind_int64(st, b++, src->asn));
	SQL_TRY(sqlite3_bind_int64(st, b++, (sqlite3_int64)src->minute_packets));
	SQL_TRY(sqlite3_bind_int64(st, b++, (sqlite3_int64)src->minute_client_requests));
	SQL_TRY(sqlite3_bind_double(st, b++, src->minute_first_seen));
	SQL_TRY(sqlite3_bind_double(st, b++, src->minute_last_seen));
	SQL_TRY(sqlite3_bind_double(st, b++, src->minute_client_first));
	SQL_TRY(sqlite3_bind_double(st, b++, src->minute_client_last));
	SQL_TRY(sqlite3_bind_int(st, b++, POLL_FORMAT_VERSION));
	SQL_TRY(sqlite3_bind_int64(st, b++, (sqlite3_int64)src->interval_count));
	SQL_TRY(sqlite3_bind_double(st, b++, src->interval_sum));
	SQL_TRY(sqlite3_bind_text(st, b++, hist, -1, SQLITE_TRANSIENT));
	SQL_TRY(sqlite3_bind_int(st, b++, (int)src->minute_version_mask));
	SQL_TRY(sqlite3_bind_int(st, b++, (int)src->poll_flags));
	SQL_TRY(sqlite3_bind_double(st, b++, src->minute_first_interval_prev));
	SQL_TRY(sqlite3_bind_double(st, b++, src->minute_first_interval));
	rc = sqlite3_step(st);
	if (rc == SQLITE_DONE) return 0;
fail:
	return db_writer_sql_error(sql, rc);
}

static int
db_writer_sql_tainted(const struct db_writer_sql *sql)
{
	return sql->runtime.history_tainted != NULL && atomic_load(sql->runtime.history_tainted) != 0;
}

int
db_writer_sql_cancel_progress(void *context)
{
	struct db_writer_sql *sql = context;
	return sql != NULL && sql->runtime.cancel_requested != NULL &&
	    atomic_load(sql->runtime.cancel_requested) != 0;
}

int
db_writer_sql_write_history(struct db_writer_sql *sql, const struct flush_job *job)
{
	sqlite3_stmt *st = NULL;
	struct db_writer_sql_losses losses = {0};
	int rc, b, complete;
	const struct history_period *h;
	const char *statement;
	if (sql == NULL || sql->database == NULL || job == NULL) return -1;
	if (!job->history.session[0]) return 0;
	h = &job->history;
	statement = "INSERT INTO capture_session(session_id,session_format,metric_format,interval_format,start_us,end_us,closed,lost_jobs,lost_packets,write_failures) "
	    "VALUES(?,1,1,1,?,?,?,?,?,?) ON CONFLICT(session_id) DO UPDATE SET end_us=MAX(end_us,excluded.end_us),"
	    "closed=MAX(closed,excluded.closed),lost_jobs=excluded.lost_jobs,lost_packets=excluded.lost_packets,write_failures=excluded.write_failures";
	SQL_TRY(sqlite3_prepare_v2(sql->database, statement, -1, &st, NULL));
	SQL_TRY(sqlite3_bind_text(st, 1, h->session, -1, SQLITE_STATIC));
	SQL_TRY(sqlite3_bind_int64(st, 2, (sqlite3_int64)h->session_start_us));
	SQL_TRY(sqlite3_bind_int64(st, 3, (sqlite3_int64)h->end_us));
	SQL_TRY(sqlite3_bind_int(st, 4, h->session_closed));
	if (sql->runtime.snapshot_losses != NULL)
		sql->runtime.snapshot_losses(sql->runtime.loss_context, &losses);
	SQL_TRY(sqlite3_bind_int64(st, 5, (sqlite3_int64)losses.dropped));
	SQL_TRY(sqlite3_bind_int64(st, 6, (sqlite3_int64)losses.lost_packets));
	SQL_TRY(sqlite3_bind_int64(st, 7, (sqlite3_int64)losses.write_failures));
	rc = sqlite3_step(st);
	if (rc != SQLITE_DONE) goto fail;
	sqlite3_finalize(st); st = NULL;
	complete = h->closed && job->persist_sources && h->errors == 0 && !db_writer_sql_tainted(sql) &&
	    h->start_us == h->minute * 60000000ULL && h->end_us == (h->minute + 1) * 60000000ULL && h->duration_us == 60000000ULL;
	statement = "INSERT INTO capture_minute(session_id,minute,start_us,end_us,duration_us,closed,complete,metric_format,interval_format,errors,"
	    "seen,rejected,ignored,pre_truncated,accounted,requests,data,control,private,invalid,truncated,interval_count,interval_sum,interval_hist) "
	    "VALUES(?,?,?,?,?,?,?,1,1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'') "
	    "ON CONFLICT(session_id,minute) DO UPDATE SET end_us=MAX(end_us,excluded.end_us),duration_us=MAX(duration_us,excluded.duration_us),"
	    "closed=MAX(closed,excluded.closed),complete=CASE WHEN (errors|excluded.errors)=0 THEN excluded.complete ELSE 0 END,errors=errors|excluded.errors,"
	    "seen=seen+excluded.seen,rejected=rejected+excluded.rejected,ignored=ignored+excluded.ignored,pre_truncated=pre_truncated+excluded.pre_truncated,"
	    "accounted=accounted+excluded.accounted,requests=requests+excluded.requests,data=data+excluded.data,control=control+excluded.control,"
	    "private=private+excluded.private,invalid=invalid+excluded.invalid,truncated=truncated+excluded.truncated,"
	    "interval_count=interval_count+excluded.interval_count,interval_sum=interval_sum+excluded.interval_sum";
	SQL_TRY(sqlite3_prepare_v2(sql->database, statement, -1, &st, NULL));
	b = 1;
	SQL_TRY(sqlite3_bind_text(st, b++, h->session, -1, SQLITE_STATIC));
	SQL_TRY(sqlite3_bind_int64(st, b++, (sqlite3_int64)h->minute));
	SQL_TRY(sqlite3_bind_int64(st, b++, (sqlite3_int64)h->start_us));
	SQL_TRY(sqlite3_bind_int64(st, b++, (sqlite3_int64)h->end_us));
	SQL_TRY(sqlite3_bind_int64(st, b++, (sqlite3_int64)h->duration_us));
	SQL_TRY(sqlite3_bind_int(st, b++, h->closed));
	SQL_TRY(sqlite3_bind_int(st, b++, complete));
	SQL_TRY(sqlite3_bind_int64(st, b++, (sqlite3_int64)(h->errors | (db_writer_sql_tainted(sql) ? 2U : 0U))));
	uint64_t values[] = {h->totals.seen, h->totals.rejected, h->totals.ignored,
	    h->totals.pre_truncated, h->totals.accounted, h->protocol.requests};
	for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++)
		SQL_TRY(sqlite3_bind_int64(st, b++, (sqlite3_int64)values[i]));
	for (int i = 0; i < 5; i++) SQL_TRY(sqlite3_bind_int64(st, b++, (sqlite3_int64)h->protocol.outcomes[i]));
	SQL_TRY(sqlite3_bind_int64(st, b++, (sqlite3_int64)h->totals.intervals));
	SQL_TRY(sqlite3_bind_double(st, b++, h->totals.interval_sum));
	rc = sqlite3_step(st);
	if (rc != SQLITE_DONE) goto fail;
	sqlite3_finalize(st); st = NULL;
	statement = "INSERT INTO capture_dimension VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(session_id,minute,country,asn,family) "
	    "DO UPDATE SET requests=requests+excluded.requests,data=data+excluded.data,control=control+excluded.control,private=private+excluded.private,"
	    "invalid=invalid+excluded.invalid,truncated=truncated+excluded.truncated,v1=v1+excluded.v1,v2=v2+excluded.v2,v3=v3+excluded.v3,v4=v4+excluded.v4,"
	    "m1=m1+excluded.m1,m2=m2+excluded.m2,m3=m3+excluded.m3,m4=m4+excluded.m4,m5=m5+excluded.m5,m6=m6+excluded.m6,m7=m7+excluded.m7";
	SQL_TRY(sqlite3_prepare_v2(sql->database, statement, -1, &st, NULL));
	for (size_t i = 0; i < job->group_count; i++) {
		const struct history_group *g = &job->groups[i];
		SQL_TRY(sqlite3_reset(st)); SQL_TRY(sqlite3_clear_bindings(st)); b = 1;
		SQL_TRY(sqlite3_bind_text(st, b++, h->session, -1, SQLITE_STATIC));
		SQL_TRY(sqlite3_bind_int64(st, b++, (sqlite3_int64)h->minute));
		SQL_TRY(sqlite3_bind_text(st, b++, g->country, -1, SQLITE_STATIC));
		SQL_TRY(sqlite3_bind_int64(st, b++, g->asn));
		SQL_TRY(sqlite3_bind_int(st, b++, g->family));
		SQL_TRY(sqlite3_bind_int64(st, b++, (sqlite3_int64)g->counts.requests));
		for (int k = 0; k < 5; k++) SQL_TRY(sqlite3_bind_int64(st, b++, (sqlite3_int64)g->counts.outcomes[k]));
		for (int v = 1; v <= 4; v++) SQL_TRY(sqlite3_bind_int64(st, b++, (sqlite3_int64)g->counts.versions[v]));
		for (int m = 1; m <= 7; m++) SQL_TRY(sqlite3_bind_int64(st, b++, (sqlite3_int64)g->counts.modes[m]));
		rc = sqlite3_step(st);
		if (rc != SQLITE_DONE) goto fail;
	}
	sqlite3_finalize(st); st = NULL;
	SQL_TRY(sqlite3_prepare_v2(sql->database, "INSERT INTO capture_interval VALUES(?,?,?,1,?) ON CONFLICT(session_id,minute,bin) DO UPDATE SET count=count+excluded.count", -1, &st, NULL));
	for (int i = 0; i < 11; i++) if (h->totals.hist[i]) {
		SQL_TRY(sqlite3_reset(st)); SQL_TRY(sqlite3_clear_bindings(st));
		SQL_TRY(sqlite3_bind_text(st, 1, h->session, -1, SQLITE_STATIC));
		SQL_TRY(sqlite3_bind_int64(st, 2, (sqlite3_int64)h->minute));
		SQL_TRY(sqlite3_bind_int(st, 3, i));
		SQL_TRY(sqlite3_bind_int64(st, 4, (sqlite3_int64)h->totals.hist[i]));
		rc = sqlite3_step(st);
		if (rc != SQLITE_DONE) goto fail;
	}
	sqlite3_finalize(st);
	return 0;
fail:
	db_writer_sql_error(sql, rc);
	sqlite3_finalize(st);
	return -1;
}

int
db_writer_sql_write_job(struct db_writer_sql *sql, const struct flush_job *job)
{
	sqlite3_stmt *coverage = NULL;
	int rc = SQLITE_ERROR;
	if (sql == NULL || sql->database == NULL || job == NULL) return -1;
	if (db_writer_sql_begin(sql) == -1) return -1;
	for (size_t i = 0; i < NCOUNTRY; i++) {
		if (job->countries[i].total == 0) continue;
		if (db_writer_sql_upsert(sql, job->minute, job->countries[i].code, AF_INET, job->countries[i].v4) == -1 ||
		    db_writer_sql_upsert(sql, job->minute, job->countries[i].code, AF_INET6, job->countries[i].v6) == -1) goto rollback;
	}
	if (job->persist_sources) {
		for (size_t i = 0; i < job->source_count; i++) {
			struct source_persist_row projected;
			const struct source_persist_row *src;
			if (job->persist_rows != NULL) src = &job->persist_rows[i];
			else {
				if (sql->runtime.source_row == NULL ||
				    sql->runtime.source_row(sql->runtime.source_context, job, i, &projected) != 0) {
					db_writer_sql_error(sql, SQLITE_MISUSE);
					goto rollback;
				}
				src = &projected;
			}
			if (db_writer_sql_source_minute_row(sql, src) == -1 ||
			    (job->history.session[0] && db_writer_sql_source_history_row(sql, job->history.session, src) == -1)) goto rollback;
		}
	}
	if (db_writer_sql_mark_minute(sql, job->minute, job->packets) == -1 ||
	    db_writer_sql_write_history(sql, job) == -1) goto rollback;
	if (job->persist_sources && job->history.session[0]) {
		const char *statement = "UPDATE capture_minute SET source_format=1,source_coverage=CASE WHEN (errors & ?7)=0 AND "
		    "accounted=(SELECT COALESCE(SUM(packets),0) FROM capture_source WHERE session_id=?1 AND minute=?2) AND "
		    "requests=(SELECT COALESCE(SUM(client_requests),0) FROM capture_source WHERE session_id=?3 AND minute=?4) THEN 1 ELSE 0 END "
		    "WHERE session_id=?5 AND minute=?6";
		SQL_TRY(sqlite3_prepare_v2(sql->database, statement, -1, &coverage, NULL));
		for (int k = 1; k <= 5; k += 2) {
			SQL_TRY(sqlite3_bind_text(coverage, k, job->history.session, -1, SQLITE_STATIC));
			SQL_TRY(sqlite3_bind_int64(coverage, k + 1, (sqlite3_int64)job->minute));
		}
		SQL_TRY(sqlite3_bind_int64(coverage, 7, HISTORY_ERROR_SOURCE_TRACKING));
		rc = sqlite3_step(coverage);
		if (rc != SQLITE_DONE) goto fail;
		sqlite3_finalize(coverage); coverage = NULL;
	}
	if (db_writer_sql_cancel_progress(sql)) {
		db_writer_sql_error(sql, SQLITE_INTERRUPT);
		goto rollback;
	}
	if (db_writer_sql_commit(sql) == -1) goto rollback;
	return 0;
fail:
	db_writer_sql_error(sql, rc);
	sqlite3_finalize(coverage);
rollback:
	/* Keep the failing statement/COMMIT result even if rollback is interrupted. */
	if (sql->context != NULL) {
		int error = sql->context->last_error, result = sql->context->last_result;
		(void)db_writer_sql_rollback(sql);
		sql->context->last_error = error; sql->context->last_result = result;
	} else (void)db_writer_sql_rollback(sql);
	return -1;
}

int
db_writer_sql_process(void *context, struct flush_job *job)
{
	struct db_writer_sql *sql = context;
	int rc, result;
	if (sql == NULL || sql->database == NULL) return -1;
	db_sql_context_reset_error(sql->context);
	rc = sqlite3_busy_timeout(sql->database, 100);
	if (rc != SQLITE_OK) return db_writer_sql_error(sql, rc);
	sqlite3_progress_handler(sql->database, 1000, db_writer_sql_cancel_progress, sql);
	result = db_writer_sql_write_job(sql, job);
	sqlite3_progress_handler(sql->database, 0, NULL, NULL);
	if (sql->context != NULL) sql->context->last_result = result == 0 ? SQLITE_DONE : SQLITE_ERROR;
	return result;
}

static int
db_writer_sql_purge_result(struct db_writer_sql *sql, int result)
{
	if (result == -1)
		fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(sql->database));
	return result;
}

int
db_writer_sql_purge(struct db_writer_sql *sql, uint64_t cutoff)
{
	char statement[512];
	int deleted;
	static const char *const history_tables[] = {"capture_dimension", "capture_interval", "capture_source", "capture_minute"};
	if (sql == NULL || sql->database == NULL) return -1;
	if (db_writer_sql_purge_result(sql, db_writer_sql_begin(sql)) == -1) return -1;
	if (snprintf(statement, sizeof(statement), "DELETE FROM traffic WHERE minute < %llu;",
	    (unsigned long long)cutoff) >= (int)sizeof(statement)) goto rollback;
	if (db_writer_sql_purge_result(sql, db_writer_sql_exec(sql, statement)) == -1) {
		fprintf(stderr, "ntpgeo: purge failed cutoff=%llu\n", (unsigned long long)cutoff);
		goto rollback;
	}
	if (snprintf(statement, sizeof(statement), "DELETE FROM source_minute WHERE minute < %llu;",
	    (unsigned long long)cutoff) >= (int)sizeof(statement) ||
	    db_writer_sql_purge_result(sql, db_writer_sql_exec(sql, statement)) == -1) goto rollback;
	deleted = sqlite3_changes(sql->database);
	if (snprintf(statement, sizeof(statement), "DELETE FROM minute_stats WHERE minute < %llu;",
	    (unsigned long long)cutoff) >= (int)sizeof(statement) ||
	    db_writer_sql_purge_result(sql, db_writer_sql_exec(sql, statement)) == -1) goto rollback;
	for (size_t i = 0; i < sizeof(history_tables) / sizeof(history_tables[0]); i++) {
		if (snprintf(statement, sizeof(statement), "DELETE FROM %s WHERE minute < %llu", history_tables[i],
		    (unsigned long long)cutoff) >= (int)sizeof(statement) ||
		    db_writer_sql_purge_result(sql, db_writer_sql_exec(sql, statement)) == -1) goto rollback;
	}
	if (db_writer_sql_purge_result(sql, db_writer_sql_exec(sql, "DELETE FROM capture_session WHERE session_id NOT IN (SELECT DISTINCT session_id FROM capture_minute) AND end_us IS NOT NULL;")) == -1 ||
	    db_writer_sql_purge_result(sql, db_writer_sql_commit(sql)) == -1) goto rollback;
	fprintf(stderr, "ntpgeo: purge cutoff=%llu deleted=%d markers=%d\n",
	    (unsigned long long)cutoff, deleted, sqlite3_changes(sql->database));
	return 0;
rollback:
	(void)db_writer_sql_purge_result(sql, db_writer_sql_rollback(sql));
	return -1;
}

#undef SQL_TRY
