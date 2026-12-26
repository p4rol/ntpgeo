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
#include <sys/types.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/statvfs.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "database.h"
#include "historical_stats.h"
#include "log.h"

static int
database_error(struct database *database, int rc)
{
	db_sql_context_set_error(&database->status, rc,
	    database->handle ? sqlite3_errmsg(database->handle) :
			       "database is closed");
	return -1;
}

void
database_init(struct database *database, const char *path)
{
	memset(database, 0, sizeof(*database));
	database->path = path;
	db_sql_context_init(&database->status, NULL, path, 0);
}

int
database_mkdir_parent(const char *path)
{
	char tmp[PATH_MAX];
	char *slash;
	if (path == NULL || strlen(path) >= sizeof(tmp))
		return -1;
	memcpy(tmp, path, strlen(path) + 1);
	slash = strrchr(tmp, '/');
	if (slash == NULL || slash == tmp)
		return 0;
	*slash = '\0';
	if (mkdir(tmp, 0755) == -1 && errno != EEXIST)
		return -1;
	return 0;
}

void
database_usage(const char *path, struct database_usage *usage)
{
	char wal[PATH_MAX], directory[PATH_MAX];
	struct stat st;
	struct statvfs fs;
	char *slash;
	memset(usage, 0, sizeof(*usage));
	if (path == NULL || path[0] == '\0')
		return;
	if (stat(path, &st) == 0) {
		usage->file_bytes = (uint64_t)st.st_size;
		usage->file_known = 1;
		if ((size_t)snprintf(wal, sizeof(wal), "%s-wal", path) <
			sizeof(wal) &&
		    stat(wal, &st) == 0)
			usage->wal_bytes = (uint64_t)st.st_size;
	}
	strlcpy(directory, path, sizeof(directory));
	slash = strrchr(directory, '/');
	if (slash == NULL)
		strlcpy(directory, ".", sizeof(directory));
	else if (slash == directory)
		slash[1] = '\0';
	else
		*slash = '\0';
	if (stat(directory, &st) == 0)
		usage->directory_shared = (st.st_mode & 077) != 0;
	if (statvfs(directory, &fs) == 0) {
		usage->free_bytes =
		    (uint64_t)fs.f_bavail * (uint64_t)fs.f_frsize;
		usage->total_bytes =
		    (uint64_t)fs.f_blocks * (uint64_t)fs.f_frsize;
		usage->disk_known = 1;
	}
}

int
database_disk_low(const struct database_usage *usage)
{
	return usage->disk_known &&
	    (usage->free_bytes < UINT64_C(1000000000) ||
		(usage->total_bytes != 0 &&
		    usage->free_bytes < usage->total_bytes / 10));
}

int
database_lock(const char *path)
{
	char lock[PATH_MAX];
	int fd, saved;

	if (snprintf(lock, sizeof(lock), "%s.lock", path) >=
	    (int)sizeof(lock)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	if ((fd = open(lock, O_RDWR | O_CREAT | O_CLOEXEC, 0600)) == -1)
		return -1;
	if (flock(fd, LOCK_EX | LOCK_NB) == -1) {
		saved = errno;
		close(fd);
		errno = saved;
		return -1;
	}
	return fd;
}

int
database_vacuum_into(struct database *database, const char *dest)
{
	char *sql;
	int rc;

	if (database_exec(database, "PRAGMA wal_checkpoint(TRUNCATE);") == -1)
		return -1;
	if ((sql = sqlite3_mprintf("VACUUM INTO %Q;", dest)) == NULL)
		return -1;
	rc = database_exec(database, sql);
	sqlite3_free(sql);
	return rc;
}

int
database_exec(struct database *database, const char *sql)
{
	char *error = NULL;
	int rc;
	if (database == NULL || database->handle == NULL || sql == NULL)
		return -1;
	rc = sqlite3_exec(database->handle, sql, NULL, NULL, &error);
	if (rc != SQLITE_OK) {
		log_warnx("sqlite: %s",
		    error ? error : sqlite3_errmsg(database->handle));
		database_error(database, rc);
		sqlite3_free(error);
		return -1;
	}
	return 0;
}

int
database_schema_version(struct database *database, int *version)
{
	sqlite3_stmt *st = NULL;
	int rc;
	sqlite3_int64 raw_version;
	if (database == NULL || database->handle == NULL || version == NULL)
		return -1;
	*version = 0;
	rc = sqlite3_prepare_v2(database->handle,
	    "SELECT 1 FROM sqlite_master WHERE type='table' AND "
	    "name='schema_version'",
	    -1, &st, NULL);
	if (rc != SQLITE_OK)
		return database_error(database, rc);
	rc = sqlite3_step(st);
	sqlite3_finalize(st);
	if (rc == SQLITE_DONE)
		return 0;
	if (rc != SQLITE_ROW)
		return database_error(database, rc);
	rc = sqlite3_prepare_v2(database->handle,
	    "SELECT id,version FROM schema_version", -1, &st, NULL);
	if (rc != SQLITE_OK)
		return database_error(database, rc);
	rc = sqlite3_step(st);
	if (rc != SQLITE_ROW || sqlite3_column_type(st, 0) != SQLITE_INTEGER ||
	    sqlite3_column_int64(st, 0) != 1 ||
	    sqlite3_column_type(st, 1) != SQLITE_INTEGER) {
		sqlite3_finalize(st);
		return database_error(database,
		    rc == SQLITE_ROW || rc == SQLITE_DONE ? SQLITE_CORRUPT :
							    rc);
	}
	raw_version = sqlite3_column_int64(st, 1);
	if (raw_version < 1 || raw_version > HISTORY_SCHEMA_VERSION) {
		log_warnx("unsupported schema_version %lld; refusing "
			  "database",
		    (long long)raw_version);
		sqlite3_finalize(st);
		return database_error(database, SQLITE_CORRUPT);
	}
	*version = (int)raw_version;
	rc = sqlite3_step(st);
	sqlite3_finalize(st);
	if (rc != SQLITE_DONE) {
		log_warnx("unsupported/corrupt schema_version %d; refusing "
			  "database",
		    *version);
		return database_error(database,
		    rc == SQLITE_ROW ? SQLITE_CORRUPT : rc);
	}
	return 0;
}

void
database_rollback_if_active(struct database *database)
{
	if (database != NULL && database->handle != NULL &&
	    !sqlite3_get_autocommit(database->handle))
		(void)database_exec(database, "ROLLBACK;");
}

int
database_source_interval_schema(struct database *database)
{
	sqlite3_stmt *st = NULL;
	int found = 0, rc, own_transaction;
	if (database == NULL || database->handle == NULL)
		return -1;
	own_transaction = sqlite3_get_autocommit(database->handle);
	if (own_transaction &&
	    database_exec(database, "BEGIN IMMEDIATE;") == -1)
		return -1;
	rc = sqlite3_prepare_v2(database->handle,
	    "PRAGMA table_info(source_minute)", -1, &st, NULL);
	if (rc != SQLITE_OK)
		goto rollback;
	while ((rc = sqlite3_step(st)) == SQLITE_ROW)
		if (strcmp((const char *)sqlite3_column_text(st, 1),
			"interval_format") == 0)
			found = 1;
	sqlite3_finalize(st);
	st = NULL;
	if (rc != SQLITE_DONE)
		goto rollback;
	/* Old rows remain format 0; tagged rows must have the 11-bin shape. */
	if (!found &&
	    database_exec(database,
		"ALTER TABLE source_minute ADD COLUMN interval_format INTEGER "
		"NOT NULL DEFAULT 0 "
		"CHECK(interval_format=0 OR (interval_format=1 AND "
		"length(interval_hist)-length(replace(interval_hist,',',''))="
		"10));") == -1)
		goto rollback;
	if (own_transaction && database_exec(database, "COMMIT;") == -1)
		goto rollback;
	return 0;
rollback:
	if (rc != SQLITE_OK && rc != SQLITE_DONE)
		database_error(database, rc);
	if (st != NULL)
		sqlite3_finalize(st);
	if (own_transaction)
		database_rollback_if_active(database);
	return -1;
}

static int
database_column_exists(struct database *database, const char *table,
    const char *column, int *found)
{
	char sql[128];
	sqlite3_stmt *st = NULL;
	int rc;
	*found = 0;
	(void)snprintf(sql, sizeof(sql), "PRAGMA table_info(%s)", table);
	rc = sqlite3_prepare_v2(database->handle, sql, -1, &st, NULL);
	if (rc != SQLITE_OK)
		return database_error(database, rc);
	while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
		const unsigned char *name = sqlite3_column_text(st, 1);
		if (name != NULL && strcmp((const char *)name, column) == 0)
			*found = 1;
	}
	sqlite3_finalize(st);
	return rc == SQLITE_DONE ? 0 : database_error(database, rc);
}

int
database_table_exists(struct database *database, const char *name, int *found)
{
	sqlite3_stmt *st = NULL;
	int rc;
	if (database == NULL || database->handle == NULL || name == NULL ||
	    found == NULL)
		return -1;
	*found = 0;
	rc = sqlite3_prepare_v2(database->handle,
	    "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", -1,
	    &st, NULL);
	if (rc == SQLITE_OK)
		rc = sqlite3_bind_text(st, 1, name, -1, SQLITE_STATIC);
	if (rc == SQLITE_OK)
		rc = sqlite3_step(st);
	sqlite3_finalize(st);
	if (rc == SQLITE_ROW)
		*found = 1;
	else if (rc != SQLITE_DONE)
		return database_error(database, rc);
	return 0;
}

/*
 * source_minute is read-only legacy data for files that never stored
 * session history. New files do not create it; an empty one is dropped.
 */
static int
database_drop_empty_legacy(struct database *database)
{
	sqlite3_stmt *st = NULL;
	int found, rc;
	if (database_table_exists(database, "source_minute", &found) == -1)
		return -1;
	if (!found)
		return 0;
	rc = sqlite3_prepare_v2(database->handle,
	    "SELECT EXISTS(SELECT 1 FROM source_minute)", -1, &st, NULL);
	if (rc == SQLITE_OK)
		rc = sqlite3_step(st);
	found = rc == SQLITE_ROW && sqlite3_column_int(st, 0) != 0;
	sqlite3_finalize(st);
	if (rc != SQLITE_ROW)
		return database_error(database, rc);
	return found ? 0 : database_exec(database, "DROP TABLE source_minute;");
}

/*
 * ntpgeo_hist_pack(text): schema-2 histogram text to the sparse blob. Text
 * that does not parse is returned unchanged so readers still reject it.
 */
static void
database_hist_pack_sql(sqlite3_context *context, int argc, sqlite3_value **argv)
{
	uint64_t hist[HIST_BINS];
	unsigned char packed[HISTORY_HIST_PACKED_MAX];
	(void)argc;
	if (sqlite3_value_type(argv[0]) != SQLITE_TEXT ||
	    history_hist_parse_text((const char *)sqlite3_value_text(argv[0]),
		hist) == -1) {
		sqlite3_result_value(context, argv[0]);
		return;
	}
	sqlite3_result_blob(context, packed,
	    (int)history_hist_pack(hist, packed), SQLITE_TRANSIENT);
}

static int
database_scalar(struct database *database, const char *sql, const char *text,
    sqlite3_int64 *value)
{
	sqlite3_stmt *st = NULL;
	int rc;
	*value = 0;
	rc = sqlite3_prepare_v2(database->handle, sql, -1, &st, NULL);
	if (rc == SQLITE_OK && text != NULL)
		rc = sqlite3_bind_text(st, 1, text, -1, SQLITE_STATIC);
	if (rc == SQLITE_OK)
		rc = sqlite3_step(st);
	if (rc == SQLITE_ROW)
		*value = sqlite3_column_int64(st, 0);
	sqlite3_finalize(st);
	if (rc != SQLITE_ROW && rc != SQLITE_DONE)
		return database_error(database, rc);
	return rc == SQLITE_ROW ? 1 : 0;
}

#define DATABASE_UPGRADE_CHUNK 30

/*
 * Move one run's capture_source rows in short transactions. Each moves a
 * minute range and deletes it, so freed pages are reused at once and the
 * file and WAL stay small even when the disk is nearly full.
 */
/*
 * The run's key and its first and last minutes, in one transaction: -1
 * when they cannot be read.
 */
static int
database_upgrade_bounds(struct database *database, const char *session,
    sqlite3_int64 *run, sqlite3_int64 *first, sqlite3_int64 *last)
{
	/* A run without a session row (impossible unless damaged) gets one. */
	if (database_scalar(database,
		"INSERT INTO "
		"capture_session(session_id,start_us,end_us,closed) "
		"SELECT ?1,MIN(minute)*60000000,(MAX(minute)+1)*60000000,1 "
		"FROM capture_source WHERE session_id=?1 "
		"ON CONFLICT(session_id) DO NOTHING",
		session, run) == -1 ||
	    database_scalar(database,
		"SELECT run FROM capture_session WHERE session_id=?", session,
		run) != 1 ||
	    database_scalar(database,
		"SELECT MIN(minute) FROM capture_source WHERE session_id=?",
		session, first) != 1 ||
	    database_scalar(database,
		"SELECT MAX(minute) FROM capture_source WHERE session_id=?",
		session, last) != 1 ||
	    database_exec(database, "COMMIT;") == -1)
		return -1;
	return 0;
}

static int
database_upgrade_run(struct database *database, const char *session,
    uint64_t *moved)
{
	sqlite3_stmt *copy = NULL, *drop = NULL;
	sqlite3_int64 run, first, last;
	int rc = SQLITE_OK;
	if (database_exec(database, "BEGIN IMMEDIATE;") == -1)
		return -1;
	if (database_upgrade_bounds(database, session, &run, &first, &last) ==
	    -1)
		goto fail;
	rc = sqlite3_prepare_v2(database->handle,
	    "INSERT OR IGNORE INTO source_history SELECT "
	    "?1,minute,family,source,country,asn,packets,client_requests,"
	    "first_seen,NULLIF(last_seen,first_seen),NULLIF(client_first,first_"
	    "seen),NULLIF(client_last,last_seen),"
	    "interval_format,interval_count,interval_sum,ntpgeo_hist_pack("
	    "interval_hist),version_mask,poll_flags,"
	    "first_interval_prev,NULLIF(first_interval,interval_sum) "
	    "FROM capture_source WHERE session_id=?2 AND minute>=?3 AND "
	    "minute<?4",
	    -1, &copy, NULL);
	if (rc == SQLITE_OK)
		rc = sqlite3_prepare_v2(database->handle,
		    "DELETE FROM capture_source WHERE session_id=?2 AND "
		    "minute>=?3 AND minute<?4",
		    -1, &drop, NULL);
	if (rc != SQLITE_OK)
		goto fail;
	for (sqlite3_int64 start = first; start <= last;
	    start += DATABASE_UPGRADE_CHUNK) {
		int i;
		if (database_exec(database, "BEGIN IMMEDIATE;") == -1)
			goto fail;
		for (i = 0; i < 2; i++) {
			sqlite3_stmt *st = i == 0 ? copy : drop;
			if ((rc = sqlite3_reset(st)) != SQLITE_OK ||
			    (i == 0 &&
				(rc = sqlite3_bind_int64(st, 1, run)) !=
				    SQLITE_OK) ||
			    (rc = sqlite3_bind_text(st, 2, session, -1,
				 SQLITE_STATIC)) != SQLITE_OK ||
			    (rc = sqlite3_bind_int64(st, 3, start)) !=
				SQLITE_OK ||
			    (rc = sqlite3_bind_int64(st, 4,
				 start + DATABASE_UPGRADE_CHUNK)) !=
				SQLITE_OK ||
			    (rc = sqlite3_step(st)) != SQLITE_DONE)
				goto fail;
			if (i == 0)
				*moved +=
				    (uint64_t)sqlite3_changes(database->handle);
		}
		if (database_exec(database, "COMMIT;") == -1)
			goto fail;
	}
	sqlite3_finalize(copy);
	sqlite3_finalize(drop);
	return 0;
fail:
	if (rc != SQLITE_OK && rc != SQLITE_DONE)
		database_error(database, rc);
	log_warnx("database upgrade: %s", sqlite3_errmsg(database->handle));
	sqlite3_finalize(copy);
	sqlite3_finalize(drop);
	database_rollback_if_active(database);
	return -1;
}

/*
 * Schema 2 address rows to source_history: one copy of each, in the
 * smaller layout. Resumable; the writer already uses source_history.
 */
static int
database_upgrade_sources(struct database *database)
{
	sqlite3_int64 history = 0, legacy = 0, runs = 0;
	uint64_t moved = 0;
	char session[256];
	int rc, found;
	rc = sqlite3_create_function(database->handle, "ntpgeo_hist_pack", 1,
	    SQLITE_UTF8 | SQLITE_DETERMINISTIC, NULL, database_hist_pack_sql,
	    NULL, NULL);
	if (rc != SQLITE_OK)
		return database_error(database, rc);
	log_info("upgrading database to schema 4: moving address history to "
		 "the smaller layout; "
		 "a large database can take several minutes");
	/*
	 * The legacy copy is never read once session history exists; free its
	 * pages and the old secondary indexes before moving anything.
	 */
	if (database_exec(database, "BEGIN IMMEDIATE;") == -1 ||
	    database_table_exists(database, "source_minute", &found) == -1 ||
	    database_scalar(database,
		"SELECT EXISTS(SELECT 1 FROM capture_source) OR "
		"EXISTS(SELECT 1 FROM capture_minute WHERE source_format=1)",
		NULL, &history) != 1 ||
	    (found &&
		database_scalar(database,
		    "SELECT EXISTS(SELECT 1 FROM source_minute)", NULL,
		    &legacy) != 1))
		goto fail;
	if (history && found &&
	    database_exec(database, "DROP TABLE source_minute;") == -1)
		goto fail;
	if (database_exec(database,
		"DROP INDEX IF EXISTS capture_source_time;"
		"DROP INDEX IF EXISTS capture_source_country_time;DROP INDEX "
		"IF EXISTS capture_source_asn_time;") == -1 ||
	    database_exec(database, "COMMIT;") == -1)
		goto fail;
	if (history && legacy)
		log_info("database upgrade: removed the duplicate legacy "
			 "address rows");
	for (;;) {
		sqlite3_stmt *st = NULL;
		rc = sqlite3_prepare_v2(database->handle,
		    "SELECT session_id FROM capture_source LIMIT 1", -1, &st,
		    NULL);
		if (rc == SQLITE_OK)
			rc = sqlite3_step(st);
		if (rc == SQLITE_ROW) {
			const unsigned char *text = sqlite3_column_text(st, 0);
			/* A truncated id would never match its rows again. */
			if (text == NULL ||
			    (size_t)snprintf(session, sizeof(session), "%s",
				(const char *)text) >= sizeof(session))
				rc = SQLITE_TOOBIG;
		}
		sqlite3_finalize(st);
		if (rc == SQLITE_DONE)
			break;
		if (rc != SQLITE_ROW) {
			database_error(database, rc);
			goto fail;
		}
		if (database_upgrade_run(database, session, &moved) == -1)
			return -1;
		runs++;
		log_info("database upgrade: %lld runs, %llu address rows "
			 "moved",
		    (long long)runs, (unsigned long long)moved);
	}
	if (database_exec(database, "DROP TABLE capture_source;") == -1)
		goto fail;
	(void)database_exec(database, "PRAGMA wal_checkpoint(TRUNCATE);");
	log_info("database upgrade complete; VACUUM returns the freed space "
		 "to the disk");
	return 0;
fail:
	database_rollback_if_active(database);
	return -1;
}

static int
database_rename_if_exists(struct database *database, const char *from,
    const char *to, int *found)
{
	char sql[160];
	if (database_table_exists(database, from, found) == -1)
		return -1;
	if (!*found)
		return 0;
	(void)snprintf(sql, sizeof(sql), "ALTER TABLE %s RENAME TO %s;", from,
	    to);
	return database_exec(database, sql);
}

/*
 * Schema 1-3 per-run tables, keyed by the session id text, to schema 4.
 * Runs keep the keys capture_run gave them, so source_history is untouched.
 * Minutes whose old format tags were not all 1 get HISTORY_ERROR_INCOMPATIBLE,
 * which readers treat exactly as they treated the tags. One transaction (the
 * caller's): these tables hold a few MB per day of capture.
 */
/*
 * The sessions, keyed by run: those capture_run numbered first (RUNS),
 * then the rest in the order they started.
 */
static int
database_upgrade_sessions(struct database *database, int runs)
{
	if (runs &&
	    database_exec(database,
		"INSERT INTO "
		"capture_session(run,session_id,start_us,end_us,closed,lost_"
		"jobs,lost_packets,write_failures) "
		"SELECT "
		"r.run,s.session_id,s.start_us,s.end_us,s.closed,s.lost_jobs,s."
		"lost_packets,s.write_failures "
		"FROM old_session s JOIN capture_run r USING(session_id);") ==
		-1)
		return -1;
	/*
	 * Purge kept a run while it had address rows, even after its session.
	 * Every old key is placed before new sessions take the next numbers.
	 */
	if (runs &&
	    (database_exec(database,
		 "INSERT INTO "
		 "capture_session(run,session_id,start_us,end_us,closed) "
		 "SELECT "
		 "r.run,r.session_id,COALESCE(MIN(h.minute),0)*60000000,("
		 "COALESCE(MAX(h.minute),-1)+1)*60000000,1 "
		 "FROM capture_run r LEFT JOIN source_history h USING(run) "
		 "WHERE NOT EXISTS(SELECT 1 FROM capture_session c WHERE "
		 "c.session_id=r.session_id) GROUP BY r.run;") == -1 ||
		database_exec(database, "DROP TABLE capture_run;") == -1))
		return -1;
	if (database_exec(database,
		"INSERT INTO "
		"capture_session(session_id,start_us,end_us,closed,lost_jobs,"
		"lost_packets,write_failures) "
		"SELECT "
		"session_id,start_us,end_us,closed,lost_jobs,lost_packets,"
		"write_failures FROM old_session s "
		"WHERE session_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM "
		"capture_session c WHERE c.session_id=s.session_id) "
		"ORDER BY start_us,session_id;") == -1)
		return -1;
	return 0;
}

/* The minutes, by run, their old format tags folded into errors. */
static int
database_upgrade_minutes(struct database *database)
{
	char sql[2048];
	int format, coverage;

	if (database_column_exists(database, "old_minute", "source_format",
		&format) == -1 ||
	    database_column_exists(database, "old_minute", "source_coverage",
		&coverage) == -1)
		return -1;
	(void)snprintf(sql, sizeof(sql),
	    "INSERT INTO capture_minute SELECT "
	    "m.minute,c.run,m.start_us,m.end_us,m.duration_us,m.closed,"
	    "m.complete,"
	    "m.errors|CASE WHEN m.metric_format=1 AND "
	    "m.interval_format=1 AND o.session_format=1 AND "
	    "o.metric_format=1 AND o.interval_format=1 THEN 0 ELSE "
	    "%llu END,"
	    "m.seen,m.rejected,m.ignored,m.pre_truncated,m.accounted,m."
	    "requests,m.data,m.control,m.private,"
	    "m.invalid,m.truncated,m.interval_count,m.interval_sum,%s,%"
	    "s "
	    "FROM old_minute m JOIN old_session o USING(session_id) "
	    "JOIN capture_session c USING(session_id);"
	    "DROP TABLE old_minute;",
	    HISTORY_ERROR_INCOMPATIBLE, format ? "m.source_format" : "0",
	    coverage ? "m.source_coverage" : "0");
	return database_exec(database, sql);
}

static int
database_upgrade_runs(struct database *database)
{
	int runs, minutes, dimensions, intervals, found;
	log_info("upgrading database to schema 4 (one run table)");
	if (database_table_exists(database, "capture_run", &runs) == -1 ||
	    database_rename_if_exists(database, "capture_session",
		"old_session", &found) == -1 ||
	    database_rename_if_exists(database, "capture_minute", "old_minute",
		&minutes) == -1 ||
	    database_rename_if_exists(database, "capture_dimension",
		"old_dimension", &dimensions) == -1 ||
	    database_rename_if_exists(database, "capture_interval",
		"old_interval", &intervals) == -1 ||
	    database_exec(database, history_schema_sql) == -1 ||
	    database_upgrade_sessions(database, runs) == -1 ||
	    (minutes && database_upgrade_minutes(database) == -1))
		return -1;
	if (dimensions &&
	    database_exec(database,
		"INSERT INTO capture_dimension SELECT "
		"minute,run," HISTORY_DIMENSION_COLUMNS
		" FROM old_dimension JOIN capture_session "
		"USING(session_id);DROP TABLE old_dimension;") == -1)
		return -1;
	/*
	 * No report reads interval bins of another format; they are not kept.
	 */
	if (intervals &&
	    database_exec(database,
		"INSERT INTO capture_interval SELECT minute,run,bin,count FROM "
		"old_interval "
		"JOIN capture_session USING(session_id) WHERE "
		"interval_format=1;DROP TABLE old_interval;") == -1)
		return -1;
	return found ? database_exec(database, "DROP TABLE old_session;") : 0;
}

/*
 * The writer's connection: opened, waiting up to 5 seconds on a lock, and
 * defensive. -1 on a failure, the caller closing what was opened.
 */
static int
database_connect(struct database *database)
{
	int rc = sqlite3_open(database->path, &database->handle);

	db_sql_context_init(&database->status, database->handle, database->path,
	    0);
	if (rc != SQLITE_OK) {
		log_warnx("sqlite open %s: %s", database->path,
		    database->handle ? sqlite3_errmsg(database->handle) :
				       "allocation failed");
		database_error(database, rc);
		return -1;
	}
	rc = sqlite3_busy_timeout(database->handle, 5000);
	if (rc != SQLITE_OK) {
		log_warnx("sqlite busy timeout: %s",
		    sqlite3_errmsg(database->handle));
		database_error(database, rc);
		return -1;
	}
	/* No writable_schema and the like, even from a crafted file. */
	if (sqlite3_db_config(database->handle, SQLITE_DBCONFIG_DEFENSIVE, 1,
		NULL) != SQLITE_OK) {
		database_error(database, SQLITE_ERROR);
		return -1;
	}
	return 0;
}

/* The per-minute country table and minute totals, the first schema's. */
static int
database_base_tables(struct database *database)
{
	if (database_exec(database,
		"CREATE TABLE IF NOT EXISTS traffic ("
		"minute INTEGER NOT NULL,"
		"country TEXT NOT NULL,"
		"family INTEGER NOT NULL,"
		"packets INTEGER NOT NULL,"
		"PRIMARY KEY(minute,country,family));") == -1 ||
	    database_exec(database,
		"CREATE INDEX IF NOT EXISTS traffic_minute "
		"ON traffic(minute);") == -1)
		return -1;
	return database_exec(database,
	    "CREATE TABLE IF NOT EXISTS minute_stats ("
	    "minute INTEGER PRIMARY KEY,packets INTEGER NOT NULL);");
}

int
database_open(struct database *database)
{
	int schema, legacy, sessions, current = 1, move = 0;
	if (database == NULL || database->handle != NULL ||
	    database->path == NULL)
		return -1;
	database->readonly = 0;
	if (database_mkdir_parent(database->path) == -1) {
		log_warn("mkdir");
		return database_error(database, SQLITE_CANTOPEN);
	}
	if (database_connect(database) == -1 ||
	    database_schema_version(database, &schema) == -1 ||
	    database_exec(database, "BEGIN IMMEDIATE;") == -1 ||
	    database_schema_version(database, &schema) == -1 ||
	    database_base_tables(database) == -1)
		goto fail;
	/* Per-run tables without a run column predate schema 4. */
	if (database_table_exists(database, "source_minute", &legacy) == -1 ||
	    (legacy && database_source_interval_schema(database) == -1) ||
	    database_table_exists(database, "capture_session", &sessions) ==
		-1 ||
	    (sessions &&
		database_column_exists(database, "capture_session", "run",
		    &current) == -1) ||
	    database_exec(database, history_source_schema_sql) == -1)
		goto fail;
	if (!current && database_upgrade_runs(database) == -1) {
		log_warnx("database upgrade to schema 4 failed; the database "
			  "is unchanged");
		goto fail;
	}
	/*
	 * Schema 2 address rows may remain in capture_source; they move below
	 * and readers see them in the meantime.
	 */
	if (database_exec(database, history_schema_sql) == -1 ||
	    database_exec(database, history_view_sql) == -1 ||
	    database_drop_empty_legacy(database) == -1 ||
	    database_table_exists(database, "capture_source", &move) == -1 ||
	    database_exec(database,
		"INSERT INTO schema_version(id,version) VALUES(1,5) ON "
		"CONFLICT(id) DO UPDATE SET version=5;") == -1 ||
	    database_exec(database, "COMMIT;") == -1)
		goto fail;
	if (database_exec(database, "PRAGMA journal_mode=WAL;") == -1 ||
	    database_exec(database, "PRAGMA synchronous=NORMAL;") == -1 ||
	    database_exec(database, "PRAGMA cache_size=-32768;") == -1)
		goto fail;
	/*
	 * A stopped move is resumable and the writer already uses
	 * source_history.
	 */
	if (move && database_upgrade_sources(database) == -1) {
		database_rollback_if_active(database);
		log_warnx("database upgrade stopped; it resumes at the next "
			  "start");
	}
	return 0;
fail:
	(void)database_close(database);
	return -1;
}

/*
 * A reader takes the file as untrusted: defensive mode, no functions with
 * side effects in its views or triggers, and every page's cells checked.
 */
int
database_reader_defensive(sqlite3 *db)
{
	if (sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 1, NULL) !=
		SQLITE_OK ||
	    sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, NULL) !=
		SQLITE_OK ||
	    sqlite3_exec(db, "PRAGMA cell_size_check=ON;", NULL, NULL,
		NULL) != SQLITE_OK)
		return -1;
	return 0;
}

int
database_open_readonly(struct database *database)
{
	int schema, rc;
	if (database == NULL || database->handle != NULL ||
	    database->path == NULL)
		return -1;
	database->readonly = 1;
	rc = sqlite3_open_v2(database->path, &database->handle,
	    SQLITE_OPEN_READONLY, NULL);
	db_sql_context_init(&database->status, database->handle, database->path,
	    1);
	if (rc != SQLITE_OK) {
		log_warnx("read-only SQLite open: %s",
		    database->handle ? sqlite3_errmsg(database->handle) :
				       "allocation failed");
		database_error(database, rc);
		goto fail;
	}
	/*
	 * TEMP tables are in memory; never migrate, change WAL, or create a DB.
	 */
	rc = sqlite3_busy_timeout(database->handle, 5000);
	if (rc != SQLITE_OK) {
		database_error(database, rc);
		goto fail;
	}
	if (database_reader_defensive(database->handle) == -1) {
		database_error(database, SQLITE_ERROR);
		goto fail;
	}
	if (database_exec(database, "PRAGMA temp_store=MEMORY;") == -1 ||
	    database_exec(database, "BEGIN;") == -1)
		goto fail;
	if (database_schema_version(database, &schema) == -1) {
		/*
		 * Reports must say why they cannot read; WAL readers commonly
		 * fail because the -shm file cannot be created beside the
		 * database.
		 */
		rc = sqlite3_errcode(database->handle);
		log_warnx("cannot read database %s: %s", database->path,
		    sqlite3_errmsg(database->handle));
		if (rc == SQLITE_CANTOPEN || rc == SQLITE_READONLY)
			log_warnx("reading a WAL database needs its -wal and "
				  "-shm files, "
				  "or write access to its directory to create "
				  "them");
		goto fail;
	}
	return 0;
fail:
	(void)database_close(database);
	return -1;
}

int
database_close(struct database *database)
{
	int rc;
	if (database == NULL || database->handle == NULL)
		return 0;
	rc = sqlite3_close(database->handle);
	if (rc != SQLITE_OK)
		return database_error(database, rc);
	database->handle = NULL;
	database->status.database = NULL;
	database->status.transaction_active = 0;
	return 0;
}
