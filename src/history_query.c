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
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "history_query.h"

static void
history_query_set_error(struct history_query *query, const char *message)
{
	if (query == NULL)
		return;
	if (message == NULL)
		message = "history query failed";
	(void)snprintf(query->error, sizeof(query->error), "%s", message);
}

static int
history_query_exec(struct history_query *query, const char *sql)
{
	char *error = NULL;
	int rc;
	if (query == NULL || query->database == NULL)
		return -1;
	rc = sqlite3_exec(query->database, sql, NULL, NULL, &error);
	if (rc != SQLITE_OK) {
		history_query_set_error(query,
		    error != NULL ? error : sqlite3_errmsg(query->database));
		sqlite3_free(error);
		return -1;
	}
	return 0;
}

static int
history_query_bind_window(sqlite3_stmt *statement, uint64_t start, uint64_t end)
{
	return sqlite3_bind_int64(statement, 1, (sqlite3_int64)start) ==
		    SQLITE_OK &&
		sqlite3_bind_int64(statement, 2, (sqlite3_int64)end) ==
		    SQLITE_OK ?
	    0 :
	    -1;
}

/*
 * The first column of a query's one row, with [start, end) bound as its
 * first two parameters: 0, or -1 when it fails or returns no row.
 */
static int
history_query_count(struct history_query *query, const char *sql,
    uint64_t start, uint64_t end, uint64_t *count)
{
	sqlite3_stmt *statement = NULL;
	int rc;

	if (sqlite3_prepare_v2(query->database, sql, -1, &statement, NULL) !=
	    SQLITE_OK)
		return -1;
	if (history_query_bind_window(statement, start, end) == -1) {
		sqlite3_finalize(statement);
		return -1;
	}
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW)
		*count = (uint64_t)sqlite3_column_int64(statement, 0);
	sqlite3_finalize(statement);
	return rc == SQLITE_ROW ? 0 : -1;
}

/* The first and last minutes in minute_stats, left as they are if none. */
static int
minute_stats_range(struct history_query *query, uint64_t *oldest,
    uint64_t *newest)
{
	sqlite3_stmt *statement = NULL;
	int rc;

	if (sqlite3_prepare_v2(query->database,
		"SELECT MIN(minute),MAX(minute) FROM minute_stats", -1,
		&statement, NULL) != SQLITE_OK)
		return -1;
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW) {
		if (sqlite3_column_type(statement, 0) != SQLITE_NULL)
			*oldest = (uint64_t)sqlite3_column_int64(statement, 0);
		if (sqlite3_column_type(statement, 1) != SQLITE_NULL)
			*newest = (uint64_t)sqlite3_column_int64(statement, 1);
	}
	sqlite3_finalize(statement);
	return rc == SQLITE_ROW || rc == SQLITE_DONE ? 0 : -1;
}

/*
 * The rows a report covers: the window in minutes, and the country, AS and
 * address family it is filtered by ("", -1 and 0 for none).
 */
struct row_filter {
	uint64_t start, end;
	const char *country;
	int asn, family;
};

/* The window, then each filter in use, bound in that order. */
static void
filter_bind(sqlite3_stmt *statement, const struct row_filter *f)
{
	int bind = 1;

	sqlite3_bind_int64(statement, bind++, (sqlite3_int64)f->start);
	sqlite3_bind_int64(statement, bind++, (sqlite3_int64)f->end);
	if (f->country[0])
		sqlite3_bind_text(statement, bind++, f->country, -1,
		    SQLITE_STATIC);
	if (f->asn >= 0)
		sqlite3_bind_int(statement, bind++, f->asn);
	if (f->family)
		sqlite3_bind_int(statement, bind++, f->family);
}

static int
history_query_schema_version(struct history_query *query, int *version)
{
	sqlite3_stmt *statement = NULL;
	int rc;
	*version = 0;
	rc = sqlite3_prepare_v2(query->database,
	    "SELECT name FROM sqlite_master WHERE type='table' AND "
	    "name='schema_version'",
	    -1, &statement, NULL);
	if (rc != SQLITE_OK)
		return -1;
	rc = sqlite3_step(statement);
	sqlite3_finalize(statement);
	if (rc == SQLITE_DONE)
		return 0;
	if (rc != SQLITE_ROW)
		return -1;
	if (sqlite3_prepare_v2(query->database,
		"SELECT id,version FROM schema_version", -1, &statement,
		NULL) != SQLITE_OK)
		return -1;
	rc = sqlite3_step(statement);
	if (rc != SQLITE_ROW ||
	    sqlite3_column_type(statement, 0) != SQLITE_INTEGER ||
	    sqlite3_column_int64(statement, 0) != 1 ||
	    sqlite3_column_type(statement, 1) != SQLITE_INTEGER) {
		sqlite3_finalize(statement);
		return -1;
	}
	*version = sqlite3_column_int(statement, 1);
	rc = sqlite3_step(statement);
	sqlite3_finalize(statement);
	return rc == SQLITE_DONE && *version >= 1 &&
		*version <= HISTORY_SCHEMA_VERSION ?
	    0 :
	    -1;
}

static int
history_query_table_exists(struct history_query *query, const char *name,
    int *found)
{
	sqlite3_stmt *statement = NULL;
	int rc;
	*found = 0;
	if (sqlite3_prepare_v2(query->database,
		"SELECT 1 FROM main.sqlite_master WHERE type='table' AND "
		"name=?",
		-1, &statement, NULL) != SQLITE_OK)
		return -1;
	rc = sqlite3_bind_text(statement, 1, name, -1, SQLITE_STATIC);
	if (rc == SQLITE_OK)
		rc = sqlite3_step(statement);
	sqlite3_finalize(statement);
	if (rc == SQLITE_ROW)
		*found = 1;
	return rc == SQLITE_ROW || rc == SQLITE_DONE ? 0 : -1;
}

static int
history_query_column_exists(struct history_query *query, const char *table,
    const char *column, int *found)
{
	char sql[128];
	sqlite3_stmt *statement = NULL;
	int rc;
	*found = 0;
	(void)snprintf(sql, sizeof(sql), "PRAGMA main.table_info(%s)", table);
	if (sqlite3_prepare_v2(query->database, sql, -1, &statement, NULL) !=
	    SQLITE_OK)
		return -1;
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW) {
		const unsigned char *name = sqlite3_column_text(statement, 1);
		if (name != NULL && strcmp((const char *)name, column) == 0)
			*found = 1;
	}
	sqlite3_finalize(statement);
	return rc == SQLITE_DONE ? 0 : -1;
}

/*
 * Readers use only run_rows, minute_rows, dimension_rows and source_rows,
 * keyed by an opaque run. Schema 4 defines them. An older file, which only
 * capture upgrades, gets TEMP views of the same shape with the session id as
 * the run; minutes whose old format tags were not all 1 carry
 * HISTORY_ERROR_INCOMPATIBLE, as the upgrade would set. Address rows still
 * waiting in capture_source (a schema-2 move in progress) join source_rows.
 */
/*
 * An address row seen within the window [?1, ?2) (minutes): it overlaps the
 * window and its first and last packets fall in it. Exact for hourly rows
 * as well as per-minute ones. The first bound uses the time index: no row
 * starts more than an hour before what it overlaps.
 */
#define HISTORY_ROW_IN_WINDOW                                         \
	"c.minute>=?1-59 AND c.minute<?2 AND c.minute+c.span>?1 AND " \
	"c.last_seen>=?1*60.0 AND c.first_seen<?2*60.0"

/*
 * Schema 4 and later: a view over source_rows, with the capture_source
 * rows a schema-3 file kept, when needed.
 */
static int
views_current(struct history_query *query, int schema, int old_rows)
{
	char sql[4096];

	/*
	 * span is the minutes a row covers: 60 for schema-5 hourly
	 * rows, 1 for older per-minute ones.
	 */
	(void)snprintf(sql, sizeof(sql),
	    "DROP VIEW IF EXISTS temp.source_rows;"
	    "CREATE TEMP VIEW source_rows AS SELECT "
	    "run," HISTORY_SOURCE_COLUMNS ",%s FROM main.source_rows%s",
	    schema >= 5 ? "span" : "1 AS span",
	    old_rows ? " UNION ALL SELECT run," HISTORY_SOURCE_COLUMNS
		       ",1 AS span FROM main.capture_source JOIN "
		       "main.capture_session USING(session_id)" :
		       "");
	if ((old_rows || schema < 5) && history_query_exec(query, sql) == -1)
		return -1;
	query->views_ready = 1;
	return 0;
}

/* Before schema 4: the run, minute, dimension and address views. */
static int
views_legacy(struct history_query *query, int old_rows)
{
	char sql[4096];
	int sessions, minutes, new_rows, runs, format, coverage;
	size_t used = 0;

	if (history_query_table_exists(query, "capture_session", &sessions) ==
		-1 ||
	    history_query_table_exists(query, "capture_minute", &minutes) ==
		-1 ||
	    history_query_table_exists(query, "source_history", &new_rows) ==
		-1 ||
	    history_query_table_exists(query, "capture_run", &runs) == -1)
		return -1;
	if (!sessions || !minutes) {
		history_query_set_error(query,
		    sessions ? "no such table: capture_minute" :
			       "no such table: capture_session");
		return -1;
	}
	if (history_query_column_exists(query, "capture_minute",
		"source_format", &format) == -1 ||
	    history_query_column_exists(query, "capture_minute",
		"source_coverage", &coverage) == -1)
		return -1;
	used = (size_t)snprintf(sql, sizeof(sql),
	    "DROP VIEW IF EXISTS temp.run_rows;DROP VIEW IF EXISTS "
	    "temp.minute_rows;"
	    "DROP VIEW IF EXISTS temp.dimension_rows;DROP VIEW IF EXISTS "
	    "temp.source_rows;"
	    "CREATE TEMP VIEW run_rows AS SELECT session_id AS "
	    "run," HISTORY_RUN_COLUMNS " FROM main.capture_session;"
	    "CREATE TEMP VIEW minute_rows AS SELECT m.minute,m.session_id AS "
	    "run,m.start_us,m.end_us,m.duration_us,"
	    "m.closed,m.complete,m.errors|CASE WHEN m.metric_format=1 AND "
	    "m.interval_format=1 AND s.session_format=1 AND "
	    "s.metric_format=1 AND s.interval_format=1 THEN 0 ELSE %llu END AS "
	    "errors,m.seen,m.rejected,m.ignored,"
	    "m.pre_truncated,m.accounted,m.requests,m.data,m.control,m.private,"
	    "m.invalid,m.truncated,m.interval_count,"
	    "m.interval_sum,%s AS source_format,%s AS source_coverage "
	    "FROM main.capture_minute m JOIN main.capture_session s "
	    "USING(session_id);"
	    "CREATE TEMP VIEW dimension_rows AS SELECT minute,session_id AS "
	    "run," HISTORY_DIMENSION_COLUMNS " FROM main.capture_dimension;",
	    HISTORY_ERROR_INCOMPATIBLE, format ? "m.source_format" : "0",
	    coverage ? "m.source_coverage" : "0");
	if (old_rows || (new_rows && runs)) {
		used += (size_t)snprintf(sql + used, sizeof(sql) - used,
		    "CREATE TEMP VIEW source_rows AS %s%s%s",
		    old_rows ?
			"SELECT session_id AS run," HISTORY_SOURCE_COLUMNS
			",1 AS span FROM main.capture_source" :
			"",
		    old_rows && new_rows && runs ? " UNION ALL " : "",
		    new_rows && runs ?
			"SELECT r.session_id AS run," HISTORY_SOURCE_COLUMNS
			",1 AS span FROM main.source_rows JOIN "
			"main.capture_run "
			"r USING(run)" :
			"");
	}
	if (used >= sizeof(sql) || history_query_exec(query, sql) == -1)
		return -1;
	query->views_ready = 1;
	return 0;
}

/*
 * interval_rows: the accepted poll intervals of each run and minute by bin,
 * for every schema. Schema 2 and 3 keep a format tag and the session id;
 * bins of another format are left out, as the schema-4 upgrade does. A
 * file without the table has none.
 */
static int
views_interval(struct history_query *query, int schema)
{
	int found;

	if (history_query_table_exists(query, "capture_interval", &found) ==
	    -1)
		return -1;
	return history_query_exec(query,
	    !found ? "DROP VIEW IF EXISTS temp.interval_rows;"
		     "CREATE TEMP VIEW interval_rows AS SELECT 0 AS minute,"
		     "0 AS run,0 AS bin,0 AS count WHERE 0" :
	    schema >= 4 ?
		     "DROP VIEW IF EXISTS temp.interval_rows;"
		     "CREATE TEMP VIEW interval_rows AS SELECT minute,run,bin,"
		     "count FROM main.capture_interval" :
		     "DROP VIEW IF EXISTS temp.interval_rows;"
		     "CREATE TEMP VIEW interval_rows AS SELECT minute,"
		     "session_id AS run,bin,count FROM main.capture_interval "
		     "WHERE interval_format=1");
}

static int
history_query_views(struct history_query *query)
{
	int schema, old_rows;

	if (query->views_ready)
		return 0;
	if (history_query_schema_version(query, &schema) == -1 ||
	    history_query_table_exists(query, "capture_source", &old_rows) ==
		-1 ||
	    views_interval(query, schema) == -1)
		return -1;
	if (schema >= 4)
		return views_current(query, schema, old_rows);
	return views_legacy(query, old_rows);
}

int
history_query_open(struct history_query *query, const char *path)
{
	char saved_error[sizeof(query->error)];
	memset(query, 0, sizeof(*query));
	/* A failed open still gives a handle, which closing frees. */
	query->owned = 1;
	if (sqlite3_open_v2(path, &query->database, SQLITE_OPEN_READONLY,
		NULL) != SQLITE_OK) {
		history_query_set_error(query,
		    query->database != NULL ? sqlite3_errmsg(query->database) :
					      "database open failed");
		(void)snprintf(saved_error, sizeof(saved_error), "%s",
		    query->error);
		history_query_close(query);
		(void)snprintf(query->error, sizeof(query->error), "%s",
		    saved_error);
		return -1;
	}
	query->readonly = 1;
	/* The file is untrusted: see database_reader_defensive(). */
	if (sqlite3_db_config(query->database, SQLITE_DBCONFIG_DEFENSIVE, 1,
		NULL) != SQLITE_OK ||
	    sqlite3_db_config(query->database, SQLITE_DBCONFIG_TRUSTED_SCHEMA,
		0, NULL) != SQLITE_OK ||
	    history_query_exec(query, "PRAGMA cell_size_check=ON") == -1 ||
	    sqlite3_busy_timeout(query->database, 5000) != SQLITE_OK ||
	    history_query_exec(query, "PRAGMA temp_store=MEMORY") == -1 ||
	    history_query_exec(query, "BEGIN") == -1) {
		(void)snprintf(saved_error, sizeof(saved_error), "%s",
		    query->error);
		history_query_close(query);
		(void)snprintf(query->error, sizeof(query->error), "%s",
		    saved_error);
		return -1;
	}
	query->transaction_active = 1;
	return 0;
}

void
history_query_attach(struct history_query *query, sqlite3 *database)
{
	memset(query, 0, sizeof(*query));
	query->database = database;
	query->readonly = 1;
	if (database != NULL) {
		(void)sqlite3_busy_timeout(database, 5000);
		(void)sqlite3_exec(database, "PRAGMA temp_store=MEMORY", NULL,
		    NULL, NULL);
	}
	if (database != NULL && sqlite3_get_autocommit(database) &&
	    sqlite3_exec(database, "BEGIN", NULL, NULL, NULL) == SQLITE_OK)
		query->transaction_active = 1;
}

void
history_query_close(struct history_query *query)
{
	if (query == NULL)
		return;
	if (query->database != NULL)
		(void)sqlite3_exec(query->database,
		    "DROP VIEW IF EXISTS temp.source_rows;DROP VIEW IF EXISTS "
		    "temp.run_rows;DROP VIEW IF EXISTS temp.minute_rows;"
		    "DROP VIEW IF EXISTS temp.dimension_rows;"
		    "DROP VIEW IF EXISTS temp.interval_rows",
		    NULL, NULL, NULL);
	if (query->database != NULL && query->transaction_active)
		(void)sqlite3_exec(query->database, "ROLLBACK", NULL, NULL,
		    NULL);
	if (query->database != NULL && query->owned)
		sqlite3_close(query->database);
	memset(query, 0, sizeof(*query));
}

const char *
history_query_error(const struct history_query *query)
{
	if (query == NULL)
		return "database is closed";
	if (query->error[0] != '\0')
		return query->error;
	return query->database != NULL ? sqlite3_errmsg(query->database) :
					 "database is closed";
}

sqlite3 *
history_query_database(struct history_query *query)
{
	return query == NULL ? NULL : query->database;
}

int
history_query_status(struct history_query *query,
    struct history_status_result *result)
{
	sqlite3_stmt *statement = NULL;
	if (query == NULL || query->database == NULL || result == NULL)
		return -1;
	memset(result, 0, sizeof(*result));
	if (sqlite3_prepare_v2(query->database,
		"SELECT "
		"COUNT(*),COALESCE(MIN(minute),0),COALESCE(MAX(minute),0) FROM "
		"traffic",
		-1, &statement, NULL) != SQLITE_OK)
		return -1;
	if (sqlite3_step(statement) == SQLITE_ROW) {
		result->traffic_rows =
		    (uint64_t)sqlite3_column_int64(statement, 0);
		result->oldest_minute =
		    (uint64_t)sqlite3_column_int64(statement, 1);
		result->newest_minute =
		    (uint64_t)sqlite3_column_int64(statement, 2);
	}
	if (sqlite3_finalize(statement) != SQLITE_OK)
		return -1;
	if (history_query_views(query) == -1 ||
	    sqlite3_prepare_v2(query->database, "SELECT COUNT(*) FROM run_rows",
		-1, &statement, NULL) != SQLITE_OK)
		return -1;
	if (sqlite3_step(statement) == SQLITE_ROW)
		result->session_count =
		    (uint64_t)sqlite3_column_int64(statement, 0);
	if (sqlite3_finalize(statement) != SQLITE_OK)
		return -1;
	if (sqlite3_prepare_v2(query->database,
		"SELECT COUNT(*) FROM source_rows", -1, &statement,
		NULL) != SQLITE_OK)
		return -1;
	if (sqlite3_step(statement) == SQLITE_ROW)
		result->source_count =
		    (uint64_t)sqlite3_column_int64(statement, 0);
	if (sqlite3_finalize(statement) != SQLITE_OK)
		return -1;
	if (history_query_schema_version(query, &result->schema_version) == -1)
		return -1;
	return 0;
}

int
history_query_rows(struct history_query *query, int hours, struct row *rows,
    size_t capacity, size_t *count, uint64_t *total)
{
	size_t i;
	sqlite3_stmt *statement = NULL;
	uint64_t newest = 0, cutoff, end;
	int rc;
	if (query == NULL || query->database == NULL || rows == NULL ||
	    count == NULL || total == NULL || hours <= 0 || capacity == 0)
		return -1;
	*count = 0;
	*total = 0;
	if (sqlite3_prepare_v2(query->database,
		"SELECT MAX(minute) FROM minute_stats", -1, &statement,
		NULL) != SQLITE_OK)
		return -1;
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW &&
	    sqlite3_column_type(statement, 0) != SQLITE_NULL)
		newest = (uint64_t)sqlite3_column_int64(statement, 0);
	sqlite3_finalize(statement);
	if (rc != SQLITE_ROW && rc != SQLITE_DONE)
		return -1;
	if (newest == 0)
		return 0;
	end = newest + 1;
	cutoff =
	    newest > (uint64_t)hours * 60 ? newest - (uint64_t)hours * 60 : 0;
	if (sqlite3_prepare_v2(query->database,
		"SELECT country,SUM(packets) FROM traffic WHERE minute>=? AND "
		"minute<? GROUP BY country",
		-1, &statement, NULL) != SQLITE_OK)
		return -1;
	if (history_query_bind_window(statement, cutoff, end) == -1) {
		sqlite3_finalize(statement);
		return -1;
	}
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW) {
		uint64_t packets = (uint64_t)sqlite3_column_int64(statement, 1);
		if (*count < capacity) {
			const unsigned char *country =
			    sqlite3_column_text(statement, 0);
			(void)snprintf(rows[*count].country,
			    sizeof(rows[*count].country), "%s",
			    country != NULL ? (const char *)country : "??");
			rows[*count].count = packets;
			(*count)++;
		}
		if (*total > UINT64_MAX - packets) {
			sqlite3_finalize(statement);
			return -1;
		}
		*total += packets;
	}
	sqlite3_finalize(statement);
	if (rc != SQLITE_DONE)
		return -1;
	for (i = 0; i < *count; i++)
		rows[i].pct = *total ?
		    100.0 * (double)rows[i].count / (double)*total :
		    0.0;
	return 0;
}

int
history_query_latest_minute(struct history_query *query, uint64_t *minute)
{
	sqlite3_stmt *statement = NULL;
	int rc;
	if (query == NULL || query->database == NULL || minute == NULL)
		return -1;
	*minute = 0;
	if (history_query_views(query) == -1 ||
	    sqlite3_prepare_v2(query->database,
		"SELECT MAX(minute) FROM minute_rows", -1, &statement,
		NULL) != SQLITE_OK)
		return -1;
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW &&
	    sqlite3_column_type(statement, 0) != SQLITE_NULL)
		*minute = (uint64_t)sqlite3_column_int64(statement, 0);
	sqlite3_finalize(statement);
	return rc == SQLITE_ROW ? 0 : -1;
}

/*
 * A minute row capture watched whole: closed, and from its first second to
 * its last. Of the rows of minute_rows m.
 */
#define HISTORY_MINUTE_WHOLE                                         \
	"(m.closed=1 AND m.start_us=m.minute*60000000 AND "          \
	"m.end_us=(m.minute+1)*60000000 AND m.duration_us=60000000)"

/* Whether the file has minute rows: 1 with the views ready, 0, or -1. */
static int
minute_rows_ready(struct history_query *query)
{
	int schema, sessions, minutes;

	if (history_query_schema_version(query, &schema) == -1)
		return -1;
	if (schema < 4) {
		if (history_query_table_exists(query, "capture_session",
			&sessions) == -1 ||
		    history_query_table_exists(query, "capture_minute",
			&minutes) == -1)
			return -1;
		if (!sessions || !minutes)
			return 0;
	}
	return history_query_views(query) == -1 ? -1 : 1;
}

int
history_query_minute_unfinished(struct history_query *query, uint64_t minute)
{
	sqlite3_stmt *statement = NULL;
	int rc, ready, unfinished = 0;

	if (query == NULL || query->database == NULL)
		return -1;
	if ((ready = minute_rows_ready(query)) != 1)
		return ready;
	if (sqlite3_prepare_v2(query->database,
		"SELECT COUNT(*)>1 OR MIN(" HISTORY_MINUTE_WHOLE ")=0 FROM "
		"minute_rows m WHERE m.minute=?1",
		-1, &statement, NULL) != SQLITE_OK) {
		history_query_set_error(query, sqlite3_errmsg(query->database));
		return -1;
	}
	sqlite3_bind_int64(statement, 1, (sqlite3_int64)minute);
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW)
		unfinished = sqlite3_column_int(statement, 0) != 0;
	sqlite3_finalize(statement);
	return rc == SQLITE_ROW ? unfinished : -1;
}

/*
 * Minutes of [start, end) that have a minute row capture did not watch
 * whole, or more than one row: 0 without minute rows.
 */
static int
partial_minutes(struct history_query *query, uint64_t start, uint64_t end,
    uint64_t *count)
{
	int ready;

	*count = 0;
	if ((ready = minute_rows_ready(query)) != 1)
		return ready;
	return history_query_count(query,
	    "SELECT COUNT(*) FROM (SELECT m.minute FROM minute_rows m WHERE "
	    "m.minute>=?1 AND m.minute<?2 GROUP BY m.minute HAVING COUNT(*)>1 "
	    "OR MIN(" HISTORY_MINUTE_WHOLE ")=0)",
	    start, end, count);
}

/* The busiest minute of the window and its packets. */
static int
rate_peak(struct history_query *query, struct history_rate_result *result)
{
	sqlite3_stmt *statement = NULL;
	int rc;

	if (sqlite3_prepare_v2(query->database,
		"SELECT minute,SUM(packets) FROM traffic WHERE minute>=? AND "
		"minute<? GROUP BY minute ORDER BY SUM(packets) DESC LIMIT 1",
		-1, &statement, NULL) != SQLITE_OK)
		return -1;
	if (history_query_bind_window(statement, result->start, result->end) ==
	    -1) {
		sqlite3_finalize(statement);
		return -1;
	}
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW) {
		result->peak_minute =
		    (uint64_t)sqlite3_column_int64(statement, 0);
		result->peak_packets =
		    (uint64_t)sqlite3_column_int64(statement, 1);
	}
	sqlite3_finalize(statement);
	return rc == SQLITE_ROW || rc == SQLITE_DONE ? 0 : -1;
}

/*
 * Minutes, packets and partial minutes in the last 1, 5, 15 and 60 minutes
 * up to END: the window's end, or one minute before it when the newest
 * minute is unfinished.
 */
static int
rate_rolling(struct history_query *query, int hours, uint64_t end,
    struct history_rate_result *result)
{
	static const uint64_t windows[] = {1, 5, 15, 60};
	sqlite3_stmt *statement = NULL;
	size_t i;
	int rc;

	for (i = 0; i < 4; i++) {
		uint64_t window = windows[i],
			 start = end > window ? end - window : 0;
		if (window > (uint64_t)hours * 60)
			continue;
		if (partial_minutes(query, start, end,
			&result->rolling_partial[i]) == -1)
			return -1;
		if (sqlite3_prepare_v2(query->database,
			"SELECT COUNT(DISTINCT minute),COALESCE((SELECT "
			"SUM(packets) FROM traffic WHERE minute>=? AND "
			"minute<?),0) FROM minute_stats WHERE minute>=? AND "
			"minute<?",
			-1, &statement, NULL) != SQLITE_OK)
			return -1;
		sqlite3_bind_int64(statement, 1, (sqlite3_int64)start);
		sqlite3_bind_int64(statement, 2, (sqlite3_int64)end);
		sqlite3_bind_int64(statement, 3, (sqlite3_int64)start);
		sqlite3_bind_int64(statement, 4, (sqlite3_int64)end);
		rc = sqlite3_step(statement);
		if (rc == SQLITE_ROW) {
			result->rolling_minutes[i] =
			    (uint64_t)sqlite3_column_int64(statement, 0);
			result->rolling_packets[i] =
			    (uint64_t)sqlite3_column_int64(statement, 1);
		}
		sqlite3_finalize(statement);
		if (rc != SQLITE_ROW)
			return -1;
	}
	return 0;
}

/*
 * The window of HOURS that ends at END: its minutes, packets, partial
 * minutes and busiest minute.
 */
static int
rate_window(struct history_query *query, int hours, uint64_t end,
    struct history_rate_result *result)
{
	result->end = end;
	result->start =
	    end > (uint64_t)hours * 60 ? end - (uint64_t)hours * 60 : 0;
	result->peak_minute = result->peak_packets = 0;
	if (history_query_count(query,
		"SELECT COUNT(*) FROM minute_stats WHERE minute>=? AND "
		"minute<?",
		result->start, result->end, &result->minutes) == -1 ||
	    history_query_count(query,
		"SELECT COALESCE(SUM(packets),0) FROM traffic WHERE minute>=? "
		"AND minute<?",
		result->start, result->end, &result->total) == -1 ||
	    partial_minutes(query, result->start, result->end,
		&result->partial_minutes) == -1)
		return -1;
	return rate_peak(query, result);
}

int
history_query_rate(struct history_query *query, int hours,
    struct history_rate_result *result)
{
	int unfinished;

	if (query == NULL || query->database == NULL || result == NULL ||
	    hours <= 0)
		return -1;
	memset(result, 0, sizeof(*result));
	if (minute_stats_range(query, &result->oldest, &result->newest) == -1)
		return -1;
	if (result->oldest == 0 || result->newest == 0)
		return 0;
	result->has_data = 1;
	if ((unfinished = history_query_minute_unfinished(query,
		 result->newest)) == -1 ||
	    rate_window(query, hours, result->newest + 1, result) == -1)
		return -1;
	/*
	 * Not whole for want of the minute still being written (or cut short
	 * by a stop): the window before it, if that one is whole. Never
	 * further back, and the totals keep every packet otherwise.
	 */
	if (unfinished && (result->minutes != (uint64_t)hours * 60 ||
	    result->partial_minutes != 0)) {
		struct history_rate_result before = *result;

		if (rate_window(query, hours, result->newest, &before) == -1)
			return -1;
		if (before.minutes == (uint64_t)hours * 60 &&
		    before.partial_minutes == 0) {
			*result = before;
			result->newest_left_out = 1;
		}
	}
	return rate_rolling(query, hours,
	    unfinished ? result->newest : result->newest + 1, result);
}

int
history_query_country(struct history_query *query, const char *country,
    struct history_country_result *result)
{
	size_t i;
	sqlite3_stmt *statement = NULL;
	int rc;
	static const int hours[] = {1, 6, 12, 24, 48, 72};
	if (query == NULL || query->database == NULL || country == NULL ||
	    result == NULL)
		return -1;
	memset(result, 0, sizeof(*result));
	if (sqlite3_prepare_v2(query->database,
		"SELECT MAX(minute) FROM minute_stats", -1, &statement,
		NULL) != SQLITE_OK)
		return -1;
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW &&
	    sqlite3_column_type(statement, 0) != SQLITE_NULL)
		result->end = (uint64_t)sqlite3_column_int64(statement, 0) + 1;
	sqlite3_finalize(statement);
	if (rc != SQLITE_ROW && rc != SQLITE_DONE)
		return -1;
	if (result->end == 0)
		return 0;
	result->has_data = 1;
	for (i = 0; i < 6; i++) {
		uint64_t start = result->end > (uint64_t)hours[i] * 60 ?
		    result->end - (uint64_t)hours[i] * 60 :
		    0;
		if (sqlite3_prepare_v2(query->database,
			"SELECT COALESCE(SUM(packets),0) FROM traffic WHERE "
			"country=? AND minute>=? AND minute<?",
			-1, &statement, NULL) != SQLITE_OK)
			return -1;
		if (sqlite3_bind_text(statement, 1, country, -1,
			SQLITE_STATIC) != SQLITE_OK ||
		    sqlite3_bind_int64(statement, 2, (sqlite3_int64)start) !=
			SQLITE_OK ||
		    sqlite3_bind_int64(statement, 3,
			(sqlite3_int64)result->end) != SQLITE_OK) {
			sqlite3_finalize(statement);
			return -1;
		}
		rc = sqlite3_step(statement);
		if (rc == SQLITE_ROW)
			result->packets[i] =
			    (uint64_t)sqlite3_column_int64(statement, 0);
		sqlite3_finalize(statement);
		if (rc != SQLITE_ROW)
			return -1;
	}
	return 0;
}

/* The first minute of the last HOURS hours before now. */
static uint64_t
countries_start(uint64_t now, int hours)
{
	return now > (uint64_t)hours * 60 ? now - (uint64_t)hours * 60 : 0;
}

/* The countries with traffic in the last 72 hours, up to 256. */
static int
countries_list(struct history_query *query, uint64_t now,
    struct history_countries_result *result)
{
	sqlite3_stmt *statement = NULL;
	int rc;

	if (sqlite3_prepare_v2(query->database,
		"SELECT country FROM traffic WHERE minute>=? AND minute<? "
		"GROUP BY country",
		-1, &statement, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_int64(statement, 1,
	    (sqlite3_int64)(now > 72 * 60 ? now - 72 * 60 : 0));
	sqlite3_bind_int64(statement, 2, (sqlite3_int64)now);
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW &&
	    result->row_count < 256) {
		const unsigned char *country =
		    sqlite3_column_text(statement, 0);
		if (country != NULL)
			(void)snprintf(result->rows[result->row_count++].code,
			    3, "%s", (const char *)country);
	}
	sqlite3_finalize(statement);
	return rc == SQLITE_DONE || rc == SQLITE_ROW ? 0 : -1;
}

/* Each country's packets in each period the data covers in full. */
static int
countries_values(struct history_query *query, uint64_t now,
    const int *periods, struct history_countries_result *result)
{
	sqlite3_stmt *statement = NULL;
	size_t i, j;
	int rc;

	for (i = 0; i < result->row_count; i++) {
		for (j = 0; j < 6; j++) {
			uint64_t start = countries_start(now, periods[j]);
			if (result->coverage[j] < (uint64_t)periods[j] * 60)
				continue;
			if (sqlite3_prepare_v2(query->database,
				"SELECT COALESCE(SUM(packets),0) FROM traffic "
				"WHERE country=? AND minute>=? AND minute<?",
				-1, &statement, NULL) != SQLITE_OK)
				return -1;
			sqlite3_bind_text(statement, 1, result->rows[i].code,
			    -1, SQLITE_STATIC);
			sqlite3_bind_int64(statement, 2, (sqlite3_int64)start);
			sqlite3_bind_int64(statement, 3, (sqlite3_int64)now);
			rc = sqlite3_step(statement);
			if (rc == SQLITE_ROW)
				result->rows[i].values[j] =
				    (uint64_t)sqlite3_column_int64(statement,
					0);
			sqlite3_finalize(statement);
			if (rc != SQLITE_ROW)
				return -1;
		}
	}
	return 0;
}

int
history_query_countries(struct history_query *query,
    struct history_countries_result *result)
{
	static const int periods[] = {1, 6, 12, 24, 48, 72};
	static const char minutes[] =
	    "SELECT COUNT(DISTINCT minute) FROM minute_stats WHERE "
	    "minute>=? AND minute<?";
	uint64_t now;
	size_t j;
	if (query == NULL || query->database == NULL || result == NULL)
		return -1;
	memset(result, 0, sizeof(*result));
	if (minute_stats_range(query, &result->oldest, &result->newest) == -1)
		return -1;
	now = result->newest != 0 ? result->newest + 1 : 0;
	if (now == 0)
		return 0;
	if (history_query_count(query, minutes, countries_start(now, 72), now,
		&result->present_minutes) == -1)
		return -1;
	for (j = 0; j < 6; j++)
		if (history_query_count(query, minutes,
			countries_start(now, periods[j]), now,
			&result->coverage[j]) == -1)
			return -1;
	if (countries_list(query, now, result) == -1 ||
	    countries_values(query, now, periods, result) == -1)
		return -1;
	for (j = 0; j < 6; j++) {
		if (result->coverage[j] < (uint64_t)periods[j] * 60)
			continue;
		if (history_query_count(query,
			"SELECT COALESCE(SUM(packets),0) FROM traffic WHERE "
			"minute>=? AND minute<?",
			countries_start(now, periods[j]), now,
			&result->grand_totals[j]) == -1)
			return -1;
	}
	return 0;
}

/*
 * The window: the last stored minute and the WINDOW minutes before it.
 * 1 with the window set, 0 with no data, -1 on a failure.
 */
static int
historical_window(struct history_query *query, unsigned int window,
    struct historical_result *result)
{
	sqlite3_stmt *statement = NULL;
	int rc;

	if (history_query_views(query) == -1 ||
	    sqlite3_prepare_v2(query->database,
		"SELECT MAX(minute),MAX(end_us) FROM minute_rows", -1,
		&statement, NULL) != SQLITE_OK)
		return -1;
	rc = sqlite3_step(statement);
	if (rc != SQLITE_ROW) {
		sqlite3_finalize(statement);
		return -1;
	}
	if (sqlite3_column_type(statement, 0) == SQLITE_NULL) {
		sqlite3_finalize(statement);
		return 0;
	}
	result->end_minute = (uint64_t)sqlite3_column_int64(statement, 0) + 1;
	result->actual_end_us = (uint64_t)sqlite3_column_int64(statement, 1);
	result->start_minute =
	    result->end_minute > window ? result->end_minute - window : 0;
	sqlite3_finalize(statement);
	return 1;
}

/* Each minute of the window: complete, partial or incompatible. */
static int
historical_minutes(struct history_query *query, unsigned int window,
    struct historical_result *result)
{
	sqlite3_stmt *statement = NULL;
	char sql[2048];
	int rc;

	(void)snprintf(sql, sizeof(sql),
	    "SELECT m.minute,COUNT(*),MIN(CASE WHEN m.complete=1 AND "
	    "m.errors=0 AND m.duration_us=60000000 AND "
	    "m.start_us=m.minute*60000000 AND m.end_us=(m.minute+1)*60000000 "
	    "THEN 1 ELSE 0 END),MIN(m.closed),"
	    "SUM(CASE WHEN m.errors&%d THEN 1 ELSE 0 END),"
	    "SUM(m.duration_us) FROM minute_rows m "
	    "WHERE m.minute>=? AND m.minute<? GROUP BY m.minute",
	    (int)HISTORY_ERROR_INCOMPATIBLE);
	if (sqlite3_prepare_v2(query->database, sql, -1, &statement, NULL) !=
	    SQLITE_OK)
		return -1;
	if (history_query_bind_window(statement, result->start_minute,
		result->end_minute) == -1) {
		sqlite3_finalize(statement);
		return -1;
	}
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW) {
		result->covered_minutes++;
		if (sqlite3_column_int64(statement, 4) != 0)
			result->incompatible_minutes++;
		result->observed_us +=
		    (uint64_t)sqlite3_column_int64(statement, 5);
		if (sqlite3_column_int64(statement, 1) == 1 &&
		    sqlite3_column_int(statement, 2) == 1 &&
		    sqlite3_column_int(statement, 3) == 1 &&
		    sqlite3_column_int64(statement, 4) == 0)
			result->complete_minutes++;
		else
			result->partial_minutes++;
	}
	sqlite3_finalize(statement);
	if (rc != SQLITE_DONE)
		return -1;
	result->missing_minutes = window > result->covered_minutes ?
	    window - result->covered_minutes :
	    0;
	return 0;
}

/* The protocol counts, countries and networks of the filtered window. */
static int
historical_protocol(struct history_query *query, const struct row_filter *f,
    struct historical_result *result)
{
	sqlite3_stmt *statement = NULL;
	char sql[2048];
	int rc;

	(void)snprintf(sql, sizeof(sql),
	    "SELECT "
	    "COALESCE(SUM(d.requests),0),COALESCE(SUM(d.data),0),COALESCE(SUM("
	    "d.control),0),"
	    "COALESCE(SUM(d.private),0),COALESCE(SUM(d.invalid),0),COALESCE("
	    "SUM(d.truncated),0),"
	    "COALESCE(SUM(d.v1),0),COALESCE(SUM(d.v2),0),COALESCE(SUM(d.v3),0),"
	    "COALESCE(SUM(d.v4),0),"
	    "COALESCE(SUM(d.m1),0),COALESCE(SUM(d.m2),0),COALESCE(SUM(d.m3),0),"
	    "COALESCE(SUM(d.m4),0),"
	    "COALESCE(SUM(d.m5),0),COALESCE(SUM(d.m6),0),COALESCE(SUM(d.m7),0),"
	    "COUNT(DISTINCT CASE WHEN d.country!=char(63,63) THEN d.country "
	    "END),COUNT(DISTINCT CASE WHEN d.asn>0 THEN d.asn END) "
	    "FROM dimension_rows d JOIN minute_rows m USING(run,minute) "
	    "WHERE d.minute>=? AND d.minute<? AND (m.errors&%d)=0%s%s%s",
	    (int)HISTORY_ERROR_INCOMPATIBLE,
	    f->country[0] ? " AND d.country=?" : "",
	    f->asn >= 0 ? " AND d.asn=?" : "",
	    f->family ? " AND d.family=?" : "");
	if (sqlite3_prepare_v2(query->database, sql, -1, &statement, NULL) !=
	    SQLITE_OK)
		return -1;
	filter_bind(statement, f);
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW) {
		int i;
		result->protocol.requests =
		    (uint64_t)sqlite3_column_int64(statement, 0);
		for (i = 0; i < 5; i++)
			result->protocol.outcomes[i] =
			    (uint64_t)sqlite3_column_int64(statement, 1 + i);
		for (i = 1; i <= 4; i++)
			result->protocol.versions[i] =
			    (uint64_t)sqlite3_column_int64(statement, 5 + i);
		for (i = 1; i <= 7; i++)
			result->protocol.modes[i] =
			    (uint64_t)sqlite3_column_int64(statement, 9 + i);
		result->countries =
		    (uint64_t)sqlite3_column_int64(statement, 17);
		result->asns = (uint64_t)sqlite3_column_int64(statement, 18);
	}
	sqlite3_finalize(statement);
	return rc == SQLITE_ROW ? 0 : -1;
}

/* Addresses in the filtered window, grouped by GROUP (columns of c). */
static int
historical_count(struct history_query *query, const char *group,
    const struct row_filter *f, uint64_t *count)
{
	sqlite3_stmt *statement = NULL;
	char sql[2048];
	int rc;

	(void)snprintf(sql, sizeof(sql),
	    "SELECT COUNT(*) FROM (SELECT %s FROM "
	    "source_rows c WHERE " HISTORY_ROW_IN_WINDOW "%s%s%s "
	    "GROUP BY %s)",
	    group, f->country[0] ? " AND c.country=?" : "",
	    f->asn >= 0 ? " AND c.asn=?" : "",
	    f->family ? " AND c.family=?" : "", group);
	if (sqlite3_prepare_v2(query->database, sql, -1, &statement, NULL) !=
	    SQLITE_OK)
		return -1;
	filter_bind(statement, f);
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW)
		*count = (uint64_t)sqlite3_column_int64(statement, 0);
	sqlite3_finalize(statement);
	return rc == SQLITE_ROW ? 0 : -1;
}

/* A sum of a damaged file's counts stops at the largest value. */
static uint64_t
add_capped(uint64_t a, uint64_t b)
{
	return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

#define TOP_ADDRESSES 1000

/*
 * The busiest TOP_ADDRESSES so far, as a min-heap: the least of them at the
 * root, replaced by a busier address. Keeps sorting out of SQLite: a day
 * can hold millions of addresses.
 */
static void
top_offer(uint64_t heap[TOP_ADDRESSES], size_t *count, uint64_t value)
{
	size_t i, child;

	if (*count < TOP_ADDRESSES) {
		for (i = (*count)++; i > 0 && heap[(i - 1) / 2] > value;
		    i = (i - 1) / 2)
			heap[i] = heap[(i - 1) / 2];
		heap[i] = value;
		return;
	}
	if (value <= heap[0])
		return;
	for (i = 0; (child = 2 * i + 1) < *count; i = child) {
		if (child + 1 < *count && heap[child + 1] < heap[child])
			child++;
		if (heap[child] >= value)
			break;
		heap[i] = heap[child];
	}
	heap[i] = value;
}

static int
descending(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;

	return x < y ? 1 : x > y ? -1 : 0;
}

/*
 * Addresses in the filtered window, and the data packets of all of them and
 * of the busiest 10, 100 and 1000. One row per address, in no order.
 */
static int
historical_addresses(struct history_query *query, const struct row_filter *f,
    struct historical_result *result)
{
	static const size_t ranks[3] = {10, 100, TOP_ADDRESSES};
	uint64_t heap[TOP_ADDRESSES];
	sqlite3_stmt *statement = NULL;
	char sql[2048];
	sqlite3_int64 packets;
	size_t kept = 0, i;
	uint64_t n = 0;
	int rc, k;

	(void)snprintf(sql, sizeof(sql),
	    "SELECT SUM(c.packets) FROM source_rows c WHERE "
	    HISTORY_ROW_IN_WINDOW "%s%s%s GROUP BY c.family,c.source",
	    f->country[0] ? " AND c.country=?" : "",
	    f->asn >= 0 ? " AND c.asn=?" : "",
	    f->family ? " AND c.family=?" : "");
	if (sqlite3_prepare_v2(query->database, sql, -1, &statement, NULL) !=
	    SQLITE_OK)
		return -1;
	filter_bind(statement, f);
	result->address_packets = 0;
	memset(result->top_packets, 0, sizeof(result->top_packets));
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW) {
		/* A crafted file's negative count adds nothing. */
		packets = sqlite3_column_int64(statement, 0);
		if (packets < 0)
			packets = 0;
		n++;
		result->address_packets =
		    add_capped(result->address_packets, (uint64_t)packets);
		top_offer(heap, &kept, (uint64_t)packets);
	}
	sqlite3_finalize(statement);
	if (rc != SQLITE_DONE)
		return -1;
	qsort(heap, kept, sizeof(heap[0]), descending);
	for (i = 0; i < kept; i++)
		for (k = 0; k < 3; k++)
			if (i < ranks[k])
				result->top_packets[k] =
				    add_capped(result->top_packets[k], heap[i]);
	result->sources = n;
	return 0;
}

/*
 * The window's accepted poll intervals by bin, minutes of an incompatible
 * format left out, as the protocol counts are.
 */
static int
historical_intervals(struct history_query *query,
    struct historical_result *result)
{
	sqlite3_stmt *statement = NULL;
	char sql[512];
	sqlite3_int64 bin, count;
	int rc;

	(void)snprintf(sql, sizeof(sql),
	    "SELECT i.bin,SUM(i.count) FROM interval_rows i JOIN minute_rows m "
	    "USING(run,minute) WHERE i.minute>=? AND i.minute<? AND "
	    "(m.errors&%d)=0 GROUP BY i.bin",
	    (int)HISTORY_ERROR_INCOMPATIBLE);
	if (sqlite3_prepare_v2(query->database, sql, -1, &statement, NULL) !=
	    SQLITE_OK)
		return -1;
	if (history_query_bind_window(statement, result->start_minute,
		result->end_minute) == -1) {
		sqlite3_finalize(statement);
		return -1;
	}
	result->intervals = 0;
	memset(result->interval_hist, 0, sizeof(result->interval_hist));
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW) {
		/* A crafted file's bin or count out of range is skipped. */
		bin = sqlite3_column_int64(statement, 0);
		count = sqlite3_column_int64(statement, 1);
		if (bin < 0 || bin >= HIST_BINS || count <= 0)
			continue;
		result->interval_hist[bin] =
		    add_capped(result->interval_hist[bin], (uint64_t)count);
		result->intervals = add_capped(result->intervals,
		    (uint64_t)count);
	}
	sqlite3_finalize(statement);
	if (rc != SQLITE_DONE)
		return -1;
	result->intervals_available = 1;
	return 0;
}

/*
 * The window's minutes, counts, rate and addresses, once historical_window
 * set its bounds.
 */
static int
historical_fill(struct history_query *query, unsigned int window, int schema,
    const char *country, int asn, int family, struct historical_result *result)
{
	struct row_filter f;

	f = (struct row_filter){.start = result->start_minute,
	    .end = result->end_minute, .country = country, .asn = asn,
	    .family = family};
	if (historical_minutes(query, window, result) == -1 ||
	    historical_protocol(query, &f, result) == -1)
		return -1;
	if (!country[0] && asn < 0 && family == 0 &&
	    historical_intervals(query, result) == -1)
		return -1;
	result->qps_available = result->complete_minutes == window &&
	    result->partial_minutes == 0 && result->missing_minutes == 0;
	if (result->qps_available)
		result->request_qps =
		    (double)result->protocol.requests / (double)(window * 60U);
	if (schema >= 2 && result->qps_available &&
	    history_query_source_coverage(query, result->start_minute,
		result->end_minute) == 1) {
		if (historical_addresses(query, &f, result) == -1)
			return -1;
		result->sources_available = 1;
		if (historical_count(query, "c.run,c.family,c.source", &f,
			&result->associations) == -1)
			return -1;
	}
	return 0;
}

int
history_query_historical(struct history_query *query, unsigned int window,
    const char *country, int asn, int family, struct historical_result *result)
{
	struct historical_result before;
	uint64_t newest;
	int schema, rc, unfinished;

	if (query == NULL || query->database == NULL || result == NULL ||
	    window == 0 || country == NULL)
		return -1;
	memset(result, 0, sizeof(*result));
	result->requested_minutes = result->missing_minutes = window;
	if (history_query_schema_version(query, &schema) == -1)
		return -1;
	if (schema == 0)
		return 0;
	if ((rc = historical_window(query, window, result)) != 1)
		return rc;
	before = *result;
	newest = result->end_minute - 1;
	if (historical_fill(query, window, schema, country, asn, family,
		result) == -1 ||
	    (unfinished = history_query_minute_unfinished(query, newest)) ==
		-1)
		return -1;
	if (result->qps_available || !unfinished || newest == 0)
		return 0;
	/*
	 * Only the minute still being written (or a stop's partial one) kept
	 * the rate back: the window that ends before it, if complete. Never
	 * further back; otherwise the counts keep every minute.
	 */
	before.end_minute = newest;
	before.start_minute = newest > window ? newest - window : 0;
	if (before.actual_end_us > newest * 60000000ULL)
		before.actual_end_us = newest * 60000000ULL;
	if (historical_fill(query, window, schema, country, asn, family,
		&before) == -1)
		return -1;
	if (before.qps_available) {
		*result = before;
		result->newest_left_out = 1;
	}
	return 0;
}

int
history_query_source_rows(struct history_query *query, uint64_t start,
    uint64_t end, history_source_row_fn each, void *context)
{
	sqlite3_stmt *statement = NULL;
	const unsigned char *address;
	int rc, length;

	if (query == NULL || query->database == NULL || each == NULL ||
	    end <= start || history_query_views(query) == -1)
		return -1;
	if (sqlite3_prepare_v2(query->database,
		"SELECT c.source,c.packets,c.client_requests FROM "
		"source_rows c WHERE " HISTORY_ROW_IN_WINDOW,
		-1, &statement, NULL) != SQLITE_OK) {
		history_query_set_error(query, sqlite3_errmsg(query->database));
		return -1;
	}
	sqlite3_bind_int64(statement, 1, (sqlite3_int64)start);
	sqlite3_bind_int64(statement, 2, (sqlite3_int64)end);
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW) {
		address = sqlite3_column_blob(statement, 0);
		length = sqlite3_column_bytes(statement, 0);
		if (address == NULL || (length != 4 && length != 16))
			continue;
		if (each(context, address, (size_t)length,
			(uint64_t)sqlite3_column_int64(statement, 1),
			(uint64_t)sqlite3_column_int64(statement, 2)) != 0)
			break;
	}
	if (rc != SQLITE_ROW && rc != SQLITE_DONE) {
		history_query_set_error(query, sqlite3_errmsg(query->database));
		sqlite3_finalize(statement);
		return -1;
	}
	sqlite3_finalize(statement);
	return 0;
}

int
history_query_asn_totals(struct history_query *query, uint64_t start,
    uint64_t end, history_asn_total_fn each, void *context)
{
	sqlite3_stmt *statement = NULL;
	sqlite3_int64 asn;
	char sql[512];
	int rc;

	if (query == NULL || query->database == NULL || each == NULL ||
	    end <= start || history_query_views(query) == -1)
		return -1;
	(void)snprintf(sql, sizeof(sql),
	    "SELECT d.asn,SUM(d.data+d.control+d.private+d.invalid+"
	    "d.truncated),SUM(d.requests) FROM dimension_rows d JOIN "
	    "minute_rows m USING(run,minute) WHERE d.minute>=?1 AND "
	    "d.minute<?2 AND (m.errors&%d)=0 GROUP BY d.asn",
	    (int)HISTORY_ERROR_INCOMPATIBLE);
	if (sqlite3_prepare_v2(query->database, sql, -1, &statement, NULL) !=
	    SQLITE_OK) {
		history_query_set_error(query, sqlite3_errmsg(query->database));
		return -1;
	}
	sqlite3_bind_int64(statement, 1, (sqlite3_int64)start);
	sqlite3_bind_int64(statement, 2, (sqlite3_int64)end);
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW) {
		asn = sqlite3_column_int64(statement, 0);
		/* A crafted file's values: skipped when out of range. */
		if (asn < 0 || asn > UINT32_MAX ||
		    sqlite3_column_int64(statement, 1) < 0 ||
		    sqlite3_column_int64(statement, 2) < 0)
			continue;
		if (each(context, (uint32_t)asn,
			(uint64_t)sqlite3_column_int64(statement, 1),
			(uint64_t)sqlite3_column_int64(statement, 2)) != 0)
			break;
	}
	if (rc != SQLITE_ROW && rc != SQLITE_DONE) {
		history_query_set_error(query, sqlite3_errmsg(query->database));
		sqlite3_finalize(statement);
		return -1;
	}
	sqlite3_finalize(statement);
	return 0;
}

int
history_query_source_coverage(struct history_query *query, uint64_t start,
    uint64_t end)
{
	uint64_t count;
	sqlite3_stmt *statement = NULL;
	int rc;
	if (query == NULL || query->database == NULL || end <= start)
		return -1;
	if (history_query_views(query) == -1 ||
	    sqlite3_prepare_v2(query->database,
		"SELECT COUNT(*) FROM (SELECT minute FROM minute_rows WHERE "
		"minute>=? AND minute<? GROUP BY minute HAVING COUNT(*)=1 "
		"AND MIN(complete)=1 AND MAX(errors)=0 AND "
		"MIN(source_format)=1 AND MIN(source_coverage)=1)",
		-1, &statement, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_int64(statement, 1, (sqlite3_int64)start);
	sqlite3_bind_int64(statement, 2, (sqlite3_int64)end);
	rc = sqlite3_step(statement);
	count =
	    rc == SQLITE_ROW ? (uint64_t)sqlite3_column_int64(statement, 0) : 0;
	sqlite3_finalize(statement);
	return rc == SQLITE_ROW ? (count == end - start) : -1;
}

void
history_query_rank_free(struct history_rank_result *result)
{
	if (result == NULL)
		return;
	free(result->rows);
	result->rows = NULL;
	result->count = 0;
}
