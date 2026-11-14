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
 * The rows a report covers: the window in minutes, and the country, AS,
 * address family and run it is filtered by ("", -1, 0 and "" for none).
 */
struct row_filter {
	uint64_t start, end;
	const char *country, *session;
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
	if (f->session[0])
		sqlite3_bind_text(statement, bind++, f->session, -1,
		    SQLITE_STATIC);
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

/* Schema 3 stores the sparse blob; schema-2 rows still carry text. */
static int
source_hist_decode(sqlite3_stmt *statement, int column,
    uint64_t hist[HIST_BINS])
{
	if (sqlite3_column_type(statement, column) == SQLITE_BLOB)
		return history_hist_unpack(sqlite3_column_blob(statement,
					       column),
		    (size_t)sqlite3_column_bytes(statement, column), hist);
	return history_hist_parse_text((const char *)
					   sqlite3_column_text(statement,
					       column),
	    hist);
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

static int
history_query_views(struct history_query *query)
{
	int schema, old_rows;

	if (query->views_ready)
		return 0;
	if (history_query_schema_version(query, &schema) == -1 ||
	    history_query_table_exists(query, "capture_source", &old_rows) ==
		-1)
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
		    "DROP TABLE IF EXISTS temp.source_population;DROP TABLE IF "
		    "EXISTS temp.source_window;"
		    "DROP VIEW IF EXISTS temp.source_minute;DROP TABLE IF "
		    "EXISTS temp.pop_source;"
		    "DROP TABLE IF EXISTS temp.pop_minute;DROP VIEW IF EXISTS "
		    "temp.source_rows;DROP VIEW IF EXISTS temp.run_rows;"
		    "DROP VIEW IF EXISTS temp.minute_rows;DROP VIEW IF EXISTS "
		    "temp.dimension_rows",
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

/*
 * The legacy rows of the window and filters, copied into pop_minute, with
 * a view in front of it under the table's own name.
 */
static int
legacy_copy(struct history_query *query, const char *country, int asn,
    int family, uint64_t start, uint64_t end)
{
	sqlite3_stmt *statement = NULL;
	char sql[2048];
	int rc, bind = 1;

	(void)snprintf(sql, sizeof(sql),
	    "CREATE TEMP TABLE pop_minute AS SELECT * FROM main.source_minute "
	    "WHERE minute>=? AND minute<?%s%s%s",
	    country[0] ? " AND country=?" : "", asn >= 0 ? " AND asn=?" : "",
	    family ? " AND family=?" : "");
	if (sqlite3_prepare_v2(query->database, sql, -1, &statement, NULL) !=
	    SQLITE_OK)
		return -1;
	if (sqlite3_bind_int64(statement, bind++, (sqlite3_int64)start) !=
		SQLITE_OK ||
	    sqlite3_bind_int64(statement, bind++, (sqlite3_int64)end) !=
		SQLITE_OK ||
	    (country[0] &&
		sqlite3_bind_text(statement, bind++, country, -1,
		    SQLITE_STATIC) != SQLITE_OK) ||
	    (asn >= 0 &&
		sqlite3_bind_int(statement, bind++, asn) != SQLITE_OK) ||
	    (family &&
		sqlite3_bind_int(statement, bind++, family) != SQLITE_OK)) {
		history_query_set_error(query, sqlite3_errmsg(query->database));
		sqlite3_finalize(statement);
		return -1;
	}
	rc = sqlite3_step(statement);
	sqlite3_finalize(statement);
	if (rc != SQLITE_DONE ||
	    history_query_exec(query,
		"CREATE TEMP VIEW source_minute AS SELECT * FROM pop_minute") ==
		-1)
		return -1;
	return 0;
}

/* One row per legacy address in pop_source; their number and packets. */
static int
legacy_sources(struct history_query *query, uint64_t start, uint64_t end,
    uint64_t *sources, uint64_t *packets)
{
	sqlite3_stmt *statement = NULL;
	int rc;

	if (sqlite3_prepare_v2(query->database,
		"CREATE TEMP TABLE pop_source AS SELECT "
		"family,source,MAX(country) country,MAX(asn) asn,SUM(packets) "
		"packets,MIN(first_seen) first_seen,MAX(last_seen) "
		"last_seen,SUM(interval_count) "
		"interval_count,SUM(interval_sum) "
		"interval_sum,MIN(interval_min) interval_min,MAX(interval_max) "
		"interval_max FROM source_minute WHERE minute>=? AND minute<? "
		"GROUP BY family,source",
		-1, &statement, NULL) != SQLITE_OK)
		return -1;
	if (history_query_bind_window(statement, start, end) == -1) {
		history_query_set_error(query, sqlite3_errmsg(query->database));
		sqlite3_finalize(statement);
		return -1;
	}
	rc = sqlite3_step(statement);
	sqlite3_finalize(statement);
	if (rc != SQLITE_DONE)
		return -1;
	if (sqlite3_prepare_v2(query->database,
		"SELECT COUNT(*),COALESCE(SUM(packets),0) FROM pop_source", -1,
		&statement, NULL) != SQLITE_OK)
		return -1;
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW) {
		*sources = (uint64_t)sqlite3_column_int64(statement, 0);
		*packets = (uint64_t)sqlite3_column_int64(statement, 1);
	}
	sqlite3_finalize(statement);
	return rc == SQLITE_ROW ? 0 : -1;
}

static int
history_query_legacy_prepare(struct history_query *query, int hours,
    const char *country, int asn, int family, uint64_t *start, uint64_t *end,
    uint64_t *sources, uint64_t *packets)
{
	sqlite3_stmt *statement = NULL;
	int rc, bind;
	uint64_t newest = 0;
	if (query == NULL || query->database == NULL || hours <= 0 ||
	    country == NULL || start == NULL || end == NULL ||
	    sources == NULL || packets == NULL)
		return -1;
	*sources = *packets = 0;
	/* Files created since schema 4 have no legacy table: no legacy data. */
	if (history_query_table_exists(query, "source_minute", &bind) == -1)
		return -1;
	if (!bind) {
		*start = *end = 0;
		return 0;
	}
	if (sqlite3_prepare_v2(query->database,
		"SELECT COALESCE(MAX(minute),0) FROM source_minute", -1,
		&statement, NULL) != SQLITE_OK)
		return -1;
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW)
		newest = (uint64_t)sqlite3_column_int64(statement, 0);
	sqlite3_finalize(statement);
	if (rc != SQLITE_ROW)
		return -1;
	if (newest == 0) {
		*start = *end = 0;
		return 0;
	}
	*end = newest + 1;
	*start = *end > (uint64_t)hours * 60 ? *end - (uint64_t)hours * 60 : 0;
	if (legacy_copy(query, country, asn, family, *start, *end) == -1)
		return -1;
	return legacy_sources(query, *start, *end, sources, packets);
}

/*
 * The legacy steps below prepare into the caller's statement and finalize
 * it when done with it; one that fails leaves it to the caller, which
 * takes the error message first.
 */
static int
legacy_finalize(sqlite3_stmt **statement)
{
	int rc = sqlite3_finalize(*statement);

	*statement = NULL;
	return rc == SQLITE_OK ? 0 : -1;
}

/* Addresses, and their packets, by how many packets each sent. */
static int
legacy_buckets(sqlite3 *db, sqlite3_stmt **statement,
    struct history_legacy_population_result *values)
{
	int i;

	if (sqlite3_prepare_v2(db,
		"SELECT SUM(CASE WHEN packets=1 THEN 1 ELSE 0 END),SUM(CASE "
		"WHEN packets=1 THEN packets ELSE 0 END),"
		"SUM(CASE WHEN packets BETWEEN 2 AND 5 THEN 1 ELSE 0 "
		"END),SUM(CASE WHEN packets BETWEEN 2 AND 5 THEN packets ELSE "
		"0 END),"
		"SUM(CASE WHEN packets BETWEEN 6 AND 10 THEN 1 ELSE 0 "
		"END),SUM(CASE WHEN packets BETWEEN 6 AND 10 THEN packets ELSE "
		"0 END),"
		"SUM(CASE WHEN packets BETWEEN 11 AND 30 THEN 1 ELSE 0 "
		"END),SUM(CASE WHEN packets BETWEEN 11 AND 30 THEN packets "
		"ELSE 0 END),"
		"SUM(CASE WHEN packets BETWEEN 31 AND 100 THEN 1 ELSE 0 "
		"END),SUM(CASE WHEN packets BETWEEN 31 AND 100 THEN packets "
		"ELSE 0 END),"
		"SUM(CASE WHEN packets BETWEEN 101 AND 1000 THEN 1 ELSE 0 "
		"END),SUM(CASE WHEN packets BETWEEN 101 AND 1000 THEN packets "
		"ELSE 0 END),"
		"SUM(CASE WHEN packets BETWEEN 1001 AND 10000 THEN 1 ELSE 0 "
		"END),SUM(CASE WHEN packets BETWEEN 1001 AND 10000 THEN "
		"packets ELSE 0 END),"
		"SUM(CASE WHEN packets BETWEEN 10001 AND 100000 THEN 1 ELSE 0 "
		"END),SUM(CASE WHEN packets BETWEEN 10001 AND 100000 THEN "
		"packets ELSE 0 END),"
		"SUM(CASE WHEN packets>100000 THEN 1 ELSE 0 END),SUM(CASE WHEN "
		"packets>100000 THEN packets ELSE 0 END) FROM pop_source",
		-1, statement, NULL) != SQLITE_OK)
		return -1;
	if (sqlite3_step(*statement) != SQLITE_ROW)
		return -1;
	for (i = 0; i < HISTORY_LEGACY_PACKET_BUCKETS; i++) {
		values->packet_sources[i] =
		    (uint64_t)sqlite3_column_int64(*statement, i * 2);
		values->bucket_packets[i] =
		    (uint64_t)sqlite3_column_int64(*statement, i * 2 + 1);
	}
	return legacy_finalize(statement);
}

/* Addresses by how long they were seen, and those seen throughout. */
static int
legacy_lifetimes(sqlite3 *db, sqlite3_stmt **statement,
    struct history_legacy_population_result *values)
{
	int i;

	if (sqlite3_prepare_v2(db,
		"SELECT SUM(CASE WHEN last_seen-first_seen<60 THEN 1 ELSE 0 "
		"END),"
		"SUM(CASE WHEN last_seen-first_seen>=60 AND "
		"last_seen-first_seen<300 THEN 1 ELSE 0 END),"
		"SUM(CASE WHEN last_seen-first_seen>=300 AND "
		"last_seen-first_seen<1800 THEN 1 ELSE 0 END),"
		"SUM(CASE WHEN last_seen-first_seen>=1800 AND "
		"last_seen-first_seen<3600 THEN 1 ELSE 0 END),"
		"SUM(CASE WHEN last_seen-first_seen>=3600 AND "
		"last_seen-first_seen<21600 THEN 1 ELSE 0 END),"
		"SUM(CASE WHEN last_seen-first_seen>=21600 AND "
		"last_seen-first_seen<43200 THEN 1 ELSE 0 END),"
		"SUM(CASE WHEN last_seen-first_seen>=43200 AND "
		"last_seen-first_seen<86400 THEN 1 ELSE 0 END),"
		"SUM(CASE WHEN first_seen<=? AND last_seen>=? THEN 1 ELSE 0 "
		"END) FROM pop_source",
		-1, statement, NULL) != SQLITE_OK)
		return -1;
	if (sqlite3_bind_double(*statement, 1, (double)values->start * 60.0) !=
		SQLITE_OK ||
	    sqlite3_bind_double(*statement, 2,
		(double)(values->end * 60 - 60)) != SQLITE_OK ||
	    sqlite3_step(*statement) != SQLITE_ROW)
		return -1;
	for (i = 0; i < HISTORY_LEGACY_LIFETIME_BUCKETS; i++)
		values->lifetime[i] =
		    (uint64_t)sqlite3_column_int64(*statement, i);
	return legacy_finalize(statement);
}

/* The packets of the busiest 10, 100, 1,000 and 10,000 addresses. */
static int
legacy_top(sqlite3 *db, sqlite3_stmt **statement,
    struct history_legacy_population_result *values)
{
	int i;

	if (sqlite3_prepare_v2(db,
		"SELECT COALESCE((SELECT SUM(packets) FROM (SELECT packets "
		"FROM pop_source ORDER BY packets DESC LIMIT 10)),0),"
		"COALESCE((SELECT SUM(packets) FROM (SELECT packets FROM "
		"pop_source ORDER BY packets DESC LIMIT 100)),0),"
		"COALESCE((SELECT SUM(packets) FROM (SELECT packets FROM "
		"pop_source ORDER BY packets DESC LIMIT 1000)),0),"
		"COALESCE((SELECT SUM(packets) FROM (SELECT packets FROM "
		"pop_source ORDER BY packets DESC LIMIT 10000)),0)",
		-1, statement, NULL) != SQLITE_OK)
		return -1;
	if (sqlite3_step(*statement) != SQLITE_ROW)
		return -1;
	for (i = 0; i < 4; i++)
		values->top_packets[i] =
		    (uint64_t)sqlite3_column_int64(*statement, i);
	return legacy_finalize(statement);
}

/*
 * Each hour: addresses active, new, seen before, gone since the hour
 * before, and seen so far. The statement stays with the caller.
 */
static int
legacy_hours(struct history_query *query, sqlite3_stmt **statement,
    struct history_legacy_population_result *values)
{
	uint64_t hour;

	if (sqlite3_prepare_v2(query->database,
		"WITH cur AS (SELECT DISTINCT family,source FROM source_minute "
		"WHERE minute/60=?),"
		"prev AS (SELECT DISTINCT family,source FROM source_minute "
		"WHERE minute/60=?),"
		"allseen AS (SELECT family,source,MIN(first_seen) first_seen "
		"FROM source_minute WHERE minute>=? AND minute<? GROUP BY "
		"family,source)"
		" SELECT (SELECT COUNT(*) FROM cur),(SELECT COUNT(*) FROM "
		"allseen WHERE first_seen>=? AND first_seen<?),"
		"(SELECT COUNT(*) FROM cur c JOIN allseen a ON "
		"a.family=c.family AND a.source=c.source WHERE a.first_seen<?),"
		"(SELECT COUNT(*) FROM prev p LEFT JOIN cur c ON "
		"c.family=p.family AND c.source=p.source WHERE c.source IS "
		"NULL),"
		"(SELECT COUNT(*) FROM allseen WHERE first_seen<?)",
		-1, statement, NULL) != SQLITE_OK)
		return -1;
	for (hour = values->start / 60; hour <= (values->end - 1) / 60;
	    hour++) {
		struct history_legacy_hour *row;
		if (values->hour_count == HISTORY_LEGACY_HOURS) {
			history_query_set_error(query,
			    "legacy hourly result capacity exceeded");
			return -1;
		}
		if (sqlite3_reset(*statement) != SQLITE_OK ||
		    sqlite3_clear_bindings(*statement) != SQLITE_OK ||
		    sqlite3_bind_int64(*statement, 1, (sqlite3_int64)hour) !=
			SQLITE_OK ||
		    sqlite3_bind_int64(*statement, 2,
			(sqlite3_int64)(hour ? hour - 1 : 0)) != SQLITE_OK ||
		    sqlite3_bind_int64(*statement, 3,
			(sqlite3_int64)values->start) != SQLITE_OK ||
		    sqlite3_bind_int64(*statement, 4,
			(sqlite3_int64)values->end) != SQLITE_OK ||
		    sqlite3_bind_double(*statement, 5, (double)hour * 3600.0) !=
			SQLITE_OK ||
		    sqlite3_bind_double(*statement, 6,
			(double)(hour + 1) * 3600.0) != SQLITE_OK ||
		    sqlite3_bind_double(*statement, 7, (double)hour * 3600.0) !=
			SQLITE_OK ||
		    sqlite3_bind_double(*statement, 8,
			(double)(hour + 1) * 3600.0) != SQLITE_OK ||
		    sqlite3_step(*statement) != SQLITE_ROW)
			return -1;
		row = &values->hours[values->hour_count++];
		row->hour = hour;
		row->active = (uint64_t)sqlite3_column_int64(*statement, 0);
		row->new_sources =
		    (uint64_t)sqlite3_column_int64(*statement, 1);
		row->preexisting =
		    (uint64_t)sqlite3_column_int64(*statement, 2);
		row->absent_now = (uint64_t)sqlite3_column_int64(*statement, 3);
		row->cumulative = (uint64_t)sqlite3_column_int64(*statement, 4);
	}
	return 0;
}

int
history_query_legacy_population(struct history_query *query, int hours,
    const char *country, int asn, int family, const char *session,
    struct history_legacy_population_result *result)
{
	static const char cleanup[] =
	    "DROP VIEW IF EXISTS temp.source_minute;DROP TABLE IF EXISTS "
	    "temp.pop_source;"
	    "DROP TABLE IF EXISTS temp.pop_minute";
	sqlite3_stmt *statement = NULL;
	struct history_legacy_population_result values;
	char saved_error[256];
	int rc, status = -1;
	if (query == NULL || query->database == NULL || result == NULL ||
	    country == NULL || session == NULL || hours <= 0 || hours > 72)
		return -1;
	memset(result, 0, sizeof(*result));
	memset(&values, 0, sizeof(values));
	query->error[0] = '\0';
	/*
	 * Legacy rows have no session identity; never silently ignore this
	 * filter.
	 */
	if (session[0])
		return 0;
	values.session_supported = 1;
	if (sqlite3_get_autocommit(query->database)) {
		if (history_query_exec(query, "BEGIN") == -1)
			return -1;
		query->transaction_active = 1;
	}
	if (history_query_exec(query, cleanup) == -1)
		goto done;
	if (history_query_legacy_prepare(query, hours, country, asn, family,
		&values.start, &values.end, &values.sources,
		&values.packets) == -1)
		goto done;
	if (values.end == 0) {
		status = 0;
		goto done;
	}
	values.has_data = 1;
	if (legacy_buckets(query->database, &statement, &values) == -1 ||
	    legacy_lifetimes(query->database, &statement, &values) == -1 ||
	    legacy_top(query->database, &statement, &values) == -1 ||
	    legacy_hours(query, &statement, &values) == -1)
		goto done;
	status = 0;
done:
	if (status == -1) {
		(void)snprintf(saved_error, sizeof(saved_error), "%s",
		    history_query_error(query));
	}
	rc = sqlite3_finalize(statement);
	if (status == 0 && rc != SQLITE_OK) {
		status = -1;
		(void)snprintf(saved_error, sizeof(saved_error), "%s",
		    sqlite3_errmsg(query->database));
	}
	if (history_query_exec(query, cleanup) == -1) {
		/*
		 * An interrupted DROP can leave later objects in the cleanup
		 * batch.
		 */
		if (status == 0)
			(void)snprintf(saved_error, sizeof(saved_error), "%s",
			    history_query_error(query));
		if (sqlite3_errcode(query->database) == SQLITE_INTERRUPT)
			(void)history_query_exec(query, cleanup);
		status = -1;
	}
	if (status == -1)
		history_query_set_error(query, saved_error);
	else
		*result = values;
	return status;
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
	    .end = result->end_minute, .country = country, .session = "",
	    .asn = asn, .family = family};
	if (historical_minutes(query, window, result) == -1 ||
	    historical_protocol(query, &f, result) == -1)
		return -1;
	result->qps_available = result->complete_minutes == window &&
	    result->partial_minutes == 0 && result->missing_minutes == 0;
	if (result->qps_available)
		result->request_qps =
		    (double)result->protocol.requests / (double)(window * 60U);
	if (schema >= 2 && result->qps_available &&
	    history_query_source_coverage(query, result->start_minute,
		result->end_minute, "") == 1) {
		if (historical_count(query, "c.family,c.source", &f,
			&result->sources) == -1)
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

/*
 * The population report's rows: those overlapping [?1, ?2) (minutes), with
 * its filters as further parameters in this order.
 */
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

static void
population_where(char *where, size_t size, const struct row_filter *f)
{
	(void)snprintf(where, size,
	    "WHERE minute>=?1-59 AND minute<?2 AND minute+span>?1%s%s%s%s",
	    f->country[0] ? " AND country=?" : "",
	    f->asn >= 0 ? " AND asn=?" : "", f->family ? " AND family=?" : "",
	    f->session[0] ?
		" AND run=(SELECT run FROM run_rows WHERE session_id=?)" :
		"");
}

/*
 * One row per address and run, grouped straight from the stored rows:
 * no copy of the window's rows is kept.
 */
static int
population_table(struct history_query *query, const char *where,
    const struct row_filter *f)
{
	sqlite3_stmt *statement = NULL;
	char sql[4096];
	int rc;

	(void)snprintf(sql, sizeof(sql),
	    "CREATE TEMP TABLE source_population AS SELECT "
	    "run,family,source,MAX(country) country,MAX(asn) asn,"
	    "SUM(packets) packets,SUM(client_requests) "
	    "requests,MIN(first_seen) first_seen,MAX(last_seen) last_seen,"
	    "MIN(CASE WHEN client_requests>0 THEN client_first END) "
	    "client_first,MAX(CASE WHEN client_requests>0 THEN client_last "
	    "END) client_last,"
	    "0 intervals,0.0 interval_sum,0 mask,0 flags,0 h0,0 h1,0 h2,0 "
	    "h3,0 h4,0 h5,0 h6,0 h7,0 h8,0 h9,0 h10 FROM source_rows %s "
	    "GROUP BY run,family,source",
	    where);
	if (sqlite3_prepare_v2(query->database, sql, -1, &statement, NULL) !=
	    SQLITE_OK)
		return -1;
	filter_bind(statement, f);
	rc = sqlite3_step(statement);
	sqlite3_finalize(statement);
	if (rc != SQLITE_DONE ||
	    history_query_exec(query,
		"CREATE UNIQUE INDEX temp.source_population_key ON "
		"source_population(run,family,source)") == -1)
		return -1;
	return 0;
}

/*
 * One stored row's poll intervals, checked: none when the row is
 * incompatible or ambiguous, and the interval that started before the
 * window taken out.
 */
static void
population_row(sqlite3_stmt *statement, const struct row_filter *f,
    struct source_history_result *result, uint64_t hist[HIST_BINS],
    uint64_t *intervals, double *interval_sum)
{
	uint64_t requests, tally = 0,
			   count = (uint64_t)sqlite3_column_int64(statement, 4);
	double sum = sqlite3_column_double(statement, 5);
	int i, incompatible =
	    sqlite3_column_int(statement, 3) != POLL_FORMAT_VERSION ||
	    source_hist_decode(statement, 6, hist) == -1;

	for (i = 0; i < HIST_BINS; i++) {
		if (hist[i] > UINT64_MAX - tally)
			incompatible = 1;
		tally += hist[i];
	}
	requests = (uint64_t)sqlite3_column_int64(statement, 9);
	if (tally != count || sqlite3_column_int64(statement, 4) < 0 ||
	    sqlite3_column_int64(statement, 9) < 0 || count > requests ||
	    !(sum >= 0 && sum <= (double)count * POLL_MAX_SECONDS))
		incompatible = 1;
	if (incompatible) {
		result->incompatible_rows++;
		memset(hist, 0, sizeof(uint64_t) * HIST_BINS);
		count = 0;
		sum = 0;
	} else if (requests &&
	    !(sqlite3_column_double(statement, 10) >= (double)(f->start * 60) &&
		sqlite3_column_double(statement, 11) >=
		    sqlite3_column_double(statement, 10) &&
		sqlite3_column_double(statement, 11) <
		    (double)(f->end * 60))) {
		result->ambiguous_rows++;
		memset(hist, 0, sizeof(uint64_t) * HIST_BINS);
		count = 0;
		sum = 0;
	} else if (count &&
	    sqlite3_column_double(statement, 12) < (double)(f->start * 60)) {
		double interval = sqlite3_column_double(statement, 13);
		int bin = poll_bin(interval);
		if (!(interval > 0 && interval <= POLL_MAX_SECONDS) ||
		    hist[bin] == 0 || interval > sum) {
			result->ambiguous_rows++;
			memset(hist, 0, sizeof(uint64_t) * HIST_BINS);
			count = 0;
			sum = 0;
		} else {
			hist[bin]--;
			count--;
			sum -= interval;
			result->boundary_excluded++;
		}
	}
	*intervals = count;
	*interval_sum = sum;
}

/* A stored row's checked intervals added to its address's row. */
static int
population_add(sqlite3_stmt *update, sqlite3_stmt *statement,
    uint64_t count, double sum, const uint64_t hist[HIST_BINS])
{
	int bind = 1, i;

	sqlite3_reset(update);
	sqlite3_clear_bindings(update);
	sqlite3_bind_int64(update, bind++, (sqlite3_int64)count);
	sqlite3_bind_double(update, bind++, sum);
	sqlite3_bind_int(update, bind++, sqlite3_column_int(statement, 7));
	sqlite3_bind_int(update, bind++, sqlite3_column_int(statement, 8));
	for (i = 0; i < HIST_BINS; i++)
		sqlite3_bind_int64(update, bind++, (sqlite3_int64)hist[i]);
	sqlite3_bind_value(update, bind++, sqlite3_column_value(statement, 0));
	sqlite3_bind_int(update, bind++, sqlite3_column_int(statement, 1));
	sqlite3_bind_blob(update, bind++, sqlite3_column_blob(statement, 2),
	    sqlite3_column_bytes(statement, 2), SQLITE_TRANSIENT);
	return sqlite3_step(update) == SQLITE_DONE ? 0 : -1;
}

/* The stored rows again, one at a time, for their poll intervals. */
static int
population_intervals(sqlite3 *db, const char *where,
    const struct row_filter *f, struct source_history_result *result)
{
	sqlite3_stmt *statement = NULL, *update = NULL;
	char sql[4096];
	int rc, i;

	if (sqlite3_prepare_v2(db,
		"UPDATE source_population SET "
		"intervals=intervals+?,interval_sum=interval_sum+?,mask=mask|?,"
		"flags=flags|?,h0=h0+?,h1=h1+?,h2=h2+?,h3=h3+?,h4=h4+?,h5=h5+?,"
		"h6=h6+?,h7=h7+?,h8=h8+?,h9=h9+?,h10=h10+? WHERE run=? AND "
		"family=? AND source=?",
		-1, &update, NULL) != SQLITE_OK)
		return -1;
	(void)snprintf(sql, sizeof(sql),
	    "SELECT "
	    "run,family,source,interval_format,interval_count,interval_sum,"
	    "interval_hist,version_mask,poll_flags,client_requests,client_"
	    "first,client_last,first_interval_prev,first_interval FROM "
	    "source_rows %s",
	    where);
	if (sqlite3_prepare_v2(db, sql, -1, &statement, NULL) != SQLITE_OK) {
		sqlite3_finalize(update);
		return -1;
	}
	filter_bind(statement, f);
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW) {
		uint64_t hist[HIST_BINS] = {0}, count;
		double sum;

		population_row(statement, f, result, hist, &count, &sum);
		if (population_add(update, statement, count, sum, hist) ==
		    -1) {
			sqlite3_finalize(statement);
			sqlite3_finalize(update);
			return -1;
		}
		result->intervals += count;
		result->interval_sum += sum;
		for (i = 0; i < HIST_BINS; i++)
			result->hist[i] += hist[i];
	}
	sqlite3_finalize(statement);
	sqlite3_finalize(update);
	return rc == SQLITE_DONE ? 0 : -1;
}

/* Addresses, address and run pairs, runs, packets and requests. */
static int
population_totals(sqlite3 *db, struct source_history_result *result)
{
	sqlite3_stmt *statement = NULL;

	if (sqlite3_prepare_v2(db,
		"SELECT (SELECT COUNT(*) FROM (SELECT family,source FROM "
		"source_population GROUP BY "
		"family,source)),COUNT(*),COUNT(DISTINCT "
		"run),COALESCE(SUM(packets),0),COALESCE(SUM(requests),0) FROM "
		"source_population",
		-1, &statement, NULL) != SQLITE_OK)
		return -1;
	if (sqlite3_step(statement) != SQLITE_ROW) {
		sqlite3_finalize(statement);
		return -1;
	}
	result->sources = (uint64_t)sqlite3_column_int64(statement, 0);
	result->associations = (uint64_t)sqlite3_column_int64(statement, 1);
	result->runs = (uint64_t)sqlite3_column_int64(statement, 2);
	result->packets = (uint64_t)sqlite3_column_int64(statement, 3);
	result->requests = (uint64_t)sqlite3_column_int64(statement, 4);
	sqlite3_finalize(statement);
	return 0;
}

/*
 * Addresses seen before the window: one pass over the earlier rows,
 * through the time index (a row seen before ?1 starts before it),
 * matched against the window's addresses by their unique index. Not
 * one lookup per address: hourly rows are not indexed by address.
 */
static int
population_preexisting(sqlite3 *db, const struct row_filter *f,
    struct source_history_result *result)
{
	sqlite3_stmt *statement = NULL;
	char sql[4096];
	int bind = 1, rc;

	(void)snprintf(sql, sizeof(sql),
	    "SELECT COUNT(*) FROM (SELECT DISTINCT run,family,source FROM "
	    "source_rows old WHERE old.minute<?1 AND "
	    "old.first_seen<?1*60.0%s%s%s) o JOIN source_population p ON "
	    "p.run=o.run AND p.family=o.family AND p.source=o.source",
	    f->country[0] ? " AND old.country=?" : "",
	    f->asn >= 0 ? " AND old.asn=?" : "",
	    f->family ? " AND old.family=?" : "");
	if (sqlite3_prepare_v2(db, sql, -1, &statement, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_int64(statement, bind++, (sqlite3_int64)f->start);
	if (f->country[0])
		sqlite3_bind_text(statement, bind++, f->country, -1,
		    SQLITE_STATIC);
	if (f->asn >= 0)
		sqlite3_bind_int(statement, bind++, f->asn);
	if (f->family)
		sqlite3_bind_int(statement, bind++, f->family);
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW)
		result->preexisting =
		    (uint64_t)sqlite3_column_int64(statement, 0);
	sqlite3_finalize(statement);
	if (rc != SQLITE_ROW)
		return -1;
	result->new_sources = result->associations - result->preexisting;
	return 0;
}

/* The busiest addresses' packets, and addresses by their requests. */
static int
population_shape(sqlite3 *db, struct source_history_result *result)
{
	sqlite3_stmt *statement = NULL;
	uint64_t rank = 0;
	int rc;

	if (sqlite3_prepare_v2(db,
		"SELECT SUM(packets) FROM source_population GROUP BY "
		"family,source ORDER BY packets DESC LIMIT 1000",
		-1, &statement, NULL) != SQLITE_OK)
		return -1;
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW) {
		uint64_t packets = (uint64_t)sqlite3_column_int64(statement, 0);
		if (rank < 10)
			result->top_packets[0] += packets;
		if (rank < 100)
			result->top_packets[1] += packets;
		result->top_packets[2] += packets;
		rank++;
	}
	sqlite3_finalize(statement);
	if (rc != SQLITE_DONE)
		return -1;
	if (sqlite3_prepare_v2(db,
		"SELECT requests,COUNT(*),SUM(packets) FROM source_population "
		"GROUP BY requests",
		-1, &statement, NULL) != SQLITE_OK)
		return -1;
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW) {
		uint64_t requests =
		    (uint64_t)sqlite3_column_int64(statement, 0);
		uint64_t sources = (uint64_t)sqlite3_column_int64(statement, 1);
		uint64_t packets = (uint64_t)sqlite3_column_int64(statement, 2);
		if (requests == 0) {
			result->zero_requests += sources;
			result->zero_request_packets += packets;
		} else {
			int bucket = obs_request_bucket(requests);
			result->request_sources[bucket] += sources;
			result->request_packets[bucket] += packets;
		}
	}
	sqlite3_finalize(statement);
	return rc == SQLITE_DONE ? 0 : -1;
}

/* Addresses by lifetime, and the poll cohorts each one votes for. */
static int
population_cohorts(sqlite3 *db, struct source_history_result *result)
{
	sqlite3_stmt *statement = NULL;
	int rc;

	if (sqlite3_prepare_v2(db,
		"SELECT MAX(0,last_seen-first_seen) FROM source_population", -1,
		&statement, NULL) != SQLITE_OK)
		return -1;
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW)
		result->lifetime[obs_lifetime_bucket(
		    (uint64_t)sqlite3_column_double(statement, 0))]++;
	sqlite3_finalize(statement);
	if (rc != SQLITE_DONE)
		return -1;
	if (sqlite3_prepare_v2(db,
		"SELECT "
		"requests,client_first,client_last,intervals,flags,h0,h1,h2,h3,"
		"h4,h5,h6,h7,h8,h9,h10 FROM source_population",
		-1, &statement, NULL) != SQLITE_OK)
		return -1;
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW) {
		struct poll_vote vote;
		int i;
		int c;
		struct poll_input input = {0};
		double first = sqlite3_column_double(statement, 1),
		       last = sqlite3_column_double(statement, 2);
		input.requests = (uint64_t)sqlite3_column_int64(statement, 0);
		input.count = (uint64_t)sqlite3_column_int64(statement, 3);
		if (first < 0 || last < first) {
			result->ambiguous_rows++;
			continue;
		}
		input.first_tick = (uint64_t)first;
		input.last_tick = (uint64_t)last;
		input.flags = (unsigned char)sqlite3_column_int(statement, 4);
		for (i = 0; i < HIST_BINS; i++)
			input.hist[i] =
			    (uint64_t)sqlite3_column_int64(statement, 5 + i);
		vote = poll_infer(&input);
		for (c = 0; c < POLL_COHORTS; c++)
			if (vote.mask & (1U << c)) {
				result->cohorts.votes[c][(int)vote.bin]++;
				result->cohorts.requests[c] += input.requests;
				result->cohorts.intervals[c] += input.count;
				if (input.flags)
					result->cohorts.low_confidence[c]++;
			}
	}
	sqlite3_finalize(statement);
	return rc == SQLITE_DONE ? 0 : -1;
}

int
history_query_source_population(struct history_query *query, uint64_t start,
    uint64_t end, const char *country, int asn, int family, const char *session,
    struct source_history_result *result)
{
	struct row_filter f = {.start = start, .end = end, .country = country,
	    .session = session, .asn = asn, .family = family};
	char where[512];
	if (query == NULL || query->database == NULL || result == NULL ||
	    country == NULL || session == NULL || end <= start)
		return -1;
	memset(result, 0, sizeof(*result));
	if (history_query_views(query) == -1 ||
	    history_query_exec(query,
		"DROP TABLE IF EXISTS temp.source_window;DROP TABLE IF EXISTS "
		"temp.source_population") == -1)
		return -1;
	population_where(where, sizeof(where), &f);
	if (population_table(query, where, &f) == -1 ||
	    population_intervals(query->database, where, &f, result) == -1 ||
	    population_totals(query->database, result) == -1 ||
	    population_preexisting(query->database, &f, result) == -1 ||
	    population_shape(query->database, result) == -1 ||
	    population_cohorts(query->database, result) == -1)
		return -1;
	return 0;
}

int
history_query_source_coverage(struct history_query *query, uint64_t start,
    uint64_t end, const char *session)
{
	uint64_t count;
	sqlite3_stmt *statement = NULL;
	const char *sql;
	int rc;
	if (query == NULL || query->database == NULL || session == NULL ||
	    end <= start)
		return -1;
	sql = session[0] ?
	    "SELECT COUNT(*) FROM minute_rows WHERE minute>=? AND minute<? AND "
	    "run=(SELECT run FROM run_rows WHERE session_id=?) "
	    "AND complete=1 AND errors=0 AND source_format=1 AND "
	    "source_coverage=1" :
	    "SELECT COUNT(*) FROM (SELECT minute FROM minute_rows WHERE "
	    "minute>=? AND minute<? GROUP BY minute HAVING COUNT(*)=1 "
	    "AND MIN(complete)=1 AND MAX(errors)=0 AND MIN(source_format)=1 "
	    "AND MIN(source_coverage)=1)";
	if (history_query_views(query) == -1 ||
	    sqlite3_prepare_v2(query->database, sql, -1, &statement, NULL) !=
		SQLITE_OK)
		return -1;
	sqlite3_bind_int64(statement, 1, (sqlite3_int64)start);
	sqlite3_bind_int64(statement, 2, (sqlite3_int64)end);
	if (session[0])
		sqlite3_bind_text(statement, 3, session, -1, SQLITE_STATIC);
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

/* Population report path selection: does any schema-v2 source history exist? */
int
history_query_has_source_history(struct history_query *query, int *found)
{
	sqlite3_stmt *statement = NULL;
	int rc;
	if (query == NULL || query->database == NULL || found == NULL)
		return -1;
	*found = 0;
	if (history_query_views(query) == -1)
		return -1;
	if (sqlite3_prepare_v2(query->database,
		"SELECT EXISTS(SELECT 1 FROM source_rows) OR "
		"EXISTS(SELECT 1 FROM minute_rows WHERE source_format=1)",
		-1, &statement, NULL) != SQLITE_OK) {
		history_query_set_error(query, sqlite3_errmsg(query->database));
		return -1;
	}
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW)
		*found = sqlite3_column_int(statement, 0) != 0;
	else
		history_query_set_error(query, sqlite3_errmsg(query->database));
	sqlite3_finalize(statement);
	return rc == SQLITE_ROW ? 0 : -1;
}
