#include "history_query.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static void
history_query_set_error(struct history_query *query, const char *message)
{
	if (query == NULL) return;
	if (message == NULL) message = "history query failed";
	(void)snprintf(query->error, sizeof(query->error), "%s", message);
}

static int
history_query_exec(struct history_query *query, const char *sql)
{
	char *error = NULL;
	int rc;
	if (query == NULL || query->database == NULL) return -1;
	rc = sqlite3_exec(query->database, sql, NULL, NULL, &error);
	if (rc != SQLITE_OK) {
		history_query_set_error(query, error != NULL ? error : sqlite3_errmsg(query->database));
		sqlite3_free(error);
		return -1;
	}
	return 0;
}

static int
history_query_bind_window(sqlite3_stmt *statement, uint64_t start, uint64_t end)
{
	return sqlite3_bind_int64(statement, 1, (sqlite3_int64)start) == SQLITE_OK &&
	    sqlite3_bind_int64(statement, 2, (sqlite3_int64)end) == SQLITE_OK ? 0 : -1;
}

static int
history_query_schema_version(struct history_query *query, int *version)
{
	sqlite3_stmt *statement = NULL;
	int rc;
	*version = 0;
	rc = sqlite3_prepare_v2(query->database,
	    "SELECT name FROM sqlite_master WHERE type='table' AND name='schema_version'",
	    -1, &statement, NULL);
	if (rc != SQLITE_OK) return -1;
	rc = sqlite3_step(statement);
	sqlite3_finalize(statement);
	if (rc == SQLITE_DONE) return 0;
	if (rc != SQLITE_ROW) return -1;
	if (sqlite3_prepare_v2(query->database, "SELECT id,version FROM schema_version",
	    -1, &statement, NULL) != SQLITE_OK) return -1;
	rc = sqlite3_step(statement);
	if (rc != SQLITE_ROW || sqlite3_column_type(statement, 0) != SQLITE_INTEGER ||
	    sqlite3_column_int64(statement, 0) != 1 ||
	    sqlite3_column_type(statement, 1) != SQLITE_INTEGER) {
		sqlite3_finalize(statement);
		return -1;
	}
	*version = sqlite3_column_int(statement, 1);
	rc = sqlite3_step(statement);
	sqlite3_finalize(statement);
	return rc == SQLITE_DONE && *version >= 1 && *version <= HISTORY_SCHEMA_VERSION ? 0 : -1;
}

static int
source_hist_decode(const char *text, uint64_t hist[HIST_BINS])
{
	const char *cursor = text;
	if (cursor == NULL) return -1;
	for (int i = 0; i < HIST_BINS; i++) {
		char *end;
		unsigned long long value;
		if (*cursor < '0' || *cursor > '9') return -1;
		errno = 0;
		value = strtoull(cursor, &end, 10);
		if (errno == ERANGE || value > UINT64_MAX || end == cursor ||
		    (i < HIST_BINS - 1 ? *end != ',' : *end != '\0')) return -1;
		hist[i] = (uint64_t)value;
		cursor = end + (i < HIST_BINS - 1);
	}
	return 0;
}

int
history_query_open(struct history_query *query, const char *path)
{
	char saved_error[sizeof(query->error)];
	memset(query, 0, sizeof(*query));
	if (sqlite3_open_v2(path, &query->database, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
		history_query_set_error(query, query->database != NULL ? sqlite3_errmsg(query->database) : "database open failed");
		(void)snprintf(saved_error, sizeof(saved_error), "%s", query->error);
		history_query_close(query);
		(void)snprintf(query->error, sizeof(query->error), "%s", saved_error);
		return -1;
	}
	query->readonly = 1;
	query->owned = 1;
	if (sqlite3_busy_timeout(query->database, 5000) != SQLITE_OK ||
	    history_query_exec(query, "PRAGMA temp_store=MEMORY") == -1 ||
	    history_query_exec(query, "BEGIN") == -1) {
		(void)snprintf(saved_error, sizeof(saved_error), "%s", query->error);
		history_query_close(query);
		(void)snprintf(query->error, sizeof(query->error), "%s", saved_error);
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
		(void)sqlite3_exec(database, "PRAGMA temp_store=MEMORY", NULL, NULL, NULL);
	}
	if (database != NULL && sqlite3_get_autocommit(database) &&
	    sqlite3_exec(database, "BEGIN", NULL, NULL, NULL) == SQLITE_OK)
		query->transaction_active = 1;
}

void
history_query_close(struct history_query *query)
{
	if (query == NULL) return;
	if (query->database != NULL)
		(void)sqlite3_exec(query->database,
		    "DROP TABLE IF EXISTS temp.source_population;DROP TABLE IF EXISTS temp.source_window",
		    NULL, NULL, NULL);
	if (query->database != NULL && query->transaction_active)
		(void)sqlite3_exec(query->database, "ROLLBACK", NULL, NULL, NULL);
	if (query->database != NULL && query->owned) sqlite3_close(query->database);
	memset(query, 0, sizeof(*query));
}

const char *
history_query_error(const struct history_query *query)
{
	if (query == NULL) return "database is closed";
	if (query->error[0] != '\0') return query->error;
	return query->database != NULL ? sqlite3_errmsg(query->database) : "database is closed";
}

sqlite3 *
history_query_database(struct history_query *query)
{
	return query == NULL ? NULL : query->database;
}

int
history_query_status(struct history_query *query, struct history_status_result *result)
{
	sqlite3_stmt *statement = NULL;
	if (query == NULL || query->database == NULL || result == NULL) return -1;
	memset(result, 0, sizeof(*result));
	if (sqlite3_prepare_v2(query->database, "SELECT COUNT(*),COALESCE(MIN(minute),0),COALESCE(MAX(minute),0) FROM traffic", -1, &statement, NULL) != SQLITE_OK) return -1;
	if (sqlite3_step(statement) == SQLITE_ROW) { result->traffic_rows = (uint64_t)sqlite3_column_int64(statement, 0); result->oldest_minute = (uint64_t)sqlite3_column_int64(statement, 1); result->newest_minute = (uint64_t)sqlite3_column_int64(statement, 2); }
	if (sqlite3_finalize(statement) != SQLITE_OK) return -1;
	if (sqlite3_prepare_v2(query->database, "SELECT COUNT(*) FROM capture_session", -1, &statement, NULL) != SQLITE_OK) return -1;
	if (sqlite3_step(statement) == SQLITE_ROW) result->session_count = (uint64_t)sqlite3_column_int64(statement, 0);
	if (sqlite3_finalize(statement) != SQLITE_OK) return -1;
	if (sqlite3_prepare_v2(query->database, "SELECT COUNT(*) FROM capture_source", -1, &statement, NULL) != SQLITE_OK) return -1;
	if (sqlite3_step(statement) == SQLITE_ROW) result->source_count = (uint64_t)sqlite3_column_int64(statement, 0);
	if (sqlite3_finalize(statement) != SQLITE_OK) return -1;
	if (history_query_schema_version(query, &result->schema_version) == -1) return -1;
	return 0;
}

int
history_query_stats(struct history_query *query, uint64_t start_minute,
    uint64_t end_minute, struct history_stats_result *result)
{
	sqlite3_stmt *statement = NULL;
	if (query == NULL || query->database == NULL || result == NULL || end_minute <= start_minute) return -1;
	memset(result, 0, sizeof(*result));
	if (sqlite3_prepare_v2(query->database,
	    "SELECT COALESCE(SUM(packets),0),COALESCE(SUM(requests),0) FROM traffic WHERE minute>=?1 AND minute<?2",
	    -1, &statement, NULL) != SQLITE_OK) return -1;
	sqlite3_bind_int64(statement, 1, (sqlite3_int64)start_minute);
	sqlite3_bind_int64(statement, 2, (sqlite3_int64)end_minute);
	if (sqlite3_step(statement) == SQLITE_ROW) {
		result->packets = (uint64_t)sqlite3_column_int64(statement, 0);
		result->requests = (uint64_t)sqlite3_column_int64(statement, 1);
	}
	if (sqlite3_finalize(statement) != SQLITE_OK) return -1;
	result->accounted = result->packets;
	result->complete = 1;
	result->packets_per_second = (double)result->packets / ((double)(end_minute - start_minute) * 60.0);
	result->requests_per_second = (double)result->requests / ((double)(end_minute - start_minute) * 60.0);
	return 0;
}

int
history_query_rows(struct history_query *query, int hours, struct row *rows,
    size_t capacity, size_t *count, uint64_t *total)
{
	sqlite3_stmt *statement = NULL;
	uint64_t newest = 0, cutoff, end;
	int rc;
	if (query == NULL || query->database == NULL || rows == NULL || count == NULL ||
	    total == NULL || hours <= 0 || capacity == 0) return -1;
	*count = 0;
	*total = 0;
	if (sqlite3_prepare_v2(query->database, "SELECT MAX(minute) FROM minute_stats",
	    -1, &statement, NULL) != SQLITE_OK) return -1;
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW && sqlite3_column_type(statement, 0) != SQLITE_NULL)
		newest = (uint64_t)sqlite3_column_int64(statement, 0);
	sqlite3_finalize(statement);
	if (rc != SQLITE_ROW && rc != SQLITE_DONE) return -1;
	if (newest == 0) return 0;
	end = newest + 1;
	cutoff = newest > (uint64_t)hours * 60 ? newest - (uint64_t)hours * 60 : 0;
	if (sqlite3_prepare_v2(query->database,
	    "SELECT country,SUM(packets) FROM traffic WHERE minute>=? AND minute<? GROUP BY country",
	    -1, &statement, NULL) != SQLITE_OK) return -1;
	if (history_query_bind_window(statement, cutoff, end) == -1) {
		sqlite3_finalize(statement);
		return -1;
	}
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW) {
		uint64_t packets = (uint64_t)sqlite3_column_int64(statement, 1);
		if (*count < capacity) {
			const unsigned char *country = sqlite3_column_text(statement, 0);
			(void)snprintf(rows[*count].country, sizeof(rows[*count].country), "%s",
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
	if (rc != SQLITE_DONE) return -1;
	for (size_t i = 0; i < *count; i++)
		rows[i].pct = *total ? 100.0 * (double)rows[i].count / (double)*total : 0.0;
	return 0;
}

int
history_query_latest_minute(struct history_query *query, uint64_t *minute)
{
	sqlite3_stmt *statement = NULL;
	int rc;
	if (query == NULL || query->database == NULL || minute == NULL) return -1;
	*minute = 0;
	if (sqlite3_prepare_v2(query->database, "SELECT MAX(minute) FROM capture_minute",
	    -1, &statement, NULL) != SQLITE_OK) return -1;
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW && sqlite3_column_type(statement, 0) != SQLITE_NULL)
		*minute = (uint64_t)sqlite3_column_int64(statement, 0);
	sqlite3_finalize(statement);
	return rc == SQLITE_ROW ? 0 : -1;
}

int
history_query_legacy_prepare(struct history_query *query, int hours,
    const char *country, int asn, int family, uint64_t *start, uint64_t *end,
    uint64_t *sources, uint64_t *packets)
{
	sqlite3_stmt *statement = NULL;
	char sql[2048];
	int rc, bind;
	uint64_t newest = 0;
	if (query == NULL || query->database == NULL || hours <= 0 || country == NULL ||
	    start == NULL || end == NULL || sources == NULL || packets == NULL) return -1;
	*sources = *packets = 0;
	if (sqlite3_prepare_v2(query->database, "SELECT COALESCE(MAX(minute),0) FROM source_minute",
	    -1, &statement, NULL) != SQLITE_OK) return -1;
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW) newest = (uint64_t)sqlite3_column_int64(statement, 0);
	sqlite3_finalize(statement);
	if (rc != SQLITE_ROW) return -1;
	if (newest == 0) { *start = *end = 0; return 0; }
	*end = newest + 1;
	*start = *end > (uint64_t)hours * 60 ? *end - (uint64_t)hours * 60 : 0;
	(void)snprintf(sql, sizeof(sql),
	    "CREATE TEMP TABLE pop_minute AS SELECT * FROM main.source_minute WHERE minute>=? AND minute<?%s%s%s",
	    country[0] ? " AND country=?" : "", asn >= 0 ? " AND asn=?" : "", family ? " AND family=?" : "");
	if (sqlite3_prepare_v2(query->database, sql, -1, &statement, NULL) != SQLITE_OK) return -1;
	bind = 1;
	sqlite3_bind_int64(statement, bind++, (sqlite3_int64)*start);
	sqlite3_bind_int64(statement, bind++, (sqlite3_int64)*end);
	if (country[0]) sqlite3_bind_text(statement, bind++, country, -1, SQLITE_STATIC);
	if (asn >= 0) sqlite3_bind_int(statement, bind++, asn);
	if (family) sqlite3_bind_int(statement, bind++, family);
	rc = sqlite3_step(statement);
	sqlite3_finalize(statement);
	if (rc != SQLITE_DONE || history_query_exec(query, "CREATE TEMP VIEW source_minute AS SELECT * FROM pop_minute") == -1)
		return -1;
	if (sqlite3_prepare_v2(query->database,
	    "CREATE TEMP TABLE pop_source AS SELECT family,source,MAX(country) country,MAX(asn) asn,SUM(packets) packets,MIN(first_seen) first_seen,MAX(last_seen) last_seen,SUM(interval_count) interval_count,SUM(interval_sum) interval_sum,MIN(interval_min) interval_min,MAX(interval_max) interval_max FROM source_minute WHERE minute>=? AND minute<? GROUP BY family,source",
	    -1, &statement, NULL) != SQLITE_OK) return -1;
	sqlite3_bind_int64(statement, 1, (sqlite3_int64)*start);
	sqlite3_bind_int64(statement, 2, (sqlite3_int64)*end);
	rc = sqlite3_step(statement);
	sqlite3_finalize(statement);
	if (rc != SQLITE_DONE) return -1;
	if (sqlite3_prepare_v2(query->database, "SELECT COUNT(*),COALESCE(SUM(packets),0) FROM pop_source",
	    -1, &statement, NULL) != SQLITE_OK) return -1;
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW) {
		*sources = (uint64_t)sqlite3_column_int64(statement, 0);
		*packets = (uint64_t)sqlite3_column_int64(statement, 1);
	}
	sqlite3_finalize(statement);
	return rc == SQLITE_ROW ? 0 : -1;
}

int
history_query_rate(struct history_query *query, int hours,
    struct history_rate_result *result)
{
	sqlite3_stmt *statement = NULL;
	static const uint64_t windows[] = {1, 5, 15, 60};
	int rc;
	if (query == NULL || query->database == NULL || result == NULL || hours <= 0)
		return -1;
	memset(result, 0, sizeof(*result));
	if (sqlite3_prepare_v2(query->database,
	    "SELECT MIN(minute),MAX(minute) FROM minute_stats", -1,
	    &statement, NULL) != SQLITE_OK) return -1;
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW) {
		if (sqlite3_column_type(statement, 0) != SQLITE_NULL)
			result->oldest = (uint64_t)sqlite3_column_int64(statement, 0);
		if (sqlite3_column_type(statement, 1) != SQLITE_NULL)
			result->newest = (uint64_t)sqlite3_column_int64(statement, 1);
	}
	sqlite3_finalize(statement);
	if (rc != SQLITE_ROW && rc != SQLITE_DONE) return -1;
	if (result->oldest == 0 || result->newest == 0) return 0;
	result->has_data = 1;
	result->end = result->newest + 1;
	result->start = result->end > (uint64_t)hours * 60 ?
	    result->end - (uint64_t)hours * 60 : 0;
	if (sqlite3_prepare_v2(query->database,
	    "SELECT COUNT(*) FROM minute_stats WHERE minute>=? AND minute<?",
	    -1, &statement, NULL) != SQLITE_OK) return -1;
	if (history_query_bind_window(statement, result->start, result->end) == -1) {
		sqlite3_finalize(statement); return -1;
	}
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW) result->minutes = (uint64_t)sqlite3_column_int64(statement, 0);
	sqlite3_finalize(statement);
	if (rc != SQLITE_ROW) return -1;
	if (sqlite3_prepare_v2(query->database,
	    "SELECT COALESCE(SUM(packets),0) FROM traffic WHERE minute>=? AND minute<?",
	    -1, &statement, NULL) != SQLITE_OK) return -1;
	if (history_query_bind_window(statement, result->start, result->end) == -1) {
		sqlite3_finalize(statement); return -1;
	}
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW) result->total = (uint64_t)sqlite3_column_int64(statement, 0);
	sqlite3_finalize(statement);
	if (rc != SQLITE_ROW) return -1;
	if (sqlite3_prepare_v2(query->database,
	    "SELECT minute,SUM(packets) FROM traffic WHERE minute>=? AND minute<? GROUP BY minute ORDER BY SUM(packets) DESC LIMIT 1",
	    -1, &statement, NULL) != SQLITE_OK) return -1;
	if (history_query_bind_window(statement, result->start, result->end) == -1) {
		sqlite3_finalize(statement); return -1;
	}
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW) {
		result->peak_minute = (uint64_t)sqlite3_column_int64(statement, 0);
		result->peak_packets = (uint64_t)sqlite3_column_int64(statement, 1);
	}
	sqlite3_finalize(statement);
	if (rc != SQLITE_ROW && rc != SQLITE_DONE) return -1;
	for (size_t i = 0; i < 4; i++) {
		uint64_t window = windows[i], start = result->end - window;
		if (window > (uint64_t)hours * 60) continue;
		if (sqlite3_prepare_v2(query->database,
		    "SELECT COUNT(DISTINCT minute),COALESCE((SELECT SUM(packets) FROM traffic WHERE minute>=? AND minute<?),0) FROM minute_stats WHERE minute>=? AND minute<?",
		    -1, &statement, NULL) != SQLITE_OK) return -1;
		sqlite3_bind_int64(statement, 1, (sqlite3_int64)start);
		sqlite3_bind_int64(statement, 2, (sqlite3_int64)result->end);
		sqlite3_bind_int64(statement, 3, (sqlite3_int64)start);
		sqlite3_bind_int64(statement, 4, (sqlite3_int64)result->end);
		rc = sqlite3_step(statement);
		if (rc == SQLITE_ROW) {
			result->rolling_minutes[i] = (uint64_t)sqlite3_column_int64(statement, 0);
			result->rolling_packets[i] = (uint64_t)sqlite3_column_int64(statement, 1);
		}
		sqlite3_finalize(statement);
		if (rc != SQLITE_ROW) return -1;
	}
	return 0;
}

int
history_query_country(struct history_query *query, const char *country,
    struct history_country_result *result)
{
	sqlite3_stmt *statement = NULL;
	int rc;
	static const int hours[] = {1, 6, 12, 24, 48, 72};
	if (query == NULL || query->database == NULL || country == NULL || result == NULL)
		return -1;
	memset(result, 0, sizeof(*result));
	if (sqlite3_prepare_v2(query->database, "SELECT MAX(minute) FROM minute_stats",
	    -1, &statement, NULL) != SQLITE_OK) return -1;
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW && sqlite3_column_type(statement, 0) != SQLITE_NULL)
		result->end = (uint64_t)sqlite3_column_int64(statement, 0) + 1;
	sqlite3_finalize(statement);
	if (rc != SQLITE_ROW && rc != SQLITE_DONE) return -1;
	if (result->end == 0) return 0;
	result->has_data = 1;
	for (size_t i = 0; i < 6; i++) {
		uint64_t start = result->end > (uint64_t)hours[i] * 60 ?
		    result->end - (uint64_t)hours[i] * 60 : 0;
		if (sqlite3_prepare_v2(query->database,
		    "SELECT COALESCE(SUM(packets),0) FROM traffic WHERE country=? AND minute>=? AND minute<?",
		    -1, &statement, NULL) != SQLITE_OK) return -1;
		if (sqlite3_bind_text(statement, 1, country, -1, SQLITE_STATIC) != SQLITE_OK ||
		    sqlite3_bind_int64(statement, 2, (sqlite3_int64)start) != SQLITE_OK ||
		    sqlite3_bind_int64(statement, 3, (sqlite3_int64)result->end) != SQLITE_OK) {
			sqlite3_finalize(statement); return -1;
		}
		rc = sqlite3_step(statement);
		if (rc == SQLITE_ROW) result->packets[i] = (uint64_t)sqlite3_column_int64(statement, 0);
		sqlite3_finalize(statement);
		if (rc != SQLITE_ROW) return -1;
	}
	return 0;
}

int
history_query_countries(struct history_query *query,
    struct history_countries_result *result)
{
	sqlite3_stmt *statement = NULL;
	static const int periods[] = {1, 6, 12, 24, 48, 72};
	int rc;
	if (query == NULL || query->database == NULL || result == NULL) return -1;
	memset(result, 0, sizeof(*result));
	if (sqlite3_prepare_v2(query->database,
	    "SELECT MIN(minute),MAX(minute) FROM minute_stats", -1,
	    &statement, NULL) != SQLITE_OK) return -1;
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW) {
		if (sqlite3_column_type(statement, 0) != SQLITE_NULL)
			result->oldest = (uint64_t)sqlite3_column_int64(statement, 0);
		if (sqlite3_column_type(statement, 1) != SQLITE_NULL)
			result->newest = (uint64_t)sqlite3_column_int64(statement, 1);
	}
	sqlite3_finalize(statement);
	if (rc != SQLITE_ROW && rc != SQLITE_DONE) return -1;
	uint64_t now = result->newest != 0 ? result->newest + 1 : 0;
	if (now == 0) return 0;
	if (sqlite3_prepare_v2(query->database,
	    "SELECT COUNT(DISTINCT minute) FROM minute_stats WHERE minute>=? AND minute<?",
	    -1, &statement, NULL) != SQLITE_OK) return -1;
	sqlite3_bind_int64(statement, 1, (sqlite3_int64)(now > 72 * 60 ? now - 72 * 60 : 0));
	sqlite3_bind_int64(statement, 2, (sqlite3_int64)now);
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW) result->present_minutes = (uint64_t)sqlite3_column_int64(statement, 0);
	sqlite3_finalize(statement);
	if (rc != SQLITE_ROW) return -1;
	for (size_t j = 0; j < 6; j++) {
		uint64_t start = now > (uint64_t)periods[j] * 60 ? now - (uint64_t)periods[j] * 60 : 0;
		if (sqlite3_prepare_v2(query->database,
		    "SELECT COUNT(DISTINCT minute) FROM minute_stats WHERE minute>=? AND minute<?",
		    -1, &statement, NULL) != SQLITE_OK) return -1;
		sqlite3_bind_int64(statement, 1, (sqlite3_int64)start);
		sqlite3_bind_int64(statement, 2, (sqlite3_int64)now);
		rc = sqlite3_step(statement);
		if (rc == SQLITE_ROW) result->coverage[j] = (uint64_t)sqlite3_column_int64(statement, 0);
		sqlite3_finalize(statement);
		if (rc != SQLITE_ROW) return -1;
	}
	if (sqlite3_prepare_v2(query->database,
	    "SELECT country FROM traffic WHERE minute>=? AND minute<? GROUP BY country",
	    -1, &statement, NULL) != SQLITE_OK) return -1;
	sqlite3_bind_int64(statement, 1, (sqlite3_int64)(now > 72 * 60 ? now - 72 * 60 : 0));
	sqlite3_bind_int64(statement, 2, (sqlite3_int64)now);
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW && result->row_count < 256) {
		const unsigned char *country = sqlite3_column_text(statement, 0);
		if (country != NULL)
			(void)snprintf(result->rows[result->row_count++].code, 3, "%s", (const char *)country);
	}
	sqlite3_finalize(statement);
	if (rc != SQLITE_DONE && rc != SQLITE_ROW) return -1;
	for (size_t i = 0; i < result->row_count; i++) {
		for (size_t j = 0; j < 6; j++) {
			uint64_t start = now > (uint64_t)periods[j] * 60 ? now - (uint64_t)periods[j] * 60 : 0;
			if (result->coverage[j] < (uint64_t)periods[j] * 60) continue;
			if (sqlite3_prepare_v2(query->database,
			    "SELECT COALESCE(SUM(packets),0) FROM traffic WHERE country=? AND minute>=? AND minute<?",
			    -1, &statement, NULL) != SQLITE_OK) return -1;
			sqlite3_bind_text(statement, 1, result->rows[i].code, -1, SQLITE_STATIC);
			sqlite3_bind_int64(statement, 2, (sqlite3_int64)start);
			sqlite3_bind_int64(statement, 3, (sqlite3_int64)now);
			rc = sqlite3_step(statement);
			if (rc == SQLITE_ROW) result->rows[i].values[j] = (uint64_t)sqlite3_column_int64(statement, 0);
			sqlite3_finalize(statement);
			if (rc != SQLITE_ROW) return -1;
		}
	}
	for (size_t j = 0; j < 6; j++) {
		if (result->coverage[j] < (uint64_t)periods[j] * 60) continue;
		uint64_t start = now > (uint64_t)periods[j] * 60 ? now - (uint64_t)periods[j] * 60 : 0;
		if (sqlite3_prepare_v2(query->database,
		    "SELECT COALESCE(SUM(packets),0) FROM traffic WHERE minute>=? AND minute<?",
		    -1, &statement, NULL) != SQLITE_OK) return -1;
		sqlite3_bind_int64(statement, 1, (sqlite3_int64)start);
		sqlite3_bind_int64(statement, 2, (sqlite3_int64)now);
		rc = sqlite3_step(statement);
		if (rc == SQLITE_ROW) result->grand_totals[j] = (uint64_t)sqlite3_column_int64(statement, 0);
		sqlite3_finalize(statement);
		if (rc != SQLITE_ROW) return -1;
	}
	return 0;
}

int
history_query_historical(struct history_query *query, unsigned int window,
    const char *country, int asn, int family, struct historical_result *result)
{
	sqlite3_stmt *statement = NULL;
	char sql[2048];
	int schema, rc;
	if (query == NULL || query->database == NULL || result == NULL ||
	    window == 0 || country == NULL) return -1;
	memset(result, 0, sizeof(*result));
	result->requested_minutes = result->missing_minutes = window;
	if (history_query_schema_version(query, &schema) == -1) return -1;
	if (schema == 0) return 0;
	if (sqlite3_prepare_v2(query->database,
	    "SELECT MAX(minute),MAX(end_us) FROM capture_minute", -1,
	    &statement, NULL) != SQLITE_OK) return -1;
	rc = sqlite3_step(statement);
	if (rc != SQLITE_ROW) { sqlite3_finalize(statement); return -1; }
	if (sqlite3_column_type(statement, 0) == SQLITE_NULL) {
		sqlite3_finalize(statement);
		return 0;
	}
	result->end_minute = (uint64_t)sqlite3_column_int64(statement, 0) + 1;
	result->actual_end_us = (uint64_t)sqlite3_column_int64(statement, 1);
	result->start_minute = result->end_minute > window ? result->end_minute - window : 0;
	sqlite3_finalize(statement);
	if (sqlite3_prepare_v2(query->database,
	    "SELECT m.minute,COUNT(*),MIN(CASE WHEN m.complete=1 AND m.errors=0 AND m.duration_us=60000000 AND "
	    "m.start_us=m.minute*60000000 AND m.end_us=(m.minute+1)*60000000 THEN 1 ELSE 0 END),MIN(m.closed),"
	    "SUM(CASE WHEN m.metric_format=1 AND m.interval_format=1 AND s.session_format=1 AND s.metric_format=1 AND s.interval_format=1 THEN 0 ELSE 1 END),"
	    "SUM(m.duration_us) FROM capture_minute m JOIN capture_session s USING(session_id) "
	    "WHERE m.minute>=? AND m.minute<? GROUP BY m.minute", -1, &statement, NULL) != SQLITE_OK)
		return -1;
	if (history_query_bind_window(statement, result->start_minute, result->end_minute) == -1) {
		sqlite3_finalize(statement); return -1;
	}
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW) {
		result->covered_minutes++;
		if (sqlite3_column_int64(statement, 4) != 0) result->incompatible_minutes++;
		result->observed_us += (uint64_t)sqlite3_column_int64(statement, 5);
		if (sqlite3_column_int64(statement, 1) == 1 && sqlite3_column_int(statement, 2) == 1 &&
		    sqlite3_column_int(statement, 3) == 1 && sqlite3_column_int64(statement, 4) == 0)
			result->complete_minutes++;
		else result->partial_minutes++;
	}
	sqlite3_finalize(statement);
	if (rc != SQLITE_DONE) return -1;
	result->missing_minutes = window > result->covered_minutes ? window - result->covered_minutes : 0;
	(void)snprintf(sql, sizeof(sql),
	    "SELECT COALESCE(SUM(d.requests),0),COALESCE(SUM(d.data),0),COALESCE(SUM(d.control),0),"
	    "COALESCE(SUM(d.private),0),COALESCE(SUM(d.invalid),0),COALESCE(SUM(d.truncated),0),"
	    "COALESCE(SUM(d.v1),0),COALESCE(SUM(d.v2),0),COALESCE(SUM(d.v3),0),COALESCE(SUM(d.v4),0),"
	    "COALESCE(SUM(d.m1),0),COALESCE(SUM(d.m2),0),COALESCE(SUM(d.m3),0),COALESCE(SUM(d.m4),0),"
	    "COALESCE(SUM(d.m5),0),COALESCE(SUM(d.m6),0),COALESCE(SUM(d.m7),0),"
	    "COUNT(DISTINCT CASE WHEN d.country!=char(63,63) THEN d.country END),COUNT(DISTINCT CASE WHEN d.asn>0 THEN d.asn END) "
	    "FROM capture_dimension d JOIN capture_minute m USING(session_id,minute) JOIN capture_session s USING(session_id) "
	    "WHERE d.minute>=? AND d.minute<? AND m.metric_format=1 AND m.interval_format=1 AND s.session_format=1 AND s.metric_format=1 AND s.interval_format=1%s%s%s",
	    country[0] ? " AND d.country=?" : "", asn >= 0 ? " AND d.asn=?" : "", family ? " AND d.family=?" : "");
	if (sqlite3_prepare_v2(query->database, sql, -1, &statement, NULL) != SQLITE_OK) return -1;
	int bind = 1;
	sqlite3_bind_int64(statement, bind++, (sqlite3_int64)result->start_minute);
	sqlite3_bind_int64(statement, bind++, (sqlite3_int64)result->end_minute);
	if (country[0]) sqlite3_bind_text(statement, bind++, country, -1, SQLITE_STATIC);
	if (asn >= 0) sqlite3_bind_int(statement, bind++, asn);
	if (family) sqlite3_bind_int(statement, bind++, family);
	rc = sqlite3_step(statement);
	if (rc == SQLITE_ROW) {
		result->protocol.requests = (uint64_t)sqlite3_column_int64(statement, 0);
		for (int i = 0; i < 5; i++) result->protocol.outcomes[i] = (uint64_t)sqlite3_column_int64(statement, 1 + i);
		for (int i = 1; i <= 4; i++) result->protocol.versions[i] = (uint64_t)sqlite3_column_int64(statement, 5 + i);
		for (int i = 1; i <= 7; i++) result->protocol.modes[i] = (uint64_t)sqlite3_column_int64(statement, 9 + i);
		result->countries = (uint64_t)sqlite3_column_int64(statement, 17);
		result->asns = (uint64_t)sqlite3_column_int64(statement, 18);
	}
	sqlite3_finalize(statement);
	if (rc != SQLITE_ROW) return -1;
	result->qps_available = result->complete_minutes == window && result->partial_minutes == 0 && result->missing_minutes == 0;
	if (result->qps_available) result->request_qps = (double)result->protocol.requests / (double)(window * 60U);
	if (schema >= 2 && result->qps_available &&
	    history_query_source_coverage(query, result->start_minute, result->end_minute, "") == 1) {
		(void)snprintf(sql, sizeof(sql),
		    "SELECT COUNT(*) FROM (SELECT c.family,c.source FROM capture_source c WHERE c.minute>=? AND c.minute<?%s%s%s GROUP BY c.family,c.source)",
		    country[0] ? " AND c.country=?" : "", asn >= 0 ? " AND c.asn=?" : "", family ? " AND c.family=?" : "");
		if (sqlite3_prepare_v2(query->database, sql, -1, &statement, NULL) != SQLITE_OK) return -1;
		bind = 1; sqlite3_bind_int64(statement, bind++, (sqlite3_int64)result->start_minute); sqlite3_bind_int64(statement, bind++, (sqlite3_int64)result->end_minute);
		if (country[0]) sqlite3_bind_text(statement, bind++, country, -1, SQLITE_STATIC);
		if (asn >= 0) sqlite3_bind_int(statement, bind++, asn);
		if (family) sqlite3_bind_int(statement, bind++, family);
		rc = sqlite3_step(statement);
		if (rc == SQLITE_ROW) { result->sources = (uint64_t)sqlite3_column_int64(statement, 0); result->sources_available = 1; }
		sqlite3_finalize(statement);
		if (rc != SQLITE_ROW) return -1;
		(void)snprintf(sql, sizeof(sql),
		    "SELECT COUNT(*) FROM (SELECT c.session_id,c.family,c.source FROM capture_source c WHERE c.minute>=? AND c.minute<?%s%s%s GROUP BY c.session_id,c.family,c.source)",
		    country[0] ? " AND c.country=?" : "", asn >= 0 ? " AND c.asn=?" : "", family ? " AND c.family=?" : "");
		if (sqlite3_prepare_v2(query->database, sql, -1, &statement, NULL) != SQLITE_OK) return -1;
		bind = 1; sqlite3_bind_int64(statement, bind++, (sqlite3_int64)result->start_minute); sqlite3_bind_int64(statement, bind++, (sqlite3_int64)result->end_minute);
		if (country[0]) sqlite3_bind_text(statement, bind++, country, -1, SQLITE_STATIC);
		if (asn >= 0) sqlite3_bind_int(statement, bind++, asn);
		if (family) sqlite3_bind_int(statement, bind++, family);
		rc = sqlite3_step(statement);
		if (rc == SQLITE_ROW) result->associations = (uint64_t)sqlite3_column_int64(statement, 0);
		sqlite3_finalize(statement);
		if (rc != SQLITE_ROW) return -1;
	}
	return 0;
}

int
history_query_source_population(struct history_query *query, uint64_t start,
    uint64_t end, const char *country, int asn, int family, const char *session,
    struct source_history_result *result)
{
	sqlite3 *db;
	sqlite3_stmt *statement = NULL, *update = NULL;
	char sql[4096];
	int rc;
	if (query == NULL || query->database == NULL || result == NULL || country == NULL || session == NULL || end <= start)
		return -1;
	db = query->database;
	memset(result, 0, sizeof(*result));
	if (history_query_exec(query, "DROP TABLE IF EXISTS temp.source_window;DROP TABLE IF EXISTS temp.source_population") == -1) return -1;
	(void)snprintf(sql, sizeof(sql), "CREATE TEMP TABLE source_window AS SELECT * FROM capture_source WHERE minute>=? AND minute<?%s%s%s%s",
	    country[0] ? " AND country=?" : "", asn >= 0 ? " AND asn=?" : "", family ? " AND family=?" : "", session[0] ? " AND session_id=?" : "");
	if (sqlite3_prepare_v2(db, sql, -1, &statement, NULL) != SQLITE_OK) return -1;
	int bind = 1;
	sqlite3_bind_int64(statement, bind++, (sqlite3_int64)start);
	sqlite3_bind_int64(statement, bind++, (sqlite3_int64)end);
	if (country[0]) sqlite3_bind_text(statement, bind++, country, -1, SQLITE_STATIC);
	if (asn >= 0) sqlite3_bind_int(statement, bind++, asn);
	if (family) sqlite3_bind_int(statement, bind++, family);
	if (session[0]) sqlite3_bind_text(statement, bind++, session, -1, SQLITE_STATIC);
	rc = sqlite3_step(statement); sqlite3_finalize(statement);
	if (rc != SQLITE_DONE) return -1;
	if (history_query_exec(query,
	    "CREATE TEMP TABLE source_population AS SELECT session_id,family,source,MAX(country) country,MAX(asn) asn,"
	    "SUM(packets) packets,SUM(client_requests) requests,MIN(first_seen) first_seen,MAX(last_seen) last_seen,"
	    "MIN(CASE WHEN client_requests>0 THEN client_first END) client_first,MAX(CASE WHEN client_requests>0 THEN client_last END) client_last,"
	    "0 intervals,0.0 interval_sum,0 mask,0 flags,0 h0,0 h1,0 h2,0 h3,0 h4,0 h5,0 h6,0 h7,0 h8,0 h9,0 h10 FROM source_window GROUP BY session_id,family,source") == -1 ||
	    history_query_exec(query, "CREATE UNIQUE INDEX temp.source_population_key ON source_population(session_id,family,source)") == -1) return -1;
	if (sqlite3_prepare_v2(db, "UPDATE source_population SET intervals=intervals+?,interval_sum=interval_sum+?,mask=mask|?,flags=flags|?,h0=h0+?,h1=h1+?,h2=h2+?,h3=h3+?,h4=h4+?,h5=h5+?,h6=h6+?,h7=h7+?,h8=h8+?,h9=h9+?,h10=h10+? WHERE session_id=? AND family=? AND source=?", -1, &update, NULL) != SQLITE_OK) return -1;
	if (sqlite3_prepare_v2(db, "SELECT session_id,family,source,interval_format,interval_count,interval_sum,interval_hist,version_mask,poll_flags,client_requests,client_first,client_last,first_interval_prev,first_interval FROM source_window", -1, &statement, NULL) != SQLITE_OK) { sqlite3_finalize(update); return -1; }
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW) {
		uint64_t hist[HIST_BINS] = {0}, count = (uint64_t)sqlite3_column_int64(statement, 4), tally = 0;
		double sum = sqlite3_column_double(statement, 5);
		int incompatible = sqlite3_column_int(statement, 3) != POLL_FORMAT_VERSION || source_hist_decode((const char *)sqlite3_column_text(statement, 6), hist) == -1;
		for (int i = 0; i < HIST_BINS; i++) { if (hist[i] > UINT64_MAX - tally) incompatible = 1; tally += hist[i]; }
		uint64_t requests = (uint64_t)sqlite3_column_int64(statement, 9);
		if (tally != count || sqlite3_column_int64(statement, 4) < 0 || sqlite3_column_int64(statement, 9) < 0 || count > requests || !(sum >= 0 && sum <= (double)count * POLL_MAX_SECONDS)) incompatible = 1;
		if (incompatible) { result->incompatible_rows++; memset(hist, 0, sizeof(hist)); count = 0; sum = 0; }
		else if (requests && !(sqlite3_column_double(statement, 10) >= (double)(start * 60) && sqlite3_column_double(statement, 11) >= sqlite3_column_double(statement, 10) && sqlite3_column_double(statement, 11) < (double)(end * 60))) { result->ambiguous_rows++; memset(hist, 0, sizeof(hist)); count = 0; sum = 0; }
		else if (count && sqlite3_column_double(statement, 12) < (double)(start * 60)) {
			double interval = sqlite3_column_double(statement, 13); int bin = poll_bin(interval);
			if (!(interval > 0 && interval <= POLL_MAX_SECONDS) || hist[bin] == 0 || interval > sum) { result->ambiguous_rows++; memset(hist, 0, sizeof(hist)); count = 0; sum = 0; }
			else { hist[bin]--; count--; sum -= interval; result->boundary_excluded++; }
		}
		sqlite3_reset(update); sqlite3_clear_bindings(update); bind = 1;
		sqlite3_bind_int64(update, bind++, (sqlite3_int64)count); sqlite3_bind_double(update, bind++, sum);
		sqlite3_bind_int(update, bind++, sqlite3_column_int(statement, 7)); sqlite3_bind_int(update, bind++, sqlite3_column_int(statement, 8));
		for (int i = 0; i < HIST_BINS; i++) sqlite3_bind_int64(update, bind++, (sqlite3_int64)hist[i]);
		sqlite3_bind_text(update, bind++, (const char *)sqlite3_column_text(statement, 0), -1, SQLITE_TRANSIENT);
		sqlite3_bind_int(update, bind++, sqlite3_column_int(statement, 1));
		sqlite3_bind_blob(update, bind++, sqlite3_column_blob(statement, 2), sqlite3_column_bytes(statement, 2), SQLITE_TRANSIENT);
		if (sqlite3_step(update) != SQLITE_DONE) { sqlite3_finalize(statement); sqlite3_finalize(update); return -1; }
		result->intervals += count; result->interval_sum += sum;
		for (int i = 0; i < HIST_BINS; i++) result->hist[i] += hist[i];
	}
	sqlite3_finalize(statement); sqlite3_finalize(update);
	if (rc != SQLITE_DONE) return -1;
	if (sqlite3_prepare_v2(db, "SELECT (SELECT COUNT(*) FROM (SELECT family,source FROM source_population GROUP BY family,source)),COUNT(*),COUNT(DISTINCT session_id),COALESCE(SUM(packets),0),COALESCE(SUM(requests),0) FROM source_population", -1, &statement, NULL) != SQLITE_OK) return -1;
	rc = sqlite3_step(statement);
	if (rc != SQLITE_ROW) { sqlite3_finalize(statement); return -1; }
	result->sources = (uint64_t)sqlite3_column_int64(statement, 0); result->associations = (uint64_t)sqlite3_column_int64(statement, 1); result->runs = (uint64_t)sqlite3_column_int64(statement, 2); result->packets = (uint64_t)sqlite3_column_int64(statement, 3); result->requests = (uint64_t)sqlite3_column_int64(statement, 4);
	sqlite3_finalize(statement);
	(void)snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM source_population p WHERE EXISTS(SELECT 1 FROM capture_source old WHERE old.session_id=p.session_id AND old.family=p.family AND old.source=p.source AND old.minute<?%s%s%s)", country[0] ? " AND old.country=?" : "", asn >= 0 ? " AND old.asn=?" : "", family ? " AND old.family=?" : "");
	if (sqlite3_prepare_v2(db, sql, -1, &statement, NULL) != SQLITE_OK) return -1;
	bind = 1; sqlite3_bind_int64(statement, bind++, (sqlite3_int64)start); if (country[0]) sqlite3_bind_text(statement, bind++, country, -1, SQLITE_STATIC); if (asn >= 0) sqlite3_bind_int(statement, bind++, asn); if (family) sqlite3_bind_int(statement, bind++, family);
	rc = sqlite3_step(statement); if (rc == SQLITE_ROW) result->preexisting = (uint64_t)sqlite3_column_int64(statement, 0); sqlite3_finalize(statement); if (rc != SQLITE_ROW) return -1;
	result->new_sources = result->associations - result->preexisting;
	if (sqlite3_prepare_v2(db,
	    "SELECT SUM(packets) FROM source_population GROUP BY family,source ORDER BY packets DESC LIMIT 1000",
	    -1, &statement, NULL) != SQLITE_OK) return -1;
	uint64_t rank = 0;
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW) {
		uint64_t packets = (uint64_t)sqlite3_column_int64(statement, 0);
		if (rank < 10) result->top_packets[0] += packets;
		if (rank < 100) result->top_packets[1] += packets;
		result->top_packets[2] += packets;
		rank++;
	}
	sqlite3_finalize(statement);
	if (rc != SQLITE_DONE) return -1;
	if (sqlite3_prepare_v2(db,
	    "SELECT requests,COUNT(*),SUM(packets) FROM source_population GROUP BY requests",
	    -1, &statement, NULL) != SQLITE_OK) return -1;
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW) {
		uint64_t requests = (uint64_t)sqlite3_column_int64(statement, 0);
		uint64_t sources = (uint64_t)sqlite3_column_int64(statement, 1);
		uint64_t packets = (uint64_t)sqlite3_column_int64(statement, 2);
		if (requests == 0) { result->zero_requests += sources; result->zero_request_packets += packets; }
		else {
			int bucket = obs_request_bucket(requests);
			result->request_sources[bucket] += sources;
			result->request_packets[bucket] += packets;
		}
	}
	sqlite3_finalize(statement);
	if (rc != SQLITE_DONE) return -1;
	if (sqlite3_prepare_v2(db,
	    "SELECT MAX(0,last_seen-first_seen) FROM source_population", -1,
	    &statement, NULL) != SQLITE_OK) return -1;
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW)
		result->lifetime[obs_lifetime_bucket((uint64_t)sqlite3_column_double(statement, 0))]++;
	sqlite3_finalize(statement);
	if (rc != SQLITE_DONE) return -1;
	if (sqlite3_prepare_v2(db, "SELECT requests,client_first,client_last,intervals,flags,h0,h1,h2,h3,h4,h5,h6,h7,h8,h9,h10 FROM source_population", -1, &statement, NULL) != SQLITE_OK) return -1;
	while ((rc = sqlite3_step(statement)) == SQLITE_ROW) {
		struct poll_input input = {0};
		double first = sqlite3_column_double(statement, 1), last = sqlite3_column_double(statement, 2);
		input.requests = (uint64_t)sqlite3_column_int64(statement, 0); input.count = (uint64_t)sqlite3_column_int64(statement, 3);
		if (first < 0 || last < first) { result->ambiguous_rows++; continue; }
		input.first_tick = (uint64_t)first; input.last_tick = (uint64_t)last; input.flags = (unsigned char)sqlite3_column_int(statement, 4);
		for (int i = 0; i < HIST_BINS; i++) input.hist[i] = (uint64_t)sqlite3_column_int64(statement, 5 + i);
		struct poll_vote vote = poll_infer(&input);
		for (int c = 0; c < POLL_COHORTS; c++) if (vote.mask & (1U << c)) { result->cohorts.votes[c][(int)vote.bin]++; result->cohorts.requests[c] += input.requests; result->cohorts.intervals[c] += input.count; if (input.flags) result->cohorts.low_confidence[c]++; }
	}
	sqlite3_finalize(statement);
	if (rc != SQLITE_DONE) return -1;
	return 0;
}

int
history_query_source_coverage(struct history_query *query, uint64_t start,
    uint64_t end, const char *session)
{
	sqlite3_stmt *statement = NULL;
	const char *sql;
	int rc;
	if (query == NULL || query->database == NULL || session == NULL || end <= start) return -1;
	sql = session[0] ?
	    "SELECT COUNT(*) FROM capture_minute m JOIN capture_session s USING(session_id) WHERE minute>=? AND minute<? AND session_id=? AND complete=1 AND errors=0 AND source_format=1 AND source_coverage=1 AND m.metric_format=1 AND m.interval_format=1 AND s.session_format=1 AND s.metric_format=1 AND s.interval_format=1" :
	    "SELECT COUNT(*) FROM (SELECT minute FROM capture_minute m JOIN capture_session s USING(session_id) WHERE minute>=? AND minute<? GROUP BY minute HAVING COUNT(*)=1 AND MIN(complete)=1 AND MAX(errors)=0 AND MIN(source_format)=1 AND MIN(source_coverage)=1 AND MIN(m.metric_format)=1 AND MAX(m.metric_format)=1 AND MIN(m.interval_format)=1 AND MAX(m.interval_format)=1 AND MIN(s.session_format)=1 AND MAX(s.session_format)=1 AND MIN(s.metric_format)=1 AND MAX(s.metric_format)=1 AND MIN(s.interval_format)=1 AND MAX(s.interval_format)=1)";
	if (sqlite3_prepare_v2(query->database, sql, -1, &statement, NULL) != SQLITE_OK) return -1;
	sqlite3_bind_int64(statement, 1, (sqlite3_int64)start); sqlite3_bind_int64(statement, 2, (sqlite3_int64)end); if (session[0]) sqlite3_bind_text(statement, 3, session, -1, SQLITE_STATIC);
	rc = sqlite3_step(statement);
	uint64_t count = rc == SQLITE_ROW ? (uint64_t)sqlite3_column_int64(statement, 0) : 0;
	sqlite3_finalize(statement);
	return rc == SQLITE_ROW ? (count == end - start) : -1;
}

void
history_query_rank_free(struct history_rank_result *result)
{
	if (result == NULL) return;
	free(result->rows);
	result->rows = NULL;
	result->count = 0;
}
