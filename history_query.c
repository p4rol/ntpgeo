#include "history_query.h"

#include <string.h>

int
history_query_open(struct history_query *query, const char *path)
{
	memset(query, 0, sizeof(*query));
	if (sqlite3_open_v2(path, &query->database, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
		history_query_close(query);
		return -1;
	}
	query->readonly = 1;
	return 0;
}

void
history_query_close(struct history_query *query)
{
	if (query == NULL) return;
	if (query->database != NULL) sqlite3_close(query->database);
	memset(query, 0, sizeof(*query));
}

const char *
history_query_error(const struct history_query *query)
{
	return query != NULL && query->database != NULL ? sqlite3_errmsg(query->database) : "database is closed";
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
	if (sqlite3_prepare_v2(query->database, "SELECT COUNT(*),COALESCE(SUM(packets),0) FROM capture_session", -1, &statement, NULL) != SQLITE_OK) return -1;
	if (sqlite3_step(statement) == SQLITE_ROW) { result->session_count = (uint64_t)sqlite3_column_int64(statement, 0); result->packet_count = (uint64_t)sqlite3_column_int64(statement, 1); }
	if (sqlite3_finalize(statement) != SQLITE_OK) return -1;
	if (sqlite3_prepare_v2(query->database, "SELECT COUNT(*) FROM capture_source", -1, &statement, NULL) != SQLITE_OK) return -1;
	if (sqlite3_step(statement) == SQLITE_ROW) result->source_count = (uint64_t)sqlite3_column_int64(statement, 0);
	if (sqlite3_finalize(statement) != SQLITE_OK) return -1;
	if (sqlite3_prepare_v2(query->database, "PRAGMA user_version", -1, &statement, NULL) != SQLITE_OK) return -1;
	if (sqlite3_step(statement) == SQLITE_ROW) result->schema_version = sqlite3_column_int(statement, 0);
	if (sqlite3_finalize(statement) != SQLITE_OK) return -1;
	return 0;
}
