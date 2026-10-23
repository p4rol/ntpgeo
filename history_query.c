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
