#ifndef NTPGEO_DB_SQL_CONTEXT_H
#define NTPGEO_DB_SQL_CONTEXT_H

#include <sqlite3.h>

struct db_sql_context {
	sqlite3 *database;
	const char *path;
	int transaction_active;
	int readonly;
	int last_error;
	int last_result;
};

void db_sql_context_init(struct db_sql_context *, sqlite3 *, const char *path,
    int readonly);
void db_sql_context_reset_error(struct db_sql_context *);
void db_sql_context_set_error(struct db_sql_context *, int, const char *);
const char *db_sql_context_error(const struct db_sql_context *);

#endif
