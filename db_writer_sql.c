#include "db_writer_sql.h"

#include <string.h>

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

int
db_writer_sql_begin(struct db_writer_sql *sql)
{
	if (db_writer_sql_exec(sql, "BEGIN IMMEDIATE;") == -1) return -1;
	sql->transaction_active = 1;
	return 0;
}

int
db_writer_sql_commit(struct db_writer_sql *sql)
{
	if (sql == NULL || !sql->transaction_active) return -1;
	if (db_writer_sql_exec(sql, "COMMIT;") == -1) return -1;
	sql->transaction_active = 0;
	return 0;
}

int
db_writer_sql_rollback(struct db_writer_sql *sql)
{
	if (sql == NULL || !sql->transaction_active) return 0;
	if (db_writer_sql_exec(sql, "ROLLBACK;") == -1) return -1;
	sql->transaction_active = 0;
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
	memset(sql, 0, sizeof(*sql));
}
