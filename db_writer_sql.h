#ifndef NTPGEO_DB_WRITER_SQL_H
#define NTPGEO_DB_WRITER_SQL_H

#include <sqlite3.h>

#include "db_sql_context.h"

struct db_writer_sql {
	sqlite3 *database;
	struct db_sql_context *context;
	int transaction_active;
};

void db_writer_sql_attach(struct db_writer_sql *, sqlite3 *, struct db_sql_context *);
int db_writer_sql_begin(struct db_writer_sql *);
int db_writer_sql_commit(struct db_writer_sql *);
int db_writer_sql_rollback(struct db_writer_sql *);
int db_writer_sql_interrupt(struct db_writer_sql *);
void db_writer_sql_detach(struct db_writer_sql *);

#endif
