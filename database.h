#ifndef NTPGEO_DATABASE_H
#define NTPGEO_DATABASE_H

#include "db_sql_context.h"

/* The path is borrowed. Detach the writer before closing this handle. */
struct database {
	sqlite3 *handle;
	const char *path;
	int readonly;
	struct db_sql_context status;
};

void database_init(struct database *, const char *);
int database_mkdir_parent(const char *);
int database_exec(struct database *, const char *);
int database_schema_version(struct database *, int *);
void database_rollback_if_active(struct database *);
int database_source_interval_schema(struct database *);
int database_table_exists(struct database *, const char *, int *);
/* Opening an older file upgrades it to schema 4: per-run tables in one
 * transaction (failure leaves the file unchanged and the open fails), then
 * any schema-2 address rows in resumable steps. */
int database_open(struct database *);
int database_open_readonly(struct database *);
int database_close(struct database *);

#endif
