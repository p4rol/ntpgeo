#include <string.h>

#include "db_sql_context.h"

void
db_sql_context_init(struct db_sql_context *context, sqlite3 *database,
    const char *path, int readonly)
{
	memset(context, 0, sizeof(*context));
	context->database = database;
	context->path = path;
	context->readonly = readonly;
	context->last_result = SQLITE_OK;
}

void
db_sql_context_reset_error(struct db_sql_context *context)
{
	if (context == NULL)
		return;
	context->last_error = SQLITE_OK;
	context->last_result = SQLITE_OK;
}

void
db_sql_context_set_error(struct db_sql_context *context, int result,
    const char *message)
{
	(void)message;
	if (context == NULL)
		return;
	context->last_error = result;
	context->last_result = result;
}

const char *
db_sql_context_error(const struct db_sql_context *context)
{
	return context != NULL && context->database != NULL ?
	    sqlite3_errmsg(context->database) :
	    "database is closed";
}
