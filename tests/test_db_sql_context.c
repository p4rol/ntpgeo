#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../db_sql_context.h"

int
main(void)
{
	struct db_sql_context context;
	db_sql_context_init(&context, NULL, ":memory:", 1);
	assert(context.database == NULL && context.readonly &&
	    context.transaction_active == 0 &&
	    context.last_result == SQLITE_OK);
	db_sql_context_reset_error(&context);
	assert(context.last_error == SQLITE_OK &&
	    context.last_result == SQLITE_OK);
	assert(
	    strcmp(db_sql_context_error(&context), "database is closed") == 0);
	db_sql_context_init(&context, NULL, NULL, 0);
	assert(
	    strcmp(db_sql_context_error(&context), "database is closed") == 0);
	puts("database SQL context tests passed: initialization, reset, error "
	     "lifetime");
	return 0;
}
