#include <assert.h>
#include <stdio.h>

#include "../history_query.h"

int
main(void)
{
	struct history_query query;
	struct history_status_result status;
	assert(history_query_open(&query, "/no/such/status.db") == -1);
	assert(history_query_status(&query, &status) == -1);
	history_query_close(&query);
	puts("history status query tests passed: typed result and closed-query "
	     "failure");
	return 0;
}
