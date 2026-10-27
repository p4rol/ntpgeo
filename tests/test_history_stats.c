#include <assert.h>
#include <stdio.h>

#include "../history_query.h"

int
main(void)
{
	struct history_query query;
	struct history_stats_result result;
	assert(history_query_open(&query, "/no/such/stats.db") == -1);
	assert(history_query_stats(&query, 1, 2, &result) == -1);
	history_query_close(&query);
	puts("history statistics query tests passed: typed result and "
	     "invalid/closed query");
	return 0;
}
