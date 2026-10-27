#include <assert.h>
#include <stdio.h>

#include "../history_query.h"

int
main(void)
{
	struct history_query query;
	struct history_rank_result result = {0};
	assert(history_query_open(&query, "/no/such/rank.db") == -1);
	history_query_rank_free(&result);
	assert(result.rows == NULL && result.count == 0);
	history_query_close(&query);
	puts("history rank result tests passed: owned empty result and "
	     "closed-query lifecycle");
	return 0;
}
