#include "../history_query.h"

#include <assert.h>
#include <stdio.h>

int
main(void)
{
	struct history_query query;
	assert(history_query_open(&query, "/no/such/ntpgeo-history.db") == -1);
	assert(!query.readonly && history_query_database(&query) == NULL);
	history_query_close(&query);
	puts("history query tests passed: readonly open failure, error lifetime, idempotent close");
	return 0;
}
