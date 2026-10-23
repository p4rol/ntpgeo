#include "../db_writer.h"

#include <assert.h>
#include <stdio.h>

int
main(void)
{
	struct db_writer_context context;
	db_writer_context_init(&context);
	assert(context.initialized && context.queue.count == 0);
	struct db_writer_result result = db_writer_context_result(&context);
	assert(!result.worker_stopped && result.submitted == 0 && result.payload_highwater == 0);
	db_writer_context_destroy(&context);
	db_writer_context_destroy(&context);
	puts("database writer context tests passed: initialization, empty result, idempotent destruction");
	return 0;
}
