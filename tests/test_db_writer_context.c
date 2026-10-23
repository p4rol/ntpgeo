#include "../db_writer.h"

#include <assert.h>
#include <stdio.h>

static int process_job(void *context, struct flush_job *job)
{
	assert(context == (void *)0x1234 && job != NULL);
	return 0;
}

int
main(void)
{
	struct db_writer_context context;
	db_writer_context_init(&context);
	assert(context.initialized && context.queue.count == 0);
	db_writer_context_set_processor(&context, process_job, (void *)0x1234);
	assert(context.process == process_job && context.process_context == (void *)0x1234);
	struct db_writer_result result = db_writer_context_result(&context);
	assert(!result.worker_stopped && result.submitted == 0 && result.payload_highwater == 0);
	db_writer_context_destroy(&context);
	db_writer_context_destroy(&context);
	puts("database writer context tests passed: initialization, processor contract, empty result, idempotent destruction");
	return 0;
}
