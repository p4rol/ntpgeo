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
	struct db_writer_result empty = db_writer_context_result(&context);
	assert(!empty.worker_stopped && empty.submitted == 0 && empty.payload_highwater == 0);
	assert(db_writer_start(&context.queue, db_writer_worker, &context) == 0);
	atomic_store(&context.queue.stop_requested, 1);
	pthread_cond_broadcast(&context.queue.condition);
	assert(db_writer_join(&context.queue) == 0 && context.queue.worker_exited);
	assert(context.queue.result.worker_stopped == 1);
	db_writer_context_destroy(&context);
	db_writer_context_destroy(&context);
	puts("database writer context tests passed: initialization, processor contract, empty result, idempotent destruction");
	return 0;
}
