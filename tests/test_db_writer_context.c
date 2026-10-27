#include <assert.h>
#include <stdio.h>

#include "../db_writer.h"

static int
process_job(void *context, struct flush_job *job)
{
	assert(context == (void *)0x1234 && job != NULL);
	return 0;
}

int
main(void)
{
	struct db_writer_result empty;
	size_t i;
	struct db_writer_context context;
	db_writer_context_init(&context);
	assert(context.initialized && context.queue.count == 0);
	db_writer_context_set_processor(&context, process_job, (void *)0x1234);
	assert(context.process == process_job &&
	    context.process_context == (void *)0x1234);
	empty = db_writer_context_result(&context);
	assert(!empty.worker_stopped && empty.submitted == 0 &&
	    empty.payload_highwater == 0);
	struct flush_job pressure = {
	    .payload_bytes = DB_WRITER_PAYLOAD_LIMIT + 1};
	ts_mutex_lock(&context.queue.lock);
	assert(db_writer_queue_enqueue(&context.queue, &pressure) ==
	    DB_SUBMIT_OVERSIZE);
	pressure.payload_bytes = 1;
	for (i = 0; i < DB_QUEUE_CAPACITY; i++)
		assert(db_writer_queue_enqueue(&context.queue, &pressure) ==
		    DB_SUBMIT_OK);
	assert(db_writer_queue_enqueue(&context.queue, &pressure) ==
	    DB_SUBMIT_JOB_FULL);
	while (context.queue.count != 0) {
		struct flush_job taken;
		assert(db_writer_queue_take(&context.queue, &taken) == 0);
		db_writer_job_destroy(&taken);
	}
	context.queue.worker_busy = 0;
	context.queue.active_bytes = 0;
	ts_mutex_unlock(&context.queue.lock);
	assert(
	    db_writer_start(&context.queue, db_writer_worker, &context) == 0);
	/*
	 * Stop under the lock, as production does: an unlocked broadcast can
	 * land between the worker's check and its wait and be lost.
	 */
	ts_mutex_lock(&context.queue.lock);
	atomic_store(&context.queue.stop_requested, 1);
	pthread_cond_broadcast(&context.queue.condition);
	ts_mutex_unlock(&context.queue.lock);
	assert(
	    db_writer_join(&context.queue) == 0 && context.queue.worker_exited);
	assert(context.queue.result.worker_stopped == 1);
	db_writer_context_destroy(&context);
	db_writer_context_destroy(&context);
	puts("database writer context tests passed: initialization, processor "
	     "contract, empty result, idempotent destruction");
	return 0;
}
