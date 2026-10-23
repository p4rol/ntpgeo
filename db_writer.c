#include "db_writer.h"

#include <stdlib.h>
#include <string.h>

void
db_writer_context_init(struct db_writer_context *context)
{
	memset(context, 0, sizeof(*context));
	pthread_mutex_init(&context->queue.lock, NULL);
	pthread_cond_init(&context->queue.condition, NULL);
	atomic_init(&context->queue.stop_requested, 0);
	atomic_init(&context->queue.cancel_requested, 0);
	context->initialized = 1;
}

void
db_writer_context_destroy(struct db_writer_context *context)
{
	if (context == NULL || !context->initialized) return;
	pthread_cond_destroy(&context->queue.condition);
	pthread_mutex_destroy(&context->queue.lock);
	memset(context, 0, sizeof(*context));
}

void
db_writer_context_set_processor(struct db_writer_context *context,
    db_writer_process_fn process, void *process_context)
{
	if (context == NULL || !context->initialized) return;
	context->process = process;
	context->process_context = process_context;
}

struct db_writer_result
db_writer_context_result(const struct db_writer_context *context)
{
	return context == NULL ? (struct db_writer_result){0} : context->result;
}

int
db_writer_start(struct db_writer_queue *queue, void *(*worker)(void *), void *argument)
{
	if (queue->worker_started) return -1;
	if (pthread_create(&queue->worker, NULL, worker, argument) != 0) return -1;
	queue->worker_started = 1;
	return 0;
}

int
db_writer_join(struct db_writer_queue *queue)
{
	if (!queue->worker_started) return 0;
	if (pthread_join(queue->worker, NULL) != 0) return -1;
	queue->worker_started = 0;
	queue->result.worker_stopped = 1;
	return 0;
}

void
db_writer_job_destroy(struct flush_job *job)
{
	if (job == NULL) return;
	free(job->sources);
	free(job->persist_rows);
	free(job->groups);
	memset(job, 0, sizeof(*job));
}

int
db_writer_queue_enqueue(struct db_writer_queue *queue, const struct flush_job *job)
{
	if (queue->count == DB_QUEUE_CAPACITY) return -1;
	queue->jobs[queue->tail] = *job;
	queue->tail = (queue->tail + 1) % DB_QUEUE_CAPACITY;
	queue->count++;
	queue->queued_bytes += job->payload_bytes;
	if (queue->queued_bytes + queue->active_bytes > queue->payload_highwater)
		queue->payload_highwater = queue->queued_bytes + queue->active_bytes;
	return 0;
}

int
db_writer_queue_take(struct db_writer_queue *queue, struct flush_job *job)
{
	if (queue->count == 0) return -1;
	*job = queue->jobs[queue->head];
	queue->head = (queue->head + 1) % DB_QUEUE_CAPACITY;
	queue->count--;
	if (queue->queued_bytes >= job->payload_bytes)
		queue->queued_bytes -= job->payload_bytes;
	queue->active_bytes += job->payload_bytes;
	queue->worker_busy = 1;
	return 0;
}
