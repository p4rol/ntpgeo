#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "db_writer.h"

void
db_writer_context_init(struct db_writer_context *context)
{
	memset(context, 0, sizeof(*context));
	ts_mutex_init(&context->queue.lock);
	pthread_cond_init(&context->queue.condition, NULL);
	atomic_init(&context->queue.stop_requested, 0);
	atomic_init(&context->queue.cancel_requested, 0);
	context->initialized = 1;
	context->lifecycle = DB_WRITER_NEW;
}

void
db_writer_context_destroy(struct db_writer_context *context)
{
	if (context == NULL || !context->initialized)
		return;
	pthread_cond_destroy(&context->queue.condition);
	ts_mutex_destroy(&context->queue.lock);
	memset(context, 0, sizeof(*context));
}

void
db_writer_context_set_processor(struct db_writer_context *context,
    db_writer_process_fn process, void *process_context)
{
	if (context == NULL || !context->initialized)
		return;
	context->process = process;
	context->process_context = process_context;
}

struct db_writer_result
db_writer_context_result(const struct db_writer_context *context)
{
	return context == NULL ? (struct db_writer_result){0} :
				 context->queue.result;
}

int
db_writer_start(struct db_writer_queue *queue, void *(*worker)(void *),
    void *argument)
{
	int result;
	if (queue->worker_started && queue->worker_exited) {
		(void)pthread_join(queue->worker, NULL);
		queue->worker_started = 0;
		queue->lifecycle = DB_WRITER_JOINED;
	}
	if (queue->worker_started) {
		errno = EBUSY;
		return -1;
	}
	if (queue->worker_busy) {
		errno = EBUSY;
		return -1;
	}
	queue->worker_exited = 0;
	queue->lifecycle = DB_WRITER_NEW;
	memset(&queue->result, 0, sizeof(queue->result));
	atomic_store(&queue->stop_requested, 0);
	atomic_store(&queue->cancel_requested, 0);
	result = pthread_create(&queue->worker, NULL, worker, argument);
	if (result != 0) {
		errno = result;
		return -1;
	}
	queue->worker_started = 1;
	queue->lifecycle = DB_WRITER_RUNNING;
	return 0;
}

int
db_writer_join(struct db_writer_queue *queue)
{
	if (!queue->worker_started)
		return 0;
	if (pthread_join(queue->worker, NULL) != 0)
		return -1;
	queue->worker_started = 0;
	queue->worker_busy = 0;
	queue->active_bytes = 0;
	queue->result.worker_stopped = 1;
	queue->lifecycle = DB_WRITER_JOINED;
	return 0;
}

int
db_writer_reset(struct db_writer_queue *queue)
{
	if (queue->worker_started || queue->count != 0 || queue->worker_busy) {
		errno = EBUSY;
		return -1;
	}
	queue->head = queue->tail = queue->count = 0;
	queue->queued_bytes = queue->active_bytes = queue->payload_highwater =
	    0;
	queue->worker_started = 0;
	queue->worker_exited = 0;
	queue->lifecycle = DB_WRITER_RESET;
	atomic_store(&queue->stop_requested, 0);
	atomic_store(&queue->cancel_requested, 0);
	return 0;
}

int
db_writer_stop_and_reset(struct db_writer_queue *queue, unsigned int timeout_ms)
{
	int exited;
	struct timespec now, deadline;
	clock_gettime(CLOCK_MONOTONIC, &now);
	deadline = now;
	deadline.tv_sec += timeout_ms / 1000;
	deadline.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
	if (deadline.tv_nsec >= 1000000000L) {
		deadline.tv_sec++;
		deadline.tv_nsec -= 1000000000L;
	}
	if (!queue->worker_started) {
		while (queue->count != 0) {
			struct flush_job job;
			if (db_writer_queue_take(queue, &job) == -1)
				break;
			db_writer_job_destroy(&job);
		}
		queue->worker_busy = 0;
		return db_writer_reset(queue);
	}
	/*
	 * Under the lock: the worker checks stop_requested and waits
	 * atomically, so an unlocked wakeup could arrive between the two and be
	 * lost.
	 */
	ts_mutex_lock(&queue->lock);
	atomic_store(&queue->stop_requested, 1);
	queue->lifecycle = atomic_load(&queue->cancel_requested) ?
	    DB_WRITER_CANCEL_REQUESTED :
	    DB_WRITER_STOP_REQUESTED;
	pthread_cond_broadcast(&queue->condition);
	exited = queue->worker_exited;
	ts_mutex_unlock(&queue->lock);
	while (!exited) {
		clock_gettime(CLOCK_MONOTONIC, &now);
		if (now.tv_sec > deadline.tv_sec ||
		    (now.tv_sec == deadline.tv_sec &&
			now.tv_nsec >= deadline.tv_nsec))
			break;
		struct timespec pause = {0, 1000000L};
		nanosleep(&pause, NULL);
		ts_mutex_lock(&queue->lock);
		exited = queue->worker_exited;
		ts_mutex_unlock(&queue->lock);
	}
	if (!exited)
		return -1;
	if (db_writer_join(queue) == -1)
		return -1;
	return db_writer_reset(queue);
}

void *
db_writer_worker(void *argument)
{
	struct db_writer_context *context = argument;
	struct flush_job job;
	context->lifecycle = DB_WRITER_RUNNING;
	for (;;) {
		int result;
		ts_mutex_lock(&context->queue.lock);
		if (atomic_load(&context->queue.cancel_requested)) {
			while (context->queue.count != 0) {
				struct flush_job lost;
				if (db_writer_queue_take(&context->queue,
					&lost) == -1)
					break;
				context->queue.result.discarded++;
				context->queue.result.lost_packets +=
				    lost.packets;
				if (context->queue.active_bytes >=
				    lost.payload_bytes)
					context->queue.active_bytes -=
					    lost.payload_bytes;
				db_writer_job_destroy(&lost);
			}
			context->queue.lifecycle = DB_WRITER_CANCEL_REQUESTED;
			context->queue.worker_exited = 1;
			context->queue.result.worker_stopped = 1;
			ts_mutex_unlock(&context->queue.lock);
			return NULL;
		}
		while (context->queue.count == 0 &&
		    !atomic_load(&context->queue.stop_requested))
			ts_cond_wait(&context->queue.condition,
			    &context->queue.lock);
		if (atomic_load(&context->queue.cancel_requested)) {
			while (context->queue.count != 0) {
				struct flush_job lost;
				if (db_writer_queue_take(&context->queue,
					&lost) == -1)
					break;
				context->queue.result.discarded++;
				context->queue.result.lost_packets +=
				    lost.packets;
				if (context->queue.active_bytes >=
				    lost.payload_bytes)
					context->queue.active_bytes -=
					    lost.payload_bytes;
				db_writer_job_destroy(&lost);
			}
			context->queue.lifecycle = DB_WRITER_CANCEL_REQUESTED;
			context->queue.worker_exited = 1;
			context->queue.result.worker_stopped = 1;
			ts_mutex_unlock(&context->queue.lock);
			return NULL;
		}
		if (context->queue.count == 0 &&
		    atomic_load(&context->queue.stop_requested)) {
			context->queue.worker_exited = 1;
			context->lifecycle = DB_WRITER_EXITED;
			context->queue.result.worker_stopped = 1;
			ts_mutex_unlock(&context->queue.lock);
			return NULL;
		}
		if (db_writer_queue_take(&context->queue, &job) == -1) {
			ts_mutex_unlock(&context->queue.lock);
			continue;
		}
		ts_mutex_unlock(&context->queue.lock);
		result = context->process == NULL ?
		    -1 :
		    context->process(context->process_context, &job);
		ts_mutex_lock(&context->queue.lock);
		if (result == 0)
			context->queue.result.committed++;
		else {
			context->queue.result.failed++;
			context->queue.result.discarded++;
			context->queue.result.lost_packets += job.packets;
		}
		if (context->queue.active_bytes >= job.payload_bytes)
			context->queue.active_bytes -= job.payload_bytes;
		context->queue.worker_busy = 0;
		pthread_cond_broadcast(&context->queue.condition);
		ts_mutex_unlock(&context->queue.lock);
		db_writer_job_destroy(&job);
	}
}

void
db_writer_job_destroy(struct flush_job *job)
{
	if (job == NULL)
		return;
	free(job->sources);
	free(job->persist_rows);
	free(job->groups);
	memset(job, 0, sizeof(*job));
}

int
db_writer_queue_enqueue(struct db_writer_queue *queue,
    const struct flush_job *job)
{
	if (queue == NULL || job == NULL)
		return DB_SUBMIT_INVALID;
	if (atomic_load(&queue->stop_requested))
		return DB_SUBMIT_STOPPED;
	if (job->payload_bytes > DB_WRITER_PAYLOAD_LIMIT)
		return DB_SUBMIT_OVERSIZE;
	if (queue->count == DB_QUEUE_CAPACITY)
		return DB_SUBMIT_JOB_FULL;
	if (queue->active_bytes > DB_WRITER_PAYLOAD_LIMIT ||
	    queue->queued_bytes >
		DB_WRITER_PAYLOAD_LIMIT - queue->active_bytes ||
	    job->payload_bytes > DB_WRITER_PAYLOAD_LIMIT - queue->queued_bytes -
		    queue->active_bytes)
		return DB_SUBMIT_BYTE_FULL;
	queue->jobs[queue->tail] = *job;
	queue->tail = (queue->tail + 1) % DB_QUEUE_CAPACITY;
	queue->count++;
	queue->queued_bytes += job->payload_bytes;
	if (queue->queued_bytes + queue->active_bytes >
	    queue->payload_highwater)
		queue->payload_highwater =
		    queue->queued_bytes + queue->active_bytes;
	queue->result.submitted++;
	pthread_cond_broadcast(&queue->condition);
	return 0;
}

int
db_writer_queue_take(struct db_writer_queue *queue, struct flush_job *job)
{
	if (queue->count == 0)
		return -1;
	*job = queue->jobs[queue->head];
	queue->head = (queue->head + 1) % DB_QUEUE_CAPACITY;
	queue->count--;
	if (queue->queued_bytes >= job->payload_bytes)
		queue->queued_bytes -= job->payload_bytes;
	queue->active_bytes += job->payload_bytes;
	queue->worker_busy = 1;
	return 0;
}
