/*
 * Copyright (c) 2026 p4rol
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
#include <stdlib.h>
#include <string.h>

#include "db_writer.h"

void
db_writer_context_init(struct db_writer_context *context)
{
	memset(context, 0, sizeof(*context));
	context->queue.stop_requested = 0;
	context->queue.cancel_requested = 0;
	context->initialized = 1;
}

void
db_writer_context_destroy(struct db_writer_context *context)
{
	if (context == NULL || !context->initialized)
		return;
	db_writer_queue_discard(&context->queue);
	memset(context, 0, sizeof(*context));
}

struct db_writer_result
db_writer_context_result(const struct db_writer_context *context)
{
	return context == NULL ? (struct db_writer_result){0} :
				 context->queue.result;
}

void
db_writer_queue_discard(struct db_writer_queue *queue)
{
	struct flush_job job;

	while (db_writer_queue_take(queue, &job) == 0)
		db_writer_job_destroy(&job);
	queue->head = queue->tail = queue->count = 0;
	queue->queued_bytes = queue->active_bytes = 0;
	queue->busy = 0;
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
	if (queue->stop_requested)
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
	queue->busy = 1;
	return 0;
}
