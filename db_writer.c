#include "db_writer.h"

#include <stdlib.h>
#include <string.h>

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
