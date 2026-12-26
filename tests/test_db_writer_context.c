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
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

#include "../src/db_writer.h"

int
main(void)
{
	struct db_writer_result empty;
	struct flush_job taken;
	size_t i;
	struct db_writer_context context;
	db_writer_context_init(&context);
	assert(context.initialized && context.queue.count == 0);
	empty = db_writer_context_result(&context);
	assert(!empty.worker_stopped && empty.submitted == 0 &&
	    empty.payload_highwater == 0);
	struct flush_job pressure = {
	    .payload_bytes = DB_WRITER_PAYLOAD_LIMIT + 1};
	assert(db_writer_queue_enqueue(&context.queue, &pressure) ==
	    DB_SUBMIT_OVERSIZE);
	pressure.payload_bytes = 1;
	for (i = 0; i < DB_QUEUE_CAPACITY; i++)
		assert(db_writer_queue_enqueue(&context.queue, &pressure) ==
		    DB_SUBMIT_OK);
	assert(db_writer_queue_enqueue(&context.queue, &pressure) ==
	    DB_SUBMIT_JOB_FULL);
	/* Taken in order; a taken job counts as active until answered. */
	assert(db_writer_queue_take(&context.queue, &taken) == 0 &&
	    context.queue.busy && context.queue.active_bytes == 1 &&
	    context.queue.count == DB_QUEUE_CAPACITY - 1);
	db_writer_job_destroy(&taken);
	/* Discarding frees what is queued (here with arrays) and empties it. */
	pressure.groups = calloc(1, sizeof(*pressure.groups));
	assert(pressure.groups != NULL);
	assert(db_writer_queue_enqueue(&context.queue, &pressure) ==
	    DB_SUBMIT_OK);
	db_writer_queue_discard(&context.queue);
	assert(context.queue.count == 0 && !context.queue.busy &&
	    context.queue.queued_bytes == 0 &&
	    context.queue.active_bytes == 0 &&
	    context.queue.result.submitted == DB_QUEUE_CAPACITY + 1);
	/* Stopped: no more jobs. */
	context.queue.stop_requested = 1;
	pressure.groups = NULL;
	assert(db_writer_queue_enqueue(&context.queue, &pressure) ==
	    DB_SUBMIT_STOPPED);
	db_writer_context_destroy(&context);
	db_writer_context_destroy(&context);
	puts("database writer queue tests passed: initialization, empty "
	     "result, limits, order, discard, stop, idempotent destruction");
	return 0;
}
