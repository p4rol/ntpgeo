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
#ifndef NTPGEO_DB_WRITER_H
#define NTPGEO_DB_WRITER_H

#include <stddef.h>
#include <stdint.h>

#include "db_value_types.h"
#include "historical_stats.h"

#define DB_QUEUE_CAPACITY 32
#define DB_WRITER_PAYLOAD_LIMIT (256U * 1024U * 1024U)
struct live_source;
struct source_persist_row;
struct db_writer_queue;

/* A database job owns every pointer below until completion/destruction. */
struct flush_job {
	uint64_t minute;
	struct mem_country countries[NCOUNTRY];
	uint64_t packets;
	/* compatibility for direct white-box fixtures */
	struct live_source *sources;
	struct source_persist_row *persist_rows;
	size_t source_count;
	int persist_sources;
	struct history_period history;
	struct history_group *groups;
	size_t group_count;
	size_t payload_bytes;
};

void db_writer_job_destroy(struct flush_job *);
int db_writer_queue_enqueue(struct db_writer_queue *, const struct flush_job *);
int db_writer_queue_take(struct db_writer_queue *, struct flush_job *);

struct db_writer_result {
	int worker_stopped, drain_complete, cancelled;
	uint64_t submitted, committed, failed, discarded;
	uint64_t lost_packets, queue_rejections, payload_rejections;
	size_t queue_highwater, payload_highwater;
};

enum db_submit_result {
	DB_SUBMIT_OK = 0,
	DB_SUBMIT_JOB_FULL = -1,
	DB_SUBMIT_BYTE_FULL = -2,
	DB_SUBMIT_OVERSIZE = -3,
	DB_SUBMIT_STOPPED = -4,
	DB_SUBMIT_INVALID = -5
};

/*
 * The minutes waiting for the database writer, in order. session_flush.c
 * takes them one at a time from the poll loop (3.58.0); there is no thread.
 * The two flags stay atomic for db_writer_sql's progress handler, which
 * reads cancel_requested through a pointer.
 */
struct db_writer_queue {
	struct flush_job jobs[DB_QUEUE_CAPACITY];
	size_t head, tail, count;
	int busy; /* a job taken and not yet answered */
	int stop_requested, cancel_requested;
	size_t queued_bytes, active_bytes, payload_highwater;
	struct db_writer_result result;
};

struct db_writer_context {
	struct db_writer_queue queue;
	int initialized;
};

void db_writer_context_init(struct db_writer_context *);
/* Frees the jobs still queued. */
void db_writer_context_destroy(struct db_writer_context *);
struct db_writer_result db_writer_context_result(
    const struct db_writer_context *);
/* Frees the queued jobs and empties the queue, keeping its counts. */
void db_writer_queue_discard(struct db_writer_queue *);

#endif
