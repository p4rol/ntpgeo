#ifndef NTPGEO_DB_WRITER_H
#define NTPGEO_DB_WRITER_H

#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#include "db_value_types.h"
#include "historical_stats.h"
#include "thread_safety.h"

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

enum db_writer_lifecycle {
	DB_WRITER_NEW,
	DB_WRITER_RUNNING,
	DB_WRITER_STOP_REQUESTED,
	DB_WRITER_CANCEL_REQUESTED,
	DB_WRITER_EXITED,
	DB_WRITER_JOINED,
	DB_WRITER_RESET
};

typedef int (*db_writer_process_fn)(void *, struct flush_job *);

struct db_writer_queue {
	struct ts_mutex lock;
	pthread_cond_t condition;
	struct flush_job jobs[DB_QUEUE_CAPACITY];
	size_t head, tail, count;
	pthread_t worker;
	int worker_started, worker_exited, worker_busy;
	atomic_int stop_requested, cancel_requested;
	size_t queued_bytes, active_bytes, payload_highwater;
	struct db_writer_result result;
	enum db_writer_lifecycle lifecycle;
};

struct db_writer_context {
	struct db_writer_queue queue;
	struct db_writer_result result;
	db_writer_process_fn process;
	void *process_context;
	int initialized;
	enum db_writer_lifecycle lifecycle;
	int last_error;
};

void db_writer_context_init(struct db_writer_context *);
void db_writer_context_set_processor(struct db_writer_context *,
    db_writer_process_fn, void *);
void db_writer_context_destroy(struct db_writer_context *);
struct db_writer_result db_writer_context_result(
    const struct db_writer_context *);
int db_writer_start(struct db_writer_queue *, void *(*)(void *), void *);
int db_writer_join(struct db_writer_queue *);
void *db_writer_worker(void *);
int db_writer_reset(struct db_writer_queue *);
int db_writer_stop_and_reset(struct db_writer_queue *, unsigned int timeout_ms);

#endif
