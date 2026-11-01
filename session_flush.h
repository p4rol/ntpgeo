#ifndef NTPGEO_SESSION_FLUSH_H
#define NTPGEO_SESSION_FLUSH_H

#include <poll.h>
#include <stdatomic.h>
#include <stdint.h>
#include <time.h>

#include "accounting.h"
#include "database.h"
#include "db_writer.h"
#include "db_writer_sql.h"
#include "diagnostics.h"
#include "historical_stats.h"
#include "poll_scheduler.h"

/*
 * Session history and persistence: the open minute's per-group deltas and
 * totals, queueing each finished minute for the database writer process
 * (or, in tests, the writer thread), and the writer's lifecycle. Session
 * state is guarded by state_lock; the writer statistics by the writer
 * queue's own lock.
 */

/* The writer queue holds at most this many payload bytes. */
#define DB_PAYLOAD_BYTE_LIMIT (256U * 1024U * 1024U)

struct history_state {
	struct history_group groups[HISTORY_GROUP_SLOTS];
	size_t group_count;
	struct history_protocol delta;
	struct history_totals baseline;
	struct history_period current;
	uint64_t start_mono, start_real, errors;
	int active, closing, shutdown;
};

struct db_proc;

struct session_flush {
	/* Wiring */
	struct accounting *accounting;
	struct poll_scheduler *polls;
	struct diagnostic_sink *diagnostics;
	const char *db_path;
	uint64_t (*monotonic_ns)(void);
	uint64_t (*realtime_us)(void);
	time_t (*wall)(void);
	/*
	 * At shutdown, more time while the writer is still writing a job when
	 * the drain timeout runs out: a large final minute. 0: none.
	 */
	unsigned int drain_busy_ms;
	/* The open minute */
	struct history_state session_history GUARDED_BY(state_lock);
	uint64_t flush_attempts GUARDED_BY(state_lock);
	uint64_t last_flush; /* capture thread only */
	/* Database and writer thread */
	/*
	 * The database writer process in capture: jobs go there and this
	 * process has no database handle. NULL (tests): written here.
	 */
	struct db_proc *proc;
	struct database database_state;
	struct db_writer_context db_writer_context;
	/* The minute sent to the writer process and not yet answered. */
	struct flush_job inflight;
	int inflight_set;
	struct timespec inflight_start;
	struct db_writer_sql db_writer_sql_state;
	/* Writer statistics, under db_writer_context.queue.lock */
	uint64_t db_backlog_highwater, db_jobs_dropped, db_last_flush_ms;
	uint64_t db_flush_highwater_ms, db_queue_rejections, db_packets_lost;
	size_t db_payload_highwater;
	uint64_t db_payload_rejections, db_write_failures;
	atomic_int db_history_tainted;
	/* From the writer after each minute, for Health. */
	_Atomic uint64_t db_oldest_minute;
	atomic_int db_purge_behind;
	_Atomic uint64_t flush_successes, flush_failures;
};

/* Database */
int session_flush_open(struct session_flush *);
void session_flush_close(struct session_flush *);
int session_flush_prepare(struct session_flush *);
/* The writer thread's job processor; context is the session. */
int session_flush_process(void *context, struct flush_job *);
void session_flush_request_stop(struct session_flush *);
/*
 * Capture's writer process, from the poll loop: pump sends the next queued
 * minute when none is in flight; pollfd gives what to poll for (0: no
 * writer to poll); events handles poll(2)'s answer. wait_room returns when
 * the queue has room for a minute, or at the deadline (monotonic ns).
 */
void session_flush_pump(struct session_flush *);
int session_flush_pollfd(const struct session_flush *, struct pollfd *);
void session_flush_events(struct session_flush *, short revents);
void session_flush_wait_room(struct session_flush *, uint64_t deadline);
/* Drains the writer within timeout_ms, cancelling SQLite after that. */
int session_flush_shutdown(struct session_flush *, unsigned int timeout_ms,
    struct db_writer_result *);

/* Session history (capture thread, state_lock held) */
void session_flush_begin(struct session_flush *, uint64_t real_us,
    uint64_t mono_ns) REQUIRES(state_lock);
int session_flush_record(struct session_flush *, const char *country,
    uint32_t asn, int family, enum packet_outcome, unsigned int version,
    unsigned int mode) REQUIRES(state_lock);
void session_flush_advance(struct session_flush *, uint64_t real_us,
    uint64_t mono_ns) REQUIRES(state_lock);
int session_flush_enqueue(struct session_flush *, int persist_sources)
    REQUIRES(state_lock);
int session_flush_counters(struct session_flush *, int persist_sources)
    REQUIRES(state_lock);
void session_flush_discard(struct session_flush *) REQUIRES(state_lock);

#endif
