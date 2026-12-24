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
#ifndef NTPGEO_SESSION_FLUSH_H
#define NTPGEO_SESSION_FLUSH_H

#include <poll.h>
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
 * totals, queueing each finished minute, and sending the queue to the
 * database writer process from the poll loop. All of it runs in the main
 * process's one thread.
 */

/* The writer queue holds at most this many payload bytes. */
#define DB_PAYLOAD_BYTE_LIMIT (256U * 1024U * 1024U)

/*
 * Cumulative counts when the open minute began: a minute's error bits
 * come from what changed since, so a loss marks only its own minute.
 */
struct history_minute_start {
	uint64_t account_errors, source_errors, gap_epoch;
	uint64_t tracking_failures, limit_rejections;
};

struct history_state {
	struct history_group groups[HISTORY_GROUP_SLOTS];
	size_t group_count;
	struct history_protocol delta;
	struct history_totals baseline;
	struct history_period current;
	/* errors: the open minute's bits, cleared when it closes. */
	uint64_t start_mono, start_real, errors;
	/* Bits for the next minute: a pause that ran into it. */
	uint64_t carry_errors;
	/*
	 * A closed minute to mark with the next job: drops found in this
	 * minute's first seconds, or a pause that began there. 0: none.
	 */
	uint64_t amend_minute, amend_errors;
	struct history_minute_start minute_start;
	int amend_checked; /* the early-drop check has run this minute */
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
	struct history_state session_history;
	uint64_t flush_attempts;
	uint64_t last_flush;
	/* Database and writer */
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
	/* Writer statistics */
	uint64_t db_backlog_highwater, db_jobs_dropped, db_last_flush_ms;
	uint64_t db_flush_highwater_ms, db_queue_rejections, db_packets_lost;
	size_t db_payload_highwater;
	uint64_t db_payload_rejections, db_write_failures;
	/*
	 * Minutes discarded before the queue took them, and their packets:
	 * the queue's own counts never see them (session_flush_shutdown).
	 */
	uint64_t db_jobs_unqueued, db_packets_unqueued;
	/*
	 * Set for each job whose minute already had a job fail to write: that
	 * minute, and only it, is then not complete (3.88.0; before, every
	 * later minute of the run).
	 */
	int db_history_tainted;
	uint64_t failed_minute;
	int failed_minute_set;
	/* Closing minutes written this run, and how many were complete. */
	uint64_t minutes_closed, minutes_complete;
	/* From the writer after each minute, for Health. */
	uint64_t db_oldest_minute;
	int db_purge_behind;
	uint64_t flush_successes, flush_failures;
};

/* Database */
int session_flush_open(struct session_flush *);
void session_flush_close(struct session_flush *);
int session_flush_prepare(struct session_flush *);
void session_flush_request_stop(struct session_flush *);
/*
 * From the poll loop. pump sends the next queued minute to the writer
 * process when none is in flight; without one (tests) it writes every
 * queued minute here. pollfd gives what to poll for (0: no writer process
 * to poll); events handles poll(2)'s answer. wait_room returns when the
 * queue has room for a minute, or at the deadline (monotonic ns).
 */
void session_flush_pump(struct session_flush *);
int session_flush_pollfd(const struct session_flush *, struct pollfd *);
void session_flush_events(struct session_flush *, short revents);
void session_flush_wait_room(struct session_flush *, uint64_t deadline);
/*
 * Drains the queue: the writer process within timeout_ms, cancelling it
 * after that; without one, written here.
 */
int session_flush_shutdown(struct session_flush *, unsigned int timeout_ms,
    struct db_writer_result *);

/* Session history */
void session_flush_begin(struct session_flush *, uint64_t real_us,
    uint64_t mono_ns);
int session_flush_record(struct session_flush *, const char *country,
    uint32_t asn, int family, enum packet_outcome, unsigned int version,
    unsigned int mode);
void session_flush_advance(struct session_flush *, uint64_t real_us,
    uint64_t mono_ns);
/*
 * A pause of gap_ns between two capture batches, noticed at real_us: over
 * a second marks the minutes it touched.
 */
void session_flush_note_gap(struct session_flush *, uint64_t gap_ns,
    uint64_t real_us);
int session_flush_enqueue(struct session_flush *, int persist_sources);
int session_flush_counters(struct session_flush *, int persist_sources);
void session_flush_discard(struct session_flush *);

#endif
