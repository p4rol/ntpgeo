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
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "db_proc.h"
#include "session_flush.h"
#include "source_persist.h"
#include "log.h"

static void session_status_sync(struct session_flush *);
static void session_totals(struct session_flush *, struct history_totals *);
static void minute_start_take(struct session_flush *);
static void minute_check_early_drops(struct session_flush *, uint64_t);
static void history_amend(struct session_flush *, uint64_t, uint64_t);

/*
 * Kernel drops are sampled about once a second, so drops found in a
 * minute's first two seconds may belong to the minute before.
 */
#define HISTORY_AMEND_US 2000000ULL

void
session_flush_request_stop(struct session_flush *s)
{
	s->db_writer_context.queue.stop_requested = 1;
}

static void
session_status_sync(struct session_flush *s)
{
	s->database_state.path = s->db_path;
	if (s->database_state.status.database != s->database_state.handle)
		db_sql_context_init(&s->database_state.status,
		    s->database_state.handle, s->db_path,
		    s->database_state.readonly);
}

static void
session_loss_snapshot(void *context, struct db_writer_sql_losses *losses)
{
	struct session_flush *s = context;
	losses->dropped = s->db_jobs_dropped;
	losses->lost_packets = s->db_packets_lost;
	losses->write_failures = s->db_write_failures;
}

static int
session_legacy_source_row(void *context, const struct flush_job *job,
    size_t index, struct source_persist_row *row)
{
	(void)context;
	if (job->sources == NULL || index >= job->source_count)
		return -1;
	source_persist_project(row, &job->sources[index]);
	return 0;
}

int
session_flush_prepare(struct session_flush *s)
{
	if (s->database_state.handle == NULL)
		return -1;
	session_status_sync(s);
	if (s->db_writer_sql_state.database != s->database_state.handle) {
		const struct db_writer_sql_runtime runtime =
		    {.cancel_requested =
			    &s->db_writer_context.queue.cancel_requested,
			.history_tainted = &s->db_history_tainted,
			.snapshot_losses = session_loss_snapshot,
			.loss_context = s,
			.source_row = session_legacy_source_row};
		db_writer_sql_detach(&s->db_writer_sql_state);
		db_writer_sql_attach(&s->db_writer_sql_state,
		    s->database_state.handle, &s->database_state.status);
		db_writer_sql_set_runtime(&s->db_writer_sql_state, &runtime);
	}
	return db_writer_sql_prepare(&s->db_writer_sql_state);
}

/* After a job's answer: its time, and the session's counts. */
static void
session_flush_account(struct session_flush *s, const struct flush_job *job,
    const struct timespec *start, int result)
{
	struct timespec end;

	clock_gettime(CLOCK_MONOTONIC, &end);
	s->db_last_flush_ms = (uint64_t)((end.tv_sec - start->tv_sec) * 1000 +
	    (end.tv_nsec - start->tv_nsec) / 1000000);
	if (s->db_last_flush_ms > s->db_flush_highwater_ms)
		s->db_flush_highwater_ms = s->db_last_flush_ms;
	if (result == -1) {
		s->flush_failures++;
		s->db_write_failures++;
		s->db_jobs_dropped++;
		s->db_packets_lost += job->packets;
		s->failed_minute = job->minute;
		s->failed_minute_set = 1;
	} else {
		s->flush_successes++;
	}
	if (result == -1)
		diagnostic_emit(s->diagnostics,
		    "asynchronous flush failed minute=%llu",
		    (unsigned long long)job->minute);
}

/* Without a writer process (tests): writes the job on this connection. */
static int
session_flush_write_here(struct session_flush *s, struct flush_job *job)
{
	int result;

	result = session_flush_prepare(s) == -1 ?
	    -1 :
	    db_writer_sql_process(&s->db_writer_sql_state, job);
	if (s->db_writer_sql_state.database != NULL)
		db_writer_sql_oldest(&s->db_writer_sql_state);
	s->db_oldest_minute = s->db_writer_sql_state.oldest_minute;
	s->db_purge_behind = s->db_writer_sql_state.purge_behind;
	return result;
}

/*
 * Health's complete minutes: each closing minute written, whether the writer
 * found it complete, less any an amendment took back.
 */
static void
session_flush_count_complete(struct session_flush *s,
    const struct flush_job *job, int result)
{
	int complete, uncompleted;

	if (result != 0 || !job->history.session[0])
		return;
	complete = s->proc != NULL ? s->proc->minute_complete :
	    s->db_writer_sql_state.minute_complete;
	uncompleted = s->proc != NULL ? s->proc->amend_uncompleted :
	    s->db_writer_sql_state.amend_uncompleted;
	if (job->history.closed && job->persist_sources) {
		s->minutes_closed++;
		s->minutes_complete += complete != 0;
	}
	if (uncompleted && s->minutes_complete != 0)
		s->minutes_complete--;
}

/* The minute in flight has its answer: counted. */
static void
session_flush_complete(struct session_flush *s, int result)
{
	struct db_writer_queue *q = &s->db_writer_context.queue;
	struct flush_job *job = &s->inflight;

	if (s->proc != NULL) {
		s->db_oldest_minute = s->proc->oldest_minute;
		s->db_purge_behind = s->proc->purge_behind;
	}
	session_flush_account(s, job, &s->inflight_start, result);
	session_flush_count_complete(s, job, result);
	if (result == 0)
		q->result.committed++;
	else {
		q->result.failed++;
		q->result.discarded++;
		q->result.lost_packets += job->packets;
	}
	if (q->active_bytes >= job->payload_bytes)
		q->active_bytes -= job->payload_bytes;
	q->busy = 0;
	db_writer_job_destroy(job);
	s->inflight_set = 0;
}

/* The queued minutes go unwritten: counted lost. */
static void
session_flush_discard_queued(struct session_flush *s)
{
	struct db_writer_queue *q = &s->db_writer_context.queue;
	struct flush_job lost;

	while (db_writer_queue_take(q, &lost) == 0) {
		q->result.discarded++;
		q->result.lost_packets += lost.packets;
		if (q->active_bytes >= lost.payload_bytes)
			q->active_bytes -= lost.payload_bytes;
		db_writer_job_destroy(&lost);
	}
	q->busy = s->inflight_set;
}

void
session_flush_pump(struct session_flush *s)
{
	struct db_writer_queue *q = &s->db_writer_context.queue;
	struct db_writer_sql_losses losses;

	while (!s->inflight_set) {
		if (q->cancel_requested ||
		    db_writer_queue_take(q, &s->inflight) == -1)
			return;
		s->inflight_set = 1;
		clock_gettime(CLOCK_MONOTONIC, &s->inflight_start);
		/* Only a minute that already lost a job is tainted. */
		s->db_history_tainted = s->failed_minute_set &&
		    s->inflight.minute == s->failed_minute;
		if (s->proc == NULL) {
			session_flush_complete(s,
			    session_flush_write_here(s, &s->inflight));
			continue;
		}
		session_loss_snapshot(s, &losses);
		if (db_proc_submit(s->proc, &s->inflight, &losses,
			s->db_history_tainted) == -1) {
			db_proc_broken(s->proc);
			session_flush_complete(s, -1);
		}
	}
}

int
session_flush_pollfd(const struct session_flush *s, struct pollfd *pfd)
{
	if (!db_proc_usable(s->proc))
		return 0;
	*pfd = (struct pollfd){s->proc->fd, db_proc_events_wanted(s->proc), 0};
	return 1;
}

void
session_flush_events(struct session_flush *s, short revents)
{
	int n, result = -1;

	if (!db_proc_usable(s->proc))
		return;
	if ((n = db_proc_events(s->proc, revents, &result)) == -1) {
		/* Gone: the minute in flight and every later one fail. */
		if (!s->db_writer_context.queue.cancel_requested)
			log_warnx("database writer exited; minutes are not "
				  "saved");
		db_proc_broken(s->proc);
	}
	if (n != 0 && s->inflight_set)
		session_flush_complete(s, result);
	session_flush_pump(s);
}

static int
session_flush_drained(const struct session_flush *s)
{
	return s->db_writer_context.queue.count == 0 && !s->inflight_set;
}

static int
session_flush_has_room(const struct session_flush *s)
{
	return s->db_writer_context.queue.count < DB_QUEUE_CAPACITY;
}

/* Polls the writer until done(s) or the deadline. */
static void
session_flush_wait(struct session_flush *s, uint64_t deadline, short mask,
    int (*done)(const struct session_flush *))
{
	struct pollfd pfd;
	uint64_t now;

	session_flush_pump(s);
	while (!done(s) && (now = s->monotonic_ns()) < deadline &&
	    session_flush_pollfd(s, &pfd)) {
		pfd.events &= mask;
		if (poll(&pfd, 1, (int)((deadline - now) / 1000000) + 1) ==
		    -1) {
			if (errno != EINTR)
				break;
			continue;
		}
		session_flush_events(s, pfd.revents & (short)(mask | POLLHUP |
		    POLLERR | POLLNVAL));
	}
}

void
session_flush_wait_room(struct session_flush *s, uint64_t deadline)
{
	session_flush_wait(s, deadline, POLLIN | POLLOUT,
	    session_flush_has_room);
}

int
session_flush_open(struct session_flush *s)
{
	database_init(&s->database_state, s->db_path);
	if (database_open(&s->database_state) == -1)
		return -1;
	if (session_flush_prepare(s) == -1) {
		session_flush_close(s);
		return -1;
	}
	return 0;
}

void
session_flush_close(struct session_flush *s)
{
	db_writer_sql_detach(&s->db_writer_sql_state);
	(void)database_close(&s->database_state);
}

int
session_flush_record(struct session_flush *s, const char *country, uint32_t asn,
    int family, enum packet_outcome outcome, unsigned int version,
    unsigned int mode)
{
	int index;
	if (!s->session_history.active)
		return 0;
	index = (int)outcome - (int)PACKET_DATA;
	if (index < 0 || index >= 5)
		return 0;
	s->session_history.delta.outcomes[index]++;
	if (outcome == PACKET_DATA && mode == 3)
		s->session_history.delta.requests++;
	if (outcome <= PACKET_PRIVATE && version >= 1 && version <= 4 &&
	    mode >= 1 && mode <= 7) {
		s->session_history.delta.versions[version]++;
		s->session_history.delta.modes[mode]++;
	}
	uint32_t hash = asn * 2654435761U ^ (uint32_t)family ^
	    ((uint32_t)(unsigned char)country[0] << 8) ^
	    (unsigned char)country[1];
	size_t slot = hash & (HISTORY_GROUP_SLOTS - 1);
	while (s->session_history.groups[slot].used) {
		struct history_group *group = &s->session_history.groups[slot];
		if (group->asn == asn && group->family == family &&
		    strcmp(group->country, country) == 0)
			break;
		slot = (slot + 1) % HISTORY_GROUP_SLOTS;
	}
	struct history_group *group = &s->session_history.groups[slot];
	if (!group->used) {
		if (s->session_history.group_count == HISTORY_GROUP_LIMIT) {
			s->session_history.errors |= 1;
			return -1;
		}
		group->used = 1;
		group->asn = asn;
		group->family = family;
		strlcpy(group->country, country, sizeof(group->country));
		s->session_history.group_count++;
	}
	group->counts.outcomes[index]++;
	if (outcome == PACKET_DATA && mode == 3)
		group->counts.requests++;
	if (outcome <= PACKET_PRIVATE && version >= 1 && version <= 4 &&
	    mode >= 1 && mode <= 7) {
		group->counts.versions[version]++;
		group->counts.modes[mode]++;
	}
	return 0;
}

static void
session_totals(struct session_flush *s, struct history_totals *totals)
{
	memset(totals, 0, sizeof(*totals));
	totals->seen = s->accounting->packet_counts.seen;
	totals->rejected = s->accounting->packet_counts.rejected;
	totals->ignored = s->accounting->packet_counts.ignored;
	totals->pre_truncated = s->accounting->packet_counts.capture_truncated;
	totals->accounted = s->accounting->packets_accounted;
	totals->account_errors = s->accounting->packets_accounting_failed;
	totals->source_errors = s->accounting->source_tracking_alloc_failures +
	    s->accounting->asn_tracking_alloc_failures;
	totals->gap_epoch = s->polls->live_polling.gap_epoch;
	totals->intervals = s->polls->live_interval_count;
	totals->interval_sum = s->polls->live_interval_sum;
	memcpy(totals->hist, s->polls->live_interval_hist,
	    sizeof(totals->hist));
}

void
session_flush_begin(struct session_flush *s, uint64_t real_us, uint64_t mono_ns)
{
	int i;
	unsigned char random[16];
	arc4random_buf(random, sizeof(random));
	memset(&s->session_history.current, 0,
	    sizeof(s->session_history.current));
	for (i = 0; i < 16; i++)
		snprintf(s->session_history.current.session + i * 2, 3, "%02x",
		    random[i]);
	s->session_history.current.minute = real_us / 60000000ULL;
	s->session_history.current.session_start_us =
	    s->session_history.current.start_us = real_us;
	s->session_history.start_mono = mono_ns;
	s->session_history.start_real = real_us;
	s->session_history.errors = 0;
	s->session_history.active = 1;
	accounting_reset_minute_sources(s->accounting);
	memset(s->session_history.groups, 0, sizeof(s->session_history.groups));
	s->session_history.group_count = 0;
	memset(&s->session_history.delta, 0, sizeof(s->session_history.delta));
	session_totals(s, &s->session_history.baseline);
	s->accounting->mem_minute = s->session_history.current.minute;
	s->session_history.carry_errors = 0;
	s->session_history.amend_minute = s->session_history.amend_errors = 0;
	s->failed_minute_set = 0;
	s->minutes_closed = s->minutes_complete = 0;
	minute_start_take(s);
}

/* The cumulative counts as the open minute begins. */
static void
minute_start_take(struct session_flush *s)
{
	struct history_minute_start *m = &s->session_history.minute_start;
	struct history_totals totals;

	session_totals(s, &totals);
	m->account_errors = totals.account_errors;
	m->source_errors = totals.source_errors;
	m->gap_epoch = totals.gap_epoch;
	m->tracking_failures = s->accounting->source_tracking_alloc_failures;
	m->limit_rejections = s->accounting->source_capacity.limit_rejections;
	s->session_history.amend_checked = 0;
}

/*
 * Marks a closed minute of the run with the next job. One amendment waits
 * at a time; another minute's marks the open minute instead.
 */
static void
history_amend(struct session_flush *s, uint64_t minute, uint64_t bits)
{
	struct history_state *h = &s->session_history;

	if (minute < h->current.session_start_us / 60000000ULL)
		return; /* before this run: no row of its own */
	if (h->amend_errors == 0 || h->amend_minute == minute) {
		h->amend_minute = minute;
		h->amend_errors |= bits;
	} else
		h->errors |= bits;
}

/* Two seconds into a minute: were drops already found in it? */
static void
minute_check_early_drops(struct session_flush *s, uint64_t real)
{
	struct history_state *h = &s->session_history;

	if (h->amend_checked || real < h->current.start_us + HISTORY_AMEND_US)
		return;
	h->amend_checked = 1;
	if (s->polls->live_polling.gap_epoch != h->minute_start.gap_epoch &&
	    h->current.minute != 0)
		history_amend(s, h->current.minute - 1, 8);
}

void
session_flush_note_gap(struct session_flush *s, uint64_t gap_ns,
    uint64_t real_us)
{
	struct history_state *h = &s->session_history;
	uint64_t began;

	if (!h->active || gap_ns <= 1000000000ULL)
		return;
	h->errors |= 64;
	began = real_us > gap_ns / 1000 ? real_us - gap_ns / 1000 : 0;
	/* It began in a minute already closed, or runs into one not open. */
	if (began / 60000000ULL < h->current.minute && h->current.minute != 0)
		history_amend(s, h->current.minute - 1, 64);
	if (real_us / 60000000ULL > h->current.minute)
		h->carry_errors |= 64;
}

/* Ends the drain started by session_flush_shutdown: the minutes left. */
static int
session_flush_cancel_pumped(struct session_flush *s)
{
	struct db_writer_queue *q = &s->db_writer_context.queue;

	q->cancel_requested = 1;
	s->db_history_tainted = 1;
	log_warnx("database shutdown timed out; interrupting SQLite");
	fprintf(stderr, "  Database drain | queued jobs=%zu | active job=%s\n",
	    q->count, s->inflight_set ? "yes" : "no");
	session_flush_discard_queued(s);
	/* The writer interrupts SQLite and answers, or is left to finish. */
	db_proc_cancel(s->proc);
	session_flush_wait(s,
	    s->monotonic_ns() + (uint64_t)DB_CANCEL_TIMEOUT_MS * 1000000ULL,
	    POLLIN, session_flush_drained);
	if (s->inflight_set) {
		db_proc_abandon(s->proc);
		db_proc_broken(s->proc);
		session_flush_complete(s, -1);
	}
	return 1;
}

/*
 * The writer process: polls it until every minute is answered, or the
 * timeout (and drain_busy_ms more while one is being written) runs out;
 * then cancels. 1 when cancelled.
 */
static int
session_flush_drain_pumped(struct session_flush *s, unsigned int timeout_ms)
{
	session_flush_wait(s,
	    s->monotonic_ns() + (uint64_t)timeout_ms * 1000000ULL,
	    POLLIN | POLLOUT, session_flush_drained);
	if (!session_flush_drained(s) && s->inflight_set &&
	    s->drain_busy_ms != 0) {
		log_info("database shutdown: still writing; waiting up to %u s "
			 "more",
		    s->drain_busy_ms / 1000);
		session_flush_wait(s,
		    s->monotonic_ns() + (uint64_t)s->drain_busy_ms * 1000000ULL,
		    POLLIN | POLLOUT, session_flush_drained);
	}
	return session_flush_drained(s) ? 0 : session_flush_cancel_pumped(s);
}

int
session_flush_shutdown(struct session_flush *s, unsigned int timeout_ms,
    struct db_writer_result *result)
{
	int cancelled;

	session_flush_request_stop(s);
	if (s->proc != NULL)
		cancelled = session_flush_drain_pumped(s, timeout_ms);
	else {
		/* Written here, each in turn; nothing to time out. */
		cancelled = 0;
		if (s->db_writer_context.queue.cancel_requested)
			session_flush_discard_queued(s);
		else
			session_flush_pump(s);
	}
	/*
	 * The queue's losses (failed writes and minutes it dropped), and the
	 * minutes that never reached it. Before 3.87.0 the latter were
	 * overwritten here, and the report said nothing was lost.
	 */
	s->db_jobs_dropped = s->db_writer_context.queue.result.discarded +
	    s->db_jobs_unqueued;
	s->db_packets_lost = s->db_writer_context.queue.result.lost_packets +
	    s->db_packets_unqueued;
	s->db_writer_context.queue.result.worker_stopped = 1;
	s->db_writer_context.queue.result.drain_complete =
	    !cancelled && s->db_writer_context.queue.count == 0;
	s->db_writer_context.queue.result.cancelled = cancelled;
	s->db_writer_context.queue.result.committed = s->flush_successes;
	s->db_writer_context.queue.result.failed = s->db_write_failures;
	s->db_writer_context.queue.result.discarded = s->db_jobs_dropped;
	s->db_writer_context.queue.result.lost_packets = s->db_packets_lost;
	s->db_writer_context.queue.result.queue_rejections =
	    s->db_queue_rejections;
	s->db_writer_context.queue.result.payload_rejections =
	    s->db_payload_rejections;
	s->db_writer_context.queue.result.queue_highwater =
	    (size_t)s->db_backlog_highwater;
	s->db_writer_context.queue.result.payload_highwater =
	    s->db_payload_highwater;
	if (result != NULL)
		*result = s->db_writer_context.queue.result;
	return cancelled ? -1 : 0;
}

/* The clock for limiting messages; tests may have none. */
static uint64_t
flush_now(const struct session_flush *s)
{
	return s->monotonic_ns != NULL ? s->monotonic_ns() : 0;
}

/*
 * The minute's period: its end, capped at the minute's boundary, and its
 * length; a wall clock out of step with the monotonic one is an error.
 */
static void
flush_job_period(struct session_flush *s, struct flush_job *job)
{
	uint64_t elapsed;
	uint64_t real = s->realtime_us(), mono = s->monotonic_ns();
	uint64_t boundary =
	    (s->session_history.current.minute + 1) * 60000000ULL;
	job->history = s->session_history.current;
	job->history.end_us = real > boundary ? boundary : real;
	if (job->history.end_us < job->history.start_us) {
		job->history.end_us = job->history.start_us;
		s->session_history.errors |= 4;
	}
	job->history.duration_us = job->history.end_us - job->history.start_us;
	elapsed = mono >= s->session_history.start_mono ?
	    (mono - s->session_history.start_mono) / 1000 :
	    0;
	uint64_t wall = real >= s->session_history.start_real ?
	    real - s->session_history.start_real :
	    0;
	if (elapsed > wall + 1000000ULL || wall > elapsed + 1000000ULL)
		s->session_history.errors |= 4;
}

/* The minute's totals: the session's now, less those at its start. */
static void
flush_job_totals(struct session_flush *s, struct flush_job *job,
    struct history_totals *totals)
{
	int h;

	session_totals(s, totals);
	job->history.totals = *totals;
#define HISTORY_DELTA(field)                                     \
	job->history.totals.field =                              \
	    totals->field >= s->session_history.baseline.field ? \
	    totals->field - s->session_history.baseline.field :  \
	    0
	HISTORY_DELTA(seen);
	HISTORY_DELTA(rejected);
	HISTORY_DELTA(ignored);
	HISTORY_DELTA(pre_truncated);
	HISTORY_DELTA(accounted);
	HISTORY_DELTA(account_errors);
	HISTORY_DELTA(source_errors);
	HISTORY_DELTA(intervals);
	for (h = 0; h < 11; h++)
		job->history.totals.hist[h] = totals->hist[h] >=
			s->session_history.baseline.hist[h] ?
		    totals->hist[h] - s->session_history.baseline.hist[h] :
		    0;
	job->history.totals.interval_sum = totals->interval_sum -
	    s->session_history.baseline.interval_sum;
#undef HISTORY_DELTA
}

/* The minute's network breakdown, copied out of the session's slots. */
static void
flush_job_groups(struct session_flush *s, struct flush_job *job)
{
	size_t g;

	if (!s->session_history.group_count)
		return;
	job->groups =
	    calloc(s->session_history.group_count, sizeof(*job->groups));
	/*
	 * Short of memory the minute is still saved, with its totals and
	 * without the network breakdown.
	 */
	if (job->groups == NULL)
		job->history.errors |= 32;
	for (g = 0; job->groups != NULL && g < HISTORY_GROUP_SLOTS; g++)
		if (s->session_history.groups[g].used)
			job->groups[job->group_count++] =
			    s->session_history.groups[g];
}

/* The session's part of the job: period, totals, errors and networks. */
static void
flush_job_history(struct session_flush *s, struct flush_job *job,
    struct history_totals *totals)
{
	const struct history_minute_start *m = &s->session_history.minute_start;

	flush_job_period(s, job);
	flush_job_totals(s, job, totals);
	/* What went wrong in this minute, not earlier in the run. */
	if (totals->account_errors != m->account_errors ||
	    totals->source_errors != m->source_errors ||
	    totals->gap_epoch != m->gap_epoch)
		s->session_history.errors |= 8;
	if (s->accounting->source_tracking_alloc_failures !=
		m->tracking_failures ||
	    s->accounting->source_capacity.limit_rejections !=
		m->limit_rejections)
		s->session_history.errors |= HISTORY_ERROR_SOURCE_TRACKING;
	job->history.errors = s->session_history.errors;
	job->history.amend_minute = s->session_history.amend_minute;
	job->history.amend_errors = s->session_history.amend_errors;
	job->history.closed =
	    s->session_history.closing || s->session_history.shutdown;
	job->history.session_closed = s->session_history.shutdown;
	job->history.protocol = s->session_history.delta;
	flush_job_groups(s, job);
}

/*
 * The minute's address rows, projected for the writer: from the list of
 * addresses active this minute, or, when that list could not grow, from
 * a pass over every address.
 */
static void
flush_job_sources(struct session_flush *s, struct flush_job *job)
{
	struct accounting *a = s->accounting;
	struct source_cursor cursor;
	struct live_source *src;
	size_t j;

	if (!a->active_minute_tracking_failed)
		job->source_count = a->active_minute_count;
	else {
		cursor = source_store_cursor(&a->live_source_store);
		while ((src = source_census_next(&cursor)) != NULL)
			if (src->minute == a->mem_minute)
				job->source_count++;
	}
	if (job->source_count != 0) {
		job->persist_rows =
		    calloc(job->source_count, sizeof(*job->persist_rows));
		/*
		 * Short of memory the minute is still saved without its
		 * address rows; its coverage records that.
		 */
		if (job->persist_rows == NULL)
			job->history.errors |= 32;
	}
	job->source_count = 0;
	if (job->persist_rows == NULL)
		return;
	if (!a->active_minute_tracking_failed) {
		for (j = 0; j < a->active_minute_count; j++) {
			source_persist_project(&job->persist_rows[j],
			    a->active_minute_sources[j]);
			job->source_count++;
		}
		return;
	}
	cursor = source_store_cursor(&a->live_source_store);
	while ((src = source_census_next(&cursor)) != NULL)
		if (src->minute == a->mem_minute)
			source_persist_project(
			    &job->persist_rows[job->source_count++], src);
}

/*
 * Whether the queue takes the job: not when full, stopping or cancelled,
 * nor when the job's bytes would pass the payload limit. A refusal is
 * counted and logged, the job freed and the counters kept: -1.
 */
static int
flush_job_room(struct session_flush *s, struct flush_job *job,
    uint64_t packets)
{
	static struct log_limit limit;
	const struct db_writer_queue *q = &s->db_writer_context.queue;
	int oversize = job->payload_bytes > DB_PAYLOAD_BYTE_LIMIT -
		(q->queued_bytes > DB_PAYLOAD_BYTE_LIMIT - q->active_bytes ?
			DB_PAYLOAD_BYTE_LIMIT :
			q->queued_bytes + q->active_bytes);

	if (q->count != DB_QUEUE_CAPACITY && !q->stop_requested &&
	    !q->cancel_requested && !oversize)
		return 0;
	s->db_queue_rejections++;
	if (oversize)
		s->db_payload_rejections++;
	s->session_history.errors |= 16;
	db_writer_job_destroy(job);
	log_limited(&limit, flush_now(s),
	    "enqueue rejected minute=%llu packets=%llu; counters retained",
	    (unsigned long long)s->accounting->mem_minute,
	    (unsigned long long)packets);
	return -1;
}

/* A queued minute: the highwater marks, then the counters start over. */
static void
flush_job_queued(struct session_flush *s, const struct history_totals *totals)
{
	if (s->db_writer_context.queue.payload_highwater >
	    s->db_payload_highwater)
		s->db_payload_highwater =
		    s->db_writer_context.queue.payload_highwater;
	if (s->db_writer_context.queue.count > s->db_backlog_highwater)
		s->db_backlog_highwater = s->db_writer_context.queue.count;
	if (s->proc != NULL)
		session_flush_pump(s);
	memset(s->accounting->mem, 0, sizeof(s->accounting->mem));
	memset(s->accounting->mem_country_index, 0,
	    sizeof(s->accounting->mem_country_index));
	if (s->session_history.active) {
		s->session_history.baseline = *totals;
		memset(&s->session_history.delta, 0,
		    sizeof(s->session_history.delta));
		memset(s->session_history.groups, 0,
		    sizeof(s->session_history.groups));
		s->session_history.group_count = 0;
	}
}

int
session_flush_enqueue(struct session_flush *s, int persist_sources)
{
	struct flush_job job;
	struct history_totals totals;
	uint64_t packets = 0;
	size_t i;
	int submit_result;
	memset(&job, 0, sizeof(job));
	job.minute = s->accounting->mem_minute;
	job.persist_sources = persist_sources;
	for (i = 0; i < NCOUNTRY; i++) {
		job.countries[i] = s->accounting->mem[i];
		packets += s->accounting->mem[i].total;
	}
	job.packets = packets;
	if (s->session_history.active)
		flush_job_history(s, &job, &totals);
	if (persist_sources)
		flush_job_sources(s, &job);
	job.payload_bytes = sizeof(job) +
	    job.source_count * sizeof(*job.persist_rows) +
	    job.group_count * sizeof(*job.groups);
	if (flush_job_room(s, &job, packets) == -1)
		return -1;
	submit_result =
	    db_writer_queue_enqueue(&s->db_writer_context.queue, &job);
	if (submit_result != DB_SUBMIT_OK) {
		if (submit_result == DB_SUBMIT_BYTE_FULL ||
		    submit_result == DB_SUBMIT_OVERSIZE)
			s->db_payload_rejections++;
		else
			s->db_queue_rejections++;
		db_writer_job_destroy(&job);
		return -1;
	}
	flush_job_queued(s, &totals);
	/* The amendment goes with this job. */
	if (job.history.amend_errors != 0 &&
	    job.history.amend_minute == s->session_history.amend_minute)
		s->session_history.amend_minute =
		    s->session_history.amend_errors = 0;
	return 0;
}

void
session_flush_discard(struct session_flush *s)
{
	static struct log_limit limit;
	uint64_t packets;
	int i;
	packets = 0;
	for (i = 0; i < NCOUNTRY; i++)
		packets += s->accounting->mem[i].total;
	s->db_jobs_dropped++;
	s->db_packets_lost += packets;
	s->db_jobs_unqueued++;
	s->db_packets_unqueued += packets;
	s->session_history.errors |= 16;
	log_limited(&limit, flush_now(s),
	    "LOST minute=%llu unsaved accounted packets=%llu; no complete "
	    "marker",
	    (unsigned long long)s->accounting->mem_minute,
	    (unsigned long long)packets);
	memset(s->accounting->mem, 0, sizeof(s->accounting->mem));
	memset(s->accounting->mem_country_index, 0,
	    sizeof(s->accounting->mem_country_index));
	memset(s->session_history.groups, 0, sizeof(s->session_history.groups));
	s->session_history.group_count = 0;
	memset(&s->session_history.delta, 0, sizeof(s->session_history.delta));
	session_totals(s, &s->session_history.baseline);
}

void
session_flush_advance(struct session_flush *s, uint64_t real, uint64_t mono)
{
	uint64_t next;
	if (!s->session_history.active)
		return;
	if (real / 60000000ULL == s->session_history.current.minute) {
		minute_check_early_drops(s, real);
		return;
	}
	next = real / 60000000ULL;
	s->session_history.closing = 1;
	if (session_flush_enqueue(s, 1) == -1)
		session_flush_discard(s);
	accounting_reset_minute_sources(s->accounting);
	s->session_history.closing = 0;
	/* The closed minute's bits went with it; a pause that ran on stays. */
	s->session_history.errors = s->session_history.carry_errors;
	s->session_history.carry_errors = 0;
	if (next != s->session_history.current.minute + 1)
		s->session_history.errors |= 4;
	s->session_history.current.minute = s->accounting->mem_minute = next;
	s->session_history.current.start_us = next * 60000000ULL;
	s->session_history.start_real = real;
	s->session_history.start_mono = mono;
	minute_start_take(s);
	/*
	 * Continuous capture spans the boundary; startup/shutdown remain
	 * partial.
	 */
}

int
session_flush_counters(struct session_flush *s, int persist_sources)
{
	if (s->accounting->mem_minute == 0)
		return 0;
	s->flush_attempts++;
	if (session_flush_enqueue(s, persist_sources) == -1) {
		s->flush_failures++;
		return -1;
	}
	s->last_flush = (uint64_t)s->wall();
	return 0;
}
