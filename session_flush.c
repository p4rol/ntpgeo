#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "db_proc.h"
#include "session_flush.h"
#include "source_persist.h"
#include "log.h"

static void session_status_sync(struct session_flush *);
static void session_totals(struct session_flush *, struct history_totals *)
    REQUIRES(state_lock);

void
session_flush_request_stop(struct session_flush *s)
{
	ts_mutex_lock(&s->db_writer_context.queue.lock);
	s->db_writer_context.queue.stop_requested = 1;
	pthread_cond_broadcast(&s->db_writer_context.queue.condition);
	ts_mutex_unlock(&s->db_writer_context.queue.lock);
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
	ts_mutex_lock(&s->db_writer_context.queue.lock);
	losses->dropped = s->db_jobs_dropped;
	losses->lost_packets = s->db_packets_lost;
	losses->write_failures = s->db_write_failures;
	ts_mutex_unlock(&s->db_writer_context.queue.lock);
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

int
session_flush_process(void *context, struct flush_job *job)
{
	struct timespec start, end;
	struct session_flush *s = context;
	struct db_writer_sql_losses losses;
	int result;
	clock_gettime(CLOCK_MONOTONIC, &start);
	if (s->proc != NULL) {
		session_loss_snapshot(s, &losses);
		result = db_proc_process(s->proc, job, &losses,
		    atomic_load(&s->db_history_tainted));
		atomic_store(&s->db_oldest_minute, s->proc->oldest_minute);
		atomic_store(&s->db_purge_behind, s->proc->purge_behind);
	} else {
		result = session_flush_prepare(s) == -1 ?
		    -1 :
		    db_writer_sql_process(&s->db_writer_sql_state, job);
		if (s->db_writer_sql_state.database != NULL)
			db_writer_sql_oldest(&s->db_writer_sql_state);
		atomic_store(&s->db_oldest_minute,
		    s->db_writer_sql_state.oldest_minute);
		atomic_store(&s->db_purge_behind,
		    s->db_writer_sql_state.purge_behind);
	}
	clock_gettime(CLOCK_MONOTONIC, &end);
	ts_mutex_lock(&s->db_writer_context.queue.lock);
	s->db_last_flush_ms = (uint64_t)((end.tv_sec - start.tv_sec) * 1000 +
	    (end.tv_nsec - start.tv_nsec) / 1000000);
	if (s->db_last_flush_ms > s->db_flush_highwater_ms)
		s->db_flush_highwater_ms = s->db_last_flush_ms;
	if (result == -1) {
		s->flush_failures++;
		s->db_write_failures++;
		s->db_jobs_dropped++;
		s->db_packets_lost += job->packets;
		s->db_history_tainted = 1;
	} else {
		s->flush_successes++;
	}
	ts_mutex_unlock(&s->db_writer_context.queue.lock);
	if (result == -1)
		diagnostic_emit(s->diagnostics,
		    "ntpgeo: asynchronous flush failed minute=%llu",
		    (unsigned long long)job->minute);
	return result;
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
	assert_state_locked();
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
}

/* Waits, holding lock (the queue's), until the writer exits or deadline. */
static void
session_flush_wait_worker(struct session_flush *s, struct ts_mutex *lock,
    uint64_t deadline) REQUIRES(lock)
{
	while (!s->db_writer_context.queue.worker_exited &&
	    s->monotonic_ns() < deadline) {
		ts_mutex_unlock(lock);
		sqlite3_sleep(5);
		ts_mutex_lock(lock);
	}
}

/*
 * After the drain timeout: more time, drain_busy_ms, while the writer is
 * still writing a job, such as a large final minute.
 */
static void
session_flush_wait_busy(struct session_flush *s, struct ts_mutex *lock)
    REQUIRES(lock)
{
	if (s->db_writer_context.queue.worker_exited ||
	    !s->db_writer_context.queue.worker_busy || s->drain_busy_ms == 0)
		return;
	log_info("database shutdown: still writing; waiting up to %u s more",
	    s->drain_busy_ms / 1000);
	session_flush_wait_worker(s, lock,
	    s->monotonic_ns() + (uint64_t)s->drain_busy_ms * 1000000ULL);
}

int
session_flush_shutdown(struct session_flush *s, unsigned int timeout_ms,
    struct db_writer_result *result)
{
	uint64_t deadline;
	session_flush_request_stop(s);
	if (!s->db_writer_context.queue.worker_started &&
	    !s->db_writer_context.queue.worker_started) {
		if (result != NULL)
			*result = s->db_writer_context.queue.result;
		return 0;
	}
	deadline = s->monotonic_ns() + (uint64_t)timeout_ms * 1000000ULL;
	ts_mutex_lock(&s->db_writer_context.queue.lock);
	session_flush_wait_worker(s, &s->db_writer_context.queue.lock,
	    deadline);
	session_flush_wait_busy(s, &s->db_writer_context.queue.lock);
	int cancelled = !s->db_writer_context.queue.worker_exited;
	if (cancelled) {
		s->db_writer_context.queue.cancel_requested = 1;
		s->db_history_tainted = 1;
		log_warnx("database shutdown timed out; interrupting "
			  "SQLite");
		fprintf(stderr,
		    "  Database drain | queued jobs=%zu | active job=%s\n",
		    s->db_writer_context.queue.count,
		    s->db_writer_context.queue.worker_busy ? "yes" : "no");
		if (s->proc != NULL)
			db_proc_cancel(s->proc);
		else
			(void)db_writer_sql_interrupt(&s->db_writer_sql_state);
		pthread_cond_broadcast(&s->db_writer_context.queue.condition);
		session_flush_wait_worker(s, &s->db_writer_context.queue.lock,
		    s->monotonic_ns() +
			(uint64_t)DB_CANCEL_TIMEOUT_MS * 1000000ULL);
		if (!s->db_writer_context.queue.worker_exited &&
		    s->proc != NULL) {
			/*
			 * The writer process is stuck in I/O: stop waiting for
			 * it; it exits by itself when the I/O returns.
			 */
			db_proc_abandon(s->proc);
			session_flush_wait_worker(s,
			    &s->db_writer_context.queue.lock,
			    s->monotonic_ns() +
				(uint64_t)DB_CANCEL_TIMEOUT_MS * 1000000ULL);
		}
		if (!s->db_writer_context.queue.worker_exited) {
			log_warnx(
			    "SQLite did not exit after cancellation "
			    "(possible kernel I/O stall); terminating without "
			    "unsafe cleanup");
			_exit(1);
		}
	}
	ts_mutex_unlock(&s->db_writer_context.queue.lock);
	db_writer_join(&s->db_writer_context.queue);
	s->db_writer_context.queue.worker_started = 0;
	s->db_jobs_dropped = s->db_writer_context.queue.result.discarded;
	s->db_packets_lost = s->db_writer_context.queue.result.lost_packets;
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

int
session_flush_enqueue(struct session_flush *s, int persist_sources)
{
	struct flush_job job;
	assert_state_locked();
	uint64_t packets = 0;
	size_t i;
	memset(&job, 0, sizeof(job));
	job.minute = s->accounting->mem_minute;
	job.persist_sources = persist_sources;
	for (i = 0; i < NCOUNTRY; i++) {
		job.countries[i] = s->accounting->mem[i];
		packets += s->accounting->mem[i].total;
	}
	job.packets = packets;
	struct history_totals totals;
	if (s->session_history.active) {
		uint64_t elapsed;
		int h;
		uint64_t real = s->realtime_us(), mono = s->monotonic_ns();
		uint64_t boundary =
		    (s->session_history.current.minute + 1) * 60000000ULL;
		job.history = s->session_history.current;
		job.history.end_us = real > boundary ? boundary : real;
		if (job.history.end_us < job.history.start_us) {
			job.history.end_us = job.history.start_us;
			s->session_history.errors |= 4;
		}
		job.history.duration_us =
		    job.history.end_us - job.history.start_us;
		elapsed = mono >= s->session_history.start_mono ?
		    (mono - s->session_history.start_mono) / 1000 :
		    0;
		uint64_t wall = real >= s->session_history.start_real ?
		    real - s->session_history.start_real :
		    0;
		if (elapsed > wall + 1000000ULL || wall > elapsed + 1000000ULL)
			s->session_history.errors |= 4;
		session_totals(s, &totals);
		job.history.totals = totals;
#define HISTORY_DELTA(field)                                    \
	job.history.totals.field =                              \
	    totals.field >= s->session_history.baseline.field ? \
	    totals.field - s->session_history.baseline.field :  \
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
			job.history.totals.hist[h] = totals.hist[h] >=
				s->session_history.baseline.hist[h] ?
			    totals.hist[h] -
				s->session_history.baseline.hist[h] :
			    0;
		job.history.totals.interval_sum = totals.interval_sum -
		    s->session_history.baseline.interval_sum;
#undef HISTORY_DELTA
		if (totals.account_errors || totals.source_errors ||
		    totals.gap_epoch)
			s->session_history.errors |= 8;
		if (!source_tracking_complete(
			s->accounting->source_tracking_alloc_failures,
			s->accounting->source_capacity.limit_rejections))
			s->session_history.errors |=
			    HISTORY_ERROR_SOURCE_TRACKING;
		job.history.errors = s->session_history.errors;
		job.history.closed =
		    s->session_history.closing || s->session_history.shutdown;
		job.history.session_closed = s->session_history.shutdown;
		job.history.protocol = s->session_history.delta;
		if (s->session_history.group_count) {
			size_t g;
			job.groups = calloc(s->session_history.group_count,
			    sizeof(*job.groups));
			/*
			 * Short of memory the minute is still saved, with
			 * its totals and without the network breakdown.
			 */
			if (job.groups == NULL)
				job.history.errors |= 32;
			for (g = 0;
			    job.groups != NULL && g < HISTORY_GROUP_SLOTS; g++)
				if (s->session_history.groups[g].used)
					job.groups[job.group_count++] =
					    s->session_history.groups[g];
		}
	}
	if (persist_sources) {
		if (!s->accounting->active_minute_tracking_failed)
			job.source_count = s->accounting->active_minute_count;
		else {
			struct source_cursor cursor = source_store_cursor(
			    &s->accounting->live_source_store);
			struct live_source *src;
			while ((src = source_census_next(&cursor)) != NULL)
				if (src->minute == s->accounting->mem_minute)
					job.source_count++;
		}
		if (job.source_count != 0) {
			job.persist_rows =
			    calloc(job.source_count, sizeof(*job.persist_rows));
			/*
			 * Short of memory the minute is still saved without
			 * its address rows; its coverage records that.
			 */
			if (job.persist_rows == NULL)
				job.history.errors |= 32;
		}
		job.source_count = 0;
		if (job.persist_rows != NULL &&
		    !s->accounting->active_minute_tracking_failed) {
			size_t j;
			for (j = 0; j < s->accounting->active_minute_count;
			    j++) {
				source_persist_project(&job.persist_rows[j],
				    s->accounting->active_minute_sources[j]);
				job.source_count++;
			}
		} else if (job.persist_rows != NULL) {
			struct source_cursor cursor = source_store_cursor(
			    &s->accounting->live_source_store);
			struct live_source *src;
			job.source_count = 0;
			while ((src = source_census_next(&cursor)) != NULL)
				if (src->minute == s->accounting->mem_minute)
					source_persist_project(
					    &job.persist_rows[job
						    .source_count++],
					    src);
		}
	}
	job.payload_bytes = sizeof(job) +
	    job.source_count * sizeof(*job.persist_rows) +
	    job.group_count * sizeof(*job.groups);
	ts_mutex_lock(&s->db_writer_context.queue.lock);
	if (s->db_writer_context.queue.count == DB_QUEUE_CAPACITY ||
	    s->db_writer_context.queue.stop_requested ||
	    s->db_writer_context.queue.cancel_requested ||
	    job.payload_bytes > DB_PAYLOAD_BYTE_LIMIT -
		    (s->db_writer_context.queue.queued_bytes >
				DB_PAYLOAD_BYTE_LIMIT -
				    s->db_writer_context.queue.active_bytes ?
			    DB_PAYLOAD_BYTE_LIMIT :
			    s->db_writer_context.queue.queued_bytes +
				s->db_writer_context.queue.active_bytes)) {
		s->db_queue_rejections++;
		if (job.payload_bytes > DB_PAYLOAD_BYTE_LIMIT -
			(s->db_writer_context.queue.queued_bytes >
				    DB_PAYLOAD_BYTE_LIMIT -
					s->db_writer_context.queue
					    .active_bytes ?
				DB_PAYLOAD_BYTE_LIMIT :
				s->db_writer_context.queue.queued_bytes +
				    s->db_writer_context.queue.active_bytes))
			s->db_payload_rejections++;
		s->session_history.errors |= 16;
		ts_mutex_unlock(&s->db_writer_context.queue.lock);
		db_writer_job_destroy(&job);
		log_warnx("enqueue rejected minute=%llu packets=%llu; "
			  "counters retained",
		    (unsigned long long)s->accounting->mem_minute,
		    (unsigned long long)packets);
		return -1;
	}
	int submit_result =
	    db_writer_queue_enqueue(&s->db_writer_context.queue, &job);
	if (submit_result != DB_SUBMIT_OK) {
		if (submit_result == DB_SUBMIT_BYTE_FULL ||
		    submit_result == DB_SUBMIT_OVERSIZE)
			s->db_payload_rejections++;
		else
			s->db_queue_rejections++;
		ts_mutex_unlock(&s->db_writer_context.queue.lock);
		db_writer_job_destroy(&job);
		return -1;
	}
	if (s->db_writer_context.queue.payload_highwater >
	    s->db_payload_highwater)
		s->db_payload_highwater =
		    s->db_writer_context.queue.payload_highwater;
	if (s->db_writer_context.queue.count > s->db_backlog_highwater)
		s->db_backlog_highwater = s->db_writer_context.queue.count;
	pthread_cond_signal(&s->db_writer_context.queue.condition);
	ts_mutex_unlock(&s->db_writer_context.queue.lock);
	memset(s->accounting->mem, 0, sizeof(s->accounting->mem));
	memset(s->accounting->mem_country_index, 0,
	    sizeof(s->accounting->mem_country_index));
	if (s->session_history.active) {
		s->session_history.baseline = totals;
		memset(&s->session_history.delta, 0,
		    sizeof(s->session_history.delta));
		memset(s->session_history.groups, 0,
		    sizeof(s->session_history.groups));
		s->session_history.group_count = 0;
	}
	return 0;
}

void
session_flush_discard(struct session_flush *s)
{
	uint64_t packets;
	int i;
	assert_state_locked();
	packets = 0;
	for (i = 0; i < NCOUNTRY; i++)
		packets += s->accounting->mem[i].total;
	ts_mutex_lock(&s->db_writer_context.queue.lock);
	s->db_jobs_dropped++;
	s->db_packets_lost += packets;
	ts_mutex_unlock(&s->db_writer_context.queue.lock);
	s->session_history.errors |= 16;
	log_warnx("LOST minute=%llu unsaved accounted packets=%llu; no "
		  "complete marker",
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
	assert_state_locked();
	if (!s->session_history.active ||
	    real / 60000000ULL == s->session_history.current.minute)
		return;
	next = real / 60000000ULL;
	s->session_history.closing = 1;
	if (session_flush_enqueue(s, 1) == -1)
		session_flush_discard(s);
	accounting_reset_minute_sources(s->accounting);
	s->session_history.closing = 0;
	if (next != s->session_history.current.minute + 1)
		s->session_history.errors |= 4;
	s->session_history.current.minute = s->accounting->mem_minute = next;
	s->session_history.current.start_us = next * 60000000ULL;
	s->session_history.start_real = real;
	s->session_history.start_mono = mono;
	/*
	 * Continuous capture spans the boundary; startup/shutdown remain
	 * partial.
	 */
}

int
session_flush_counters(struct session_flush *s, int persist_sources)
{
	assert_state_locked();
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
