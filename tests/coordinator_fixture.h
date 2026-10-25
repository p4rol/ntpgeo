#ifndef NTPGEO_COORDINATOR_FIXTURE_H
#define NTPGEO_COORDINATOR_FIXTURE_H

#include <sys/wait.h>

/* Test-only helpers for the coordinator tests (coordinator.h). Each helper
 * calls the production module directly (db_writer_sql, database, analysis);
 * none of this code exists in the application binary. */

static int __attribute__((unused))
db_exec(const char *sql)
{
	return database_exec(&history_session.database_state, sql);
}

static int __attribute__((unused))
db_write_job(struct flush_job *job)
{
	if (session_flush_prepare(&history_session) == -1) return -1;
	return db_writer_sql_write_job(&history_session.db_writer_sql_state, job);
}

static int __attribute__((unused))
purge_old(void)
{
	uint64_t now = now_minute();
	uint64_t cutoff = now > RETENTION_MINUTES ? now - RETENTION_MINUTES : 0;
	if (session_flush_prepare(&history_session) == -1) return -1;
	return db_writer_sql_purge(&history_session.db_writer_sql_state, cutoff);
}

static int __attribute__((unused))
db_source_minute(const struct live_source *src)
{
	struct source_persist_row row;
	source_persist_project(&row, src);
	if (session_flush_prepare(&history_session) == -1) return -1;
	return db_writer_sql_source_minute_row(&history_session.db_writer_sql_state, &row);
}

static int __attribute__((unused))
db_source_history(const char *session, const struct live_source *src)
{
	struct source_persist_row row;
	source_persist_project(&row, src);
	if (session_flush_prepare(&history_session) == -1) return -1;
	return db_writer_sql_source_history_row(&history_session.db_writer_sql_state, session, &row);
}

static int __attribute__((unused))
db_source_interval_schema(void)
{
	return database_source_interval_schema(&history_session.database_state);
}

/* Fixtures own unpublished heap snapshots directly. */
static void __attribute__((unused))
analysis_result_free(struct analysis_result *result)
{
	if (result == NULL) return;
	free(result->sources); free(result->asns); free(result);
}

/* Sandboxed reports pledge the calling process, so run them in a child: the
 * pledge stays there, and a forbidden system call fails the test by killing
 * only the child. Output goes wherever stdout already points. */
/* Read-only reopen of the coordinator database, as the report commands do. */
static int __attribute__((unused))
db_open_readonly(void)
{
	database_init(&history_session.database_state, options.db_path);
	return database_open_readonly(&history_session.database_state);
}

static int __attribute__((unused))
sandboxed_population(int hours)
{
	const struct report_context reports = report_context_from_options();
	int status;
	pid_t pid;
	fflush(stdout);
	if ((pid = fork()) == -1) return -1;
	if (pid == 0) {
		int rc = report_population(&reports, hours);
		fflush(stdout);
		_exit(rc);
	}
	while (waitpid(pid, &status, 0) == -1)
		if (errno != EINTR) return -1;
	return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

/* In-process packet path for fixtures that feed raw frames: parse here and
 * apply through the same accounting the capture process records use. */
static enum packet_outcome __attribute__((unused))
packet_apply(const struct pcap_pkthdr *h, const u_char *p)
{
	struct packet_parse r;
	if (h == NULL || p == NULL || !capture_io_is_open(&capture_state.io)) {
		accounting.packet_counts.link++;
		return PACKET_REJECT;
	}
	accounting.packet_timestamp = (double)h->ts.tv_sec + (double)h->ts.tv_usec / 1000000.0;
	(void)packet_parse(capture_io_datalink(&capture_state.io), p, h->caplen, h->len, &r);
	return accounting_apply(&accounting, &r);
}

static void __attribute__((unused))
packet_cb(u_char *user, const struct pcap_pkthdr *h, const u_char *p)
{
	struct timespec delivered;
	int late = 0;
	(void)user;
	if (h != NULL && coordinator_clock.gettime(CLOCK_REALTIME, &delivered) == 0)
		late = capture_session_lag(&capture_state, (double)delivered.tv_sec + (double)delivered.tv_nsec / 1000000000.0,
		    (double)h->ts.tv_sec + (double)h->ts.tv_usec / 1000000.0);
	owned_lock_acquire(&state_lock);
	polls.packet_poll_late = late;
	packet_begin(h != NULL && h->caplen < h->len);
	accounting_finish_packet(&accounting, packet_apply(h, p));
	owned_lock_release(&state_lock);
}

/* One production analysis iteration on a fixture-owned thread. */
static pthread_t analysis_thread __attribute__((unused));

static void * __attribute__((unused))
analysis_once(void *arg)
{
	(void)arg;
	if (analysis_bridge_prepare(&analysis_state) != 0) return &analysis_state.analysis_runtime_state;
	return analysis_runtime_iteration(&analysis_state.analysis_runtime_state) < 0 ? &analysis_state.analysis_runtime_state : NULL;
}

/* White-box tests call lock-requiring coordinator functions directly. These
 * wrappers take state_lock around each call, so the assertions inside the
 * functions hold in tests exactly as in production. The macros apply only to
 * the test code after this header; ntpgeo.c is already compiled above. */
static int __attribute__((unused))
locked_enqueue_flush(struct session_flush *s, int persist)
{
	owned_lock_acquire(&state_lock);
	int rc = (session_flush_enqueue)(s, persist);
	owned_lock_release(&state_lock);
	return rc;
}

static int __attribute__((unused))
locked_flush_counters(struct session_flush *s, int persist)
{
	owned_lock_acquire(&state_lock);
	int rc = (session_flush_counters)(s, persist);
	owned_lock_release(&state_lock);
	return rc;
}

static int __attribute__((unused))
locked_history_record(struct session_flush *s, const char *country, uint32_t asn, int family,
    enum packet_outcome outcome, unsigned int version, unsigned int mode)
{
	owned_lock_acquire(&state_lock);
	int rc = (session_flush_record)(s, country, asn, family, outcome, version, mode);
	owned_lock_release(&state_lock);
	return rc;
}

static void __attribute__((unused))
locked_phase4_copy(struct accounting *a, struct phase4_stats *copy)
{
	owned_lock_acquire(&state_lock);
	(accounting_phase4_copy)(a, copy);
	owned_lock_release(&state_lock);
}

static void __attribute__((unused))
locked_track_source(struct accounting *a, const struct sockaddr *sa, const char *country, time_t seen,
    int request, unsigned int version)
{
	owned_lock_acquire(&state_lock);
	(accounting_track_source)(a, sa, country, seen, request, version);
	owned_lock_release(&state_lock);
}

#define session_flush_enqueue(...) locked_enqueue_flush(__VA_ARGS__)
#define session_flush_counters(...) locked_flush_counters(__VA_ARGS__)
#define session_flush_record(...) locked_history_record(__VA_ARGS__)
#define accounting_phase4_copy(...) locked_phase4_copy(__VA_ARGS__)
#define accounting_track_source(...) locked_track_source(__VA_ARGS__)

#endif
