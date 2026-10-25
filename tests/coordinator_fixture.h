#ifndef NTPGEO_COORDINATOR_FIXTURE_H
#define NTPGEO_COORDINATOR_FIXTURE_H

#include <sys/wait.h>

/* Test-only helpers for white-box tests that include ntpgeo.c. Each helper
 * calls the production module directly (db_writer_sql, database, analysis);
 * none of this code exists in the application binary. */

static int __attribute__((unused))
db_exec(const char *sql)
{
	db_status_sync();
	return database_exec(&database_state, sql);
}

static int __attribute__((unused))
db_write_job(struct flush_job *job)
{
	if (db_writer_ensure_prepared() == -1) return -1;
	return db_writer_sql_write_job(&db_writer_sql_state, job);
}

static int __attribute__((unused))
purge_old(void)
{
	uint64_t now = now_minute();
	uint64_t cutoff = now > RETENTION_MINUTES ? now - RETENTION_MINUTES : 0;
	if (db_writer_ensure_prepared() == -1) return -1;
	return db_writer_sql_purge(&db_writer_sql_state, cutoff);
}

static int __attribute__((unused))
db_source_minute(const struct live_source *src)
{
	struct source_persist_row row;
	source_persist_project(&row, src);
	if (db_writer_ensure_prepared() == -1) return -1;
	return db_writer_sql_source_minute_row(&db_writer_sql_state, &row);
}

static int __attribute__((unused))
db_source_history(const char *session, const struct live_source *src)
{
	struct source_persist_row row;
	source_persist_project(&row, src);
	if (db_writer_ensure_prepared() == -1) return -1;
	return db_writer_sql_source_history_row(&db_writer_sql_state, session, &row);
}

static int __attribute__((unused))
db_source_interval_schema(void)
{
	db_status_sync();
	return database_source_interval_schema(&database_state);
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
static int __attribute__((unused))
sandboxed_report(int hours, int limit, int (*report)(int, int))
{
	int status;
	pid_t pid;
	fflush(stdout);
	if ((pid = fork()) == -1) return -1;
	if (pid == 0) {
		int rc = report(hours, limit);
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
	if (h == NULL || p == NULL || !capture_io_is_open(&capture_io)) {
		malformed_link++;
		return PACKET_REJECT;
	}
	packet_timestamp = (double)h->ts.tv_sec + (double)h->ts.tv_usec / 1000000.0;
	(void)packet_parse(capture_io_datalink(&capture_io), p, h->caplen, h->len, &r);
	return packet_apply_result(&r);
}

static void __attribute__((unused))
packet_cb(u_char *user, const struct pcap_pkthdr *h, const u_char *p)
{
	struct timespec delivered;
	(void)user;
	if (h != NULL && clock_gettime(CLOCK_REALTIME, &delivered) == 0)
		packet_lag((double)delivered.tv_sec + (double)delivered.tv_nsec / 1000000000.0,
		    (double)h->ts.tv_sec + (double)h->ts.tv_usec / 1000000.0);
	else
		packet_poll_late = 0;
	pthread_mutex_lock(&state_lock);
	packet_begin(h != NULL && h->caplen < h->len);
	packet_finish(packet_apply(h, p));
	pthread_mutex_unlock(&state_lock);
}

/* One production analysis iteration on a fixture-owned thread. */
static pthread_t analysis_thread __attribute__((unused));

static void * __attribute__((unused))
analysis_once(void *arg)
{
	(void)arg;
	if (analysis_runtime_prepare() != 0) return &analysis_runtime_state;
	return analysis_runtime_iteration(&analysis_runtime_state) < 0 ? &analysis_runtime_state : NULL;
}

#endif
