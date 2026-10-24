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
