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
#ifndef NTPGEO_COORDINATOR_FIXTURE_H
#define NTPGEO_COORDINATOR_FIXTURE_H

#include <sys/wait.h>

/*
 * Test-only helpers for the coordinator tests (coordinator.h). Each helper
 * calls the production module directly (db_writer_sql, database, analysis);
 * none of this code exists in the application binary.
 */

static int __attribute__((unused))
db_exec(const char *sql)
{
	return database_exec(&history_session.database_state, sql);
}

static int __attribute__((unused))
db_write_job(struct flush_job *job)
{
	if (session_flush_prepare(&history_session) == -1)
		return -1;
	return db_writer_sql_write_job(&history_session.db_writer_sql_state,
	    job);
}

static int __attribute__((unused))
purge_old(void)
{
	uint64_t now = now_minute();
	uint64_t cutoff = now > RETENTION_MINUTES ? now - RETENTION_MINUTES : 0;
	if (session_flush_prepare(&history_session) == -1)
		return -1;
	return db_writer_sql_purge(&history_session.db_writer_sql_state,
	    cutoff);
}

static int __attribute__((unused))
db_source_history(const char *session, const struct live_source *src)
{
	struct source_persist_row row;
	source_persist_project(&row, src);
	if (session_flush_prepare(&history_session) == -1)
		return -1;
	return db_writer_sql_source_history_row(&history_session
						    .db_writer_sql_state,
	    session, &row);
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
	if (result == NULL)
		return;
	free(result->sources);
	free(result->asns);
	free(result->clouds);
	free(result->cloud_nondata);
	free(result->cloud_countries);
	free(result->cloud_regions);
	free(result);
}

/*
 * Sandboxed reports pledge the calling process, so run them in a child: the
 * pledge stays there, and a forbidden system call fails the test by killing
 * only the child. Output goes wherever stdout already points.
 */
/* Read-only reopen of the coordinator database, as the report commands do. */
static int __attribute__((unused))
db_open_readonly(void)
{
	database_init(&history_session.database_state, options.db_path);
	return database_open_readonly(&history_session.database_state);
}

/* ntpgeo stats WINDOW in a child, which the report sandbox confines. */
static int __attribute__((unused))
sandboxed_stats(const char *window)
{
	const struct report_context reports = report_context_from_options();
	int status;
	pid_t pid;
	fflush(stdout);
	if ((pid = fork()) == -1)
		return -1;
	if (pid == 0) {
		int rc = report_stats(&reports, window);
		fflush(stdout);
		_exit(rc);
	}
	while (waitpid(pid, &status, 0) == -1)
		if (errno != EINTR)
			return -1;
	return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

/*
 * In-process packet path for fixtures that feed raw frames: parse here and
 * apply through the same accounting the capture process records use.
 */
static enum packet_outcome __attribute__((unused))
packet_apply(const struct pcap_pkthdr *h, const u_char *p)
{
	struct packet_parse r;
	if (h == NULL || p == NULL || !capture_io_is_open(&capture_state.io)) {
		accounting.packet_counts.link++;
		return PACKET_REJECT;
	}
	accounting.packet_timestamp =
	    (double)h->ts.tv_sec + (double)h->ts.tv_usec / 1000000.0;
	(void)packet_parse(capture_io_datalink(&capture_state.io), p, h->caplen,
	    h->len, &r);
	return accounting_apply(&accounting, &r);
}

static void __attribute__((unused))
packet_cb(u_char *user, const struct pcap_pkthdr *h, const u_char *p)
{
	struct timespec delivered;
	int late = 0;
	(void)user;
	if (h != NULL &&
	    coordinator_clock.gettime(CLOCK_REALTIME, &delivered) == 0)
		late = capture_session_lag(&capture_state,
		    (double)delivered.tv_sec +
			(double)delivered.tv_nsec / 1000000000.0,
		    (double)h->ts.tv_sec + (double)h->ts.tv_usec / 1000000.0);
	polls.packet_poll_late = late;
	packet_begin(h != NULL && h->caplen < h->len);
	accounting_finish_packet(&accounting, packet_apply(h, p));
}

/* One production analysis pass; NULL when it published. */
static void *__attribute__((unused))
analysis_once(void *arg)
{
	(void)arg;
	if (analysis_bridge_prepare(&analysis_state) != 0)
		return &analysis_state.analysis_runtime_state;
	return analysis_runtime_iteration(
		   &analysis_state.analysis_runtime_state) < 0 ?
	    &analysis_state.analysis_runtime_state :
	    NULL;
}

#endif
