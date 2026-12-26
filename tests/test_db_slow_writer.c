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
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include <arpa/inet.h>

#include <assert.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "../src/database.h"
#include "../src/db_writer.h"
#include "../src/db_writer_sql.h"
#include "../src/history_query.h"
#include "../src/source_persist_types.h"

/*
 * Historical readers, each its own process as reports and ntpgeoctl are,
 * run while every writer commit is deliberately slowed in SQLite's commit
 * hook. Readers must neither block on the writer nor observe any
 * uncommitted row: each committed job adds exactly SOURCES requests.
 */
#define JOBS 12U
#define SOURCES 32U
#define READERS 3
#define COMMIT_DELAY_NS 40000000L
#define FIRST_MINUTE 28000000ULL

#ifdef NDEBUG
#error "test_db_slow_writer requires assertions"
#endif

/* Shared with the reader processes (an anonymous shared mapping). */
static struct shared {
	atomic_uint commit_generation, committed_jobs, sleeping, writer_done;
	atomic_ulong reads_total, reads_during_commit;
} *sh;

static int
slow_commit(void *context)
{
	unsigned long target;
	int i;
	struct timespec delay = {0, COMMIT_DELAY_NS};
	(void)context;
	atomic_fetch_add(&sh->commit_generation, 1);
	target = atomic_load(&sh->reads_during_commit) + 1;
	atomic_store(&sh->sleeping, 1);
	while (nanosleep(&delay, &delay) == -1) {
	}
	/*
	 * Hold the commit (at most 2 s) until a reader has finished a whole
	 * read inside it, so a loaded machine cannot starve the readers of the
	 * window. Readers that block on the writer never get there and the test
	 * fails.
	 */
	for (i = 0; i < 200 && atomic_load(&sh->reads_during_commit) < target;
	    i++) {
		struct timespec wait = {0, 10000000L};
		while (nanosleep(&wait, &wait) == -1) {
		}
	}
	/*
	 * Cleared before returning: the commit is not visible while this is
	 * set.
	 */
	atomic_store(&sh->sleeping, 0);
	return 0;
}

static struct flush_job
make_job(unsigned int index)
{
	size_t i;
	struct flush_job job = {0};
	job.minute = FIRST_MINUTE + index;
	job.packets = SOURCES;
	strcpy(job.countries[0].code, "US");
	job.countries[0].total = job.countries[0].v4 = SOURCES;
	job.source_count = SOURCES;
	job.persist_sources = 1;
	job.group_count = 1;
	job.persist_rows = calloc(SOURCES, sizeof(*job.persist_rows));
	job.groups = calloc(1, sizeof(*job.groups));
	assert(job.persist_rows != NULL && job.groups != NULL);
	memset(job.history.session, 'b', 32);
	job.history.minute = job.minute;
	job.history.start_us = job.history.session_start_us =
	    job.minute * 60000000ULL;
	job.history.duration_us = 60000000ULL;
	job.history.end_us = job.history.start_us + job.history.duration_us;
	job.history.closed = 1;
	job.history.protocol.requests = job.history.protocol.outcomes[0] =
	    SOURCES;
	job.history.protocol.versions[4] = job.history.protocol.modes[3] =
	    SOURCES;
	job.history.totals.seen = job.history.totals.accounted = SOURCES;
	job.groups[0].used = 1;
	job.groups[0].family = AF_INET;
	job.groups[0].asn = 100;
	strcpy(job.groups[0].country, "US");
	job.groups[0].counts = job.history.protocol;
	for (i = 0; i < SOURCES; i++) {
		struct source_persist_row *row = &job.persist_rows[i];
		row->family = AF_INET;
		row->addr4.s_addr = htonl((uint32_t)i + 1);
		strcpy(row->country, "US");
		row->asn = 100;
		row->minute = job.minute;
		row->minute_packets = row->minute_client_requests = 1;
		row->minute_first_seen = row->minute_last_seen =
		    (double)(job.minute * 60 + 20);
		row->minute_client_first = row->minute_client_last =
		    row->minute_first_seen;
		row->minute_version_mask = 1U << 4;
	}
	return job;
}

static void
reader(const char *path)
{
	uint64_t previous = 0;
	do {
		int rc;
		struct history_query query;
		struct historical_result result;
		unsigned int generation = atomic_load(&sh->commit_generation);
		unsigned int before = atomic_load(&sh->committed_jobs);
		unsigned int during = atomic_load(&sh->sleeping);
		assert(history_query_open(&query, path) == 0);
		rc = history_query_historical(&query, JOBS, "", -1, 0, &result);
		history_query_close(&query);
		if (rc == -1)
			/* Before the first commit no summary exists yet. */
			continue;
		uint64_t value = result.protocol.outcomes[0];
		/* Atomic visibility and committed order. */
		assert(
		    value % SOURCES == 0 && value <= (uint64_t)JOBS * SOURCES);
		assert(value >= previous);
		assert(value >= (uint64_t)before * SOURCES);
		previous = value;
		if (during && atomic_load(&sh->sleeping) &&
		    atomic_load(&sh->commit_generation) == generation) {
			/*
			 * The whole read overlapped one stalled commit: only
			 * prior jobs are visible.
			 */
			assert(value == (uint64_t)before * SOURCES);
			atomic_fetch_add(&sh->reads_during_commit, 1);
		}
		atomic_fetch_add(&sh->reads_total, 1);
	} while (!atomic_load(&sh->writer_done));
}

int
main(void)
{
	char directory[] = "/tmp/ntpgeo-slow-writer.XXXXXXXX", path[256],
	     sidecar[272];
	struct database database;
	struct db_writer_sql sql;
	pid_t readers[READERS];
	int status;
	assert(mkdtemp(directory) != NULL);
	assert(snprintf(path, sizeof(path), "%s/fixture.db", directory) > 0);
	database_init(&database, path);
	assert(database_open(&database) == 0);
	db_writer_sql_attach(&sql, database.handle, &database.status);
	assert(db_writer_sql_prepare(&sql) == 0);
	sh = mmap(NULL, sizeof(*sh), PROT_READ | PROT_WRITE,
	    MAP_SHARED | MAP_ANON, -1, 0);
	assert(sh != MAP_FAILED);
	alarm(60);
	for (int i = 0; i < READERS; i++) {
		assert((readers[i] = fork()) != -1);
		if (readers[i] == 0) {
			reader(path);
			_exit(0);
		}
	}
	(void)sqlite3_commit_hook(database.handle, slow_commit, NULL);
	struct timespec start, end;
	assert(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
	for (unsigned int i = 0; i < JOBS; i++) {
		struct flush_job job = make_job(i);
		assert(db_writer_sql_write_job(&sql, &job) == 0);
		atomic_fetch_add(&sh->committed_jobs, 1);
		free(job.persist_rows);
		free(job.groups);
	}
	assert(clock_gettime(CLOCK_MONOTONIC, &end) == 0);
	atomic_store(&sh->writer_done, 1);
	for (int i = 0; i < READERS; i++)
		assert(waitpid(readers[i], &status, 0) == readers[i] &&
		    WIFEXITED(status) && WEXITSTATUS(status) == 0);
	alarm(0);
	(void)sqlite3_commit_hook(database.handle, NULL, NULL);
	double elapsed = (double)(end.tv_sec - start.tv_sec) +
	    (double)(end.tv_nsec - start.tv_nsec) / 1e9;
	assert(atomic_load(&sh->commit_generation) >= JOBS);
	assert(elapsed >= (double)JOBS * COMMIT_DELAY_NS / 1e9);
	/*
	 * Readers made progress inside slow commits instead of waiting on them.
	 */
	assert(atomic_load(&sh->reads_during_commit) >= JOBS);
	struct history_query query;
	struct historical_result result;
	assert(history_query_open(&query, path) == 0);
	assert(history_query_historical(&query, JOBS, "", -1, 0, &result) == 0);
	assert(result.protocol.outcomes[0] == (uint64_t)JOBS * SOURCES);
	history_query_close(&query);
	db_writer_sql_detach(&sql);
	assert(database_close(&database) == 0);
	assert(unlink(path) == 0);
	(void)snprintf(sidecar, sizeof(sidecar), "%s-wal", path);
	(void)unlink(sidecar);
	(void)snprintf(sidecar, sizeof(sidecar), "%s-shm", path);
	(void)unlink(sidecar);
	assert(rmdir(directory) == 0);
	printf("slow-writer concurrency passed: commits=%u reads=%lu "
	       "reads_inside_commit=%lu writer_s=%.3f\n",
	    atomic_load(&sh->commit_generation), atomic_load(&sh->reads_total),
	    atomic_load(&sh->reads_during_commit), elapsed);
	return 0;
}
