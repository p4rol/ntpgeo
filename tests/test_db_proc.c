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
/*
 * The database writer process on its own: db_proc.o forks a writer for a
 * scratch database, a job larger than one imsg crosses in pieces and is
 * committed, and a writer that cannot open its database, a cancelled writer
 * and a malformed message each end cleanly with the job reported unwritten.
 */
#include <sys/socket.h>

#include <netinet/in.h>

#include <assert.h>
#include <fcntl.h>
#include <imsg.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sqlite3.h>

#include "../src/db_proc.h"
#include "../src/source_persist_types.h"

#define ROWS 300 /* well over one imsg of persist rows */

static struct source_persist_row rows[ROWS];
static struct history_group group;

static void
make_job(struct flush_job *job, uint64_t minute)
{
	size_t i;

	memset(job, 0, sizeof(*job));
	memset(&group, 0, sizeof(group));
	job->minute = minute;
	job->packets = ROWS;
	memcpy(job->countries[0].code, "US", 3);
	job->countries[0].v4 = job->countries[0].total = ROWS;
	job->persist_sources = 1;
	job->persist_rows = rows;
	job->source_count = ROWS;
	job->groups = &group;
	job->group_count = 1;
	memcpy(job->history.session, "test-session", 13);
	job->history.minute = minute;
	job->history.start_us = minute * 60000000ULL;
	job->history.end_us = (minute + 1) * 60000000ULL;
	job->history.duration_us = 60000000ULL;
	job->history.session_start_us = 60000000ULL;
	job->history.closed = 1;
	job->history.totals.seen = job->history.totals.accounted = ROWS;
	job->history.protocol.requests = job->history.protocol.outcomes[0] =
	    ROWS;
	for (i = 0; i < ROWS; i++) {
		memset(&rows[i], 0, sizeof(rows[i]));
		rows[i].family = AF_INET;
		rows[i].addr4.s_addr = htonl(0xc0000200U + (uint32_t)i);
		memcpy(rows[i].country, "US", 3);
		rows[i].asn = 64512;
		rows[i].minute = minute;
		rows[i].minute_packets = rows[i].minute_client_requests = 1;
		rows[i].minute_first_seen = rows[i].minute_client_first =
		    (double)(minute * 60);
		rows[i].minute_last_seen = rows[i].minute_client_last =
		    (double)(minute * 60 + 59);
		rows[i].minute_version_mask = 8;
	}
	memcpy(group.country, "US", 3);
	group.asn = 64512;
	group.family = AF_INET;
	group.counts = job->history.protocol;
	group.counts.versions[4] = group.counts.modes[3] = ROWS;
}

static sqlite3_int64
scalar(const char *path, const char *query)
{
	sqlite3 *db = NULL;
	sqlite3_stmt *st = NULL;
	sqlite3_int64 value;

	assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) ==
	    SQLITE_OK);
	assert(sqlite3_prepare_v2(db, query, -1, &st, NULL) == SQLITE_OK);
	assert(sqlite3_step(st) == SQLITE_ROW);
	value = sqlite3_column_int64(st, 0);
	assert(sqlite3_finalize(st) == SQLITE_OK);
	assert(sqlite3_close(db) == SQLITE_OK);
	return value;
}

int
main(void)
{
	struct db_proc proc, second;
	struct db_writer_sql_losses losses;
	struct flush_job job;
	char directory[] = "/tmp/ntpgeo-dbproc.XXXXXXXX", path[256],
	     blocker[256], missing[272], sidecar[272], error[256];
	int fd;

	/* Writing to a writer that has gone fails; it must not kill us. */
	signal(SIGPIPE, SIG_IGN);
	assert(mkdtemp(directory) != NULL);
	assert(snprintf(path, sizeof(path), "%s/writer.db", directory) > 0);
	assert(snprintf(blocker, sizeof(blocker), "%s/file", directory) > 0);
	assert(snprintf(missing, sizeof(missing), "%s/writer.db", blocker) > 0);
	assert((fd = open(blocker, O_WRONLY | O_CREAT, 0600)) != -1);
	assert(close(fd) == 0);
	memset(&losses, 0, sizeof(losses));

	/* A file in place of the directory: the writer says so and exits. */
	error[0] = '\0';
	assert(db_proc_start(&proc, missing, 0, error, sizeof(error)) == -1);
	assert(strstr(error, "cannot lock the database") != NULL);
	assert(proc.pid == -1 && proc.fd == -1 && !proc.running);

	/* A job larger than one imsg is committed in full. */
	assert(db_proc_start(&proc, path, 0, error, sizeof(error)) == 0);
	make_job(&job, 600);
	assert(db_proc_process(&proc, &job, &losses, 0) == 0);
	/* The answer carries the oldest minute kept, for Health. */
	assert(proc.oldest_minute == 600 && !proc.purge_behind);
	assert(db_proc_stop(&proc) == 0);
	assert(scalar(path,
		   "SELECT count(*) FROM source_rows WHERE "
		   "minute=600") == ROWS);

	/* One writer per database: a second is refused while one runs. */
	assert(db_proc_start(&proc, path, 0, error, sizeof(error)) == 0);
	error[0] = '\0';
	assert(db_proc_start(&second, path, 0, error, sizeof(error)) == -1);
	assert(strstr(error, "in use by another capture") != NULL);
	assert(db_proc_stop(&proc) == 0);

	/* Cancel: the writer sees end of file and the job is not written. */
	assert(db_proc_start(&proc, path, 0, error, sizeof(error)) == 0);
	db_proc_cancel(&proc);
	make_job(&job, 660);
	assert(db_proc_process(&proc, &job, &losses, 0) == -1);
	assert(db_proc_stop(&proc) == 0);
	assert(scalar(path,
		   "SELECT count(*) FROM source_rows WHERE "
		   "minute=660") == 0);

	/* Data without a job is malformed: the writer stops. */
	assert(db_proc_start(&proc, path, 0, error, sizeof(error)) == 0);
	assert(imsg_compose(&proc.ibuf, DB_PROC_DATA, 0, 0, -1, "x", 1) != -1);
	assert(imsgbuf_flush(&proc.ibuf) != -1);
	make_job(&job, 720);
	assert(db_proc_process(&proc, &job, &losses, 0) == -1);
	assert(db_proc_stop(&proc) == 0);
	assert(scalar(path,
		   "SELECT count(*) FROM source_rows WHERE "
		   "minute=720") == 0);

	assert(unlink(blocker) == 0);
	assert(unlink(path) == 0);
	(void)snprintf(sidecar, sizeof(sidecar), "%s-wal", path);
	(void)unlink(sidecar);
	(void)snprintf(sidecar, sizeof(sidecar), "%s-shm", path);
	(void)unlink(sidecar);
	(void)snprintf(sidecar, sizeof(sidecar), "%s.lock", path);
	assert(unlink(sidecar) == 0);
	assert(rmdir(directory) == 0);
	puts("database writer process tests passed: start failure, chunked "
	     "job, one writer per database, cancel, malformed message");
	return 0;
}
