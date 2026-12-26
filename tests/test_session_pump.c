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
 * Capture's writer path without a thread (3.58.0): session_flush.o sends
 * queued minutes to a writer process from the poll loop, one at a time.
 * The writer here is a fake, forked over a socket pair: it reassembles
 * each job with db_job.o and answers by a script. Checked: only one job
 * is in flight; a large job crosses in pieces; each job carries the losses
 * known when it is sent, after the previous answer; shutdown drains; a
 * silent writer is cancelled and its jobs counted lost; a writer still
 * writing at the timeout gets drain_busy_ms more; a writer that exits
 * fails the rest.
 */
#include <sys/types.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include <assert.h>
#include <fcntl.h>
#include <imsg.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "../src/db_job.h"
#include "../src/db_proc.h"
#include "../src/session_flush.h"
#include "../src/source_persist_types.h"

#define ROWS 2000 /* many imsg pieces */

enum fake { ANSWER, SILENT, ONE_THEN_EXIT, SLOW };

static struct diagnostic_sink diagnostics;
static struct session_flush session;
static struct db_proc proc;
static char record[] = "/tmp/ntpgeo-pump.XXXXXXXX";

static uint64_t
monotonic(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void
answer(struct imsgbuf *ibuf, int result)
{
	struct db_proc_done done = {result, 0, 1, 0, 0};

	assert(imsg_compose(ibuf, DB_PROC_DONE, 0, 0, -1, &done,
		   sizeof(done)) != -1 &&
	    imsgbuf_flush(ibuf) == 0);
}

/*
 * The writer: one line per job it received ("minute failures rows
 * jobs-waiting"); minute 2 fails. jobs-waiting is 1 if another job had
 * already arrived when this one was complete, which must never happen.
 */
static __dead void
fake_writer(int fd, enum fake how)
{
	struct imsgbuf ibuf;
	struct imsg imsg;
	struct writer_job w;
	FILE *out = fopen(record, "a");
	int answered = 0;
	ssize_t n;

	assert(out != NULL && imsgbuf_init(&ibuf, fd) == 0);
	memset(&w, 0, sizeof(w));
	for (;;) {
		if ((n = imsgbuf_get(&ibuf, &imsg)) == -1)
			break;
		if (n == 0) {
			if (imsgbuf_read(&ibuf) != 1)
				break;
			continue;
		}
		assert(db_job_receive(&w, &imsg) == 0);
		imsg_free(&imsg);
		if (!w.pending || w.received != w.expected)
			continue;
		w.pending = 0;
		fprintf(out, "%llu %llu %zu %d\n",
		    (unsigned long long)w.header.job.minute,
		    (unsigned long long)w.header.losses.write_failures,
		    w.header.job.source_count,
		    imsgbuf_get(&ibuf, &imsg) == 1);
		fflush(out);
		if (how == SILENT)
			continue;
		if (how == SLOW)
			usleep(600000); /* still writing at the drain timeout */
		answer(&ibuf, w.header.job.minute == 2 ? -1 : 0);
		if (how == ONE_THEN_EXIT && ++answered == 1)
			break;
	}
	if (how == SILENT)
		sleep(3); /* cancelled: stays stuck past the cancel timeout */
	_exit(0);
}

static void
start(enum fake how)
{
	int sv[2];

	memset(&proc, 0, sizeof(proc));
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	switch (proc.pid = fork()) {
	case -1:
		abort();
	case 0:
		close(sv[0]);
		fake_writer(sv[1], how);
	}
	close(sv[1]);
	proc.fd = sv[0];
	assert(fcntl(proc.fd, F_SETFL, O_NONBLOCK) == 0 &&
	    imsgbuf_init(&proc.ibuf, proc.fd) == 0);
	proc.running = 1;
	memset(&session, 0, sizeof(session));
	session.diagnostics = &diagnostics;
	session.monotonic_ns = monotonic;
	session.proc = &proc;
	db_writer_context_init(&session.db_writer_context);
	assert(truncate(record, 0) == 0);
}

static void
stop(void)
{
	int status;

	imsgbuf_clear(&proc.ibuf);
	close(proc.fd);
	assert(waitpid(proc.pid, &status, 0) == proc.pid &&
	    WIFEXITED(status) && WEXITSTATUS(status) == 0);
	db_writer_context_destroy(&session.db_writer_context);
}

/* Queues minute m with 10 packets, and rows address rows. */
static void
queue(uint64_t m, size_t rows)
{
	struct flush_job job;
	size_t i;

	memset(&job, 0, sizeof(job));
	job.minute = m;
	job.packets = 10;
	if (rows != 0) {
		assert((job.persist_rows = calloc(rows,
			    sizeof(*job.persist_rows))) != NULL);
		for (i = 0; i < rows; i++)
			job.persist_rows[i].minute = m;
		job.source_count = rows;
	}
	job.payload_bytes = sizeof(job) + rows * sizeof(*job.persist_rows);
	assert(db_writer_queue_enqueue(&session.db_writer_context.queue,
		   &job) == 0);
}

/* The fake writer's record, one line per job; how many lines. */
static int
recorded(unsigned long long got[][4], int room)
{
	FILE *f = fopen(record, "r");
	int n = 0;

	assert(f != NULL);
	while (n < room && fscanf(f, "%llu %llu %llu %llu", &got[n][0],
			       &got[n][1], &got[n][2], &got[n][3]) == 4)
		n++;
	fclose(f);
	return n;
}

/*
 * Three minutes; the second fails, the third is large. One at a time, and
 * the third carries the second's failure in its losses.
 */
static void
check_answered(void)
{
	struct db_writer_result result;
	unsigned long long got[8][4];

	start(ANSWER);
	queue(1, 0);
	queue(2, 0);
	queue(3, ROWS);
	session_flush_pump(&session);
	assert(session.inflight_set && proc.in_flight &&
	    session.db_writer_context.queue.count == 2);
	assert(session_flush_shutdown(&session, 5000, &result) == 0);
	assert(result.committed == 2 && result.failed == 1 &&
	    result.discarded == 1 && result.lost_packets == 10 &&
	    result.drain_complete && !result.cancelled &&
	    result.worker_stopped);
	assert(!session.inflight_set &&
	    !session.db_writer_context.queue.busy);
	stop();
	assert(recorded(got, 8) == 3);
	assert(got[0][0] == 1 && got[0][1] == 0 && got[0][3] == 0);
	assert(got[1][0] == 2 && got[1][1] == 0 && got[1][3] == 0);
	assert(got[2][0] == 3 && got[2][1] == 1 && got[2][2] == ROWS &&
	    got[2][3] == 0);
}

/*
 * A writer that never answers: cancelled at the timeout, and after the
 * cancel timeout left to finish; both minutes lost.
 */
static void
check_silent(void)
{
	struct db_writer_result result;
	unsigned long long got[8][4];
	uint64_t started;

	start(SILENT);
	queue(1, 0);
	queue(2, 0);
	started = monotonic();
	assert(session_flush_shutdown(&session, 200, &result) == -1);
	assert(result.cancelled && !result.drain_complete &&
	    result.committed == 0 && result.failed == 1 &&
	    result.discarded == 2 && result.lost_packets == 20);
	assert(monotonic() - started <
	    (200 + DB_CANCEL_TIMEOUT_MS + 1000) * 1000000ULL);
	assert(!proc.in_flight && proc.broken);
	stop();
	assert(recorded(got, 8) == 1);
}

/*
 * Still writing when the drain timeout runs out: drain_busy_ms more, and
 * the minute is saved. Then a writer that exits after one answer: the
 * rest fail at once.
 */
static void
check_slow_and_gone(void)
{
	struct db_writer_result result;

	start(SLOW);
	session.drain_busy_ms = 3000;
	queue(1, 0);
	assert(session_flush_shutdown(&session, 100, &result) == 0);
	assert(result.committed == 1 && !result.cancelled &&
	    result.drain_complete);
	stop();

	start(ONE_THEN_EXIT);
	queue(1, 0);
	queue(3, 0);
	queue(4, 0);
	assert(session_flush_shutdown(&session, 5000, &result) == 0);
	assert(result.committed == 1 && result.failed == 2 &&
	    result.discarded == 2 && result.drain_complete &&
	    !result.cancelled);
	assert(proc.broken);
	stop();
}

int
main(void)
{
	int fd;

	signal(SIGPIPE, SIG_IGN);
	assert((fd = mkstemp(record)) != -1);
	close(fd);
	diagnostic_init(&diagnostics);
	check_answered();
	check_silent();
	check_slow_and_gone();
	unlink(record);
	diagnostic_destroy(&diagnostics);
	puts("session pump tests passed: one in flight, pieces, losses, "
	     "drain, cancel, more time while writing, writer gone");
	return 0;
}
