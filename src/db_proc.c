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
#include <sys/types.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <imsg.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "database.h"
#include "db_job.h"
#include "db_proc.h"
#include "log.h"
#include "sandbox.h"
#include "source_persist_types.h"

#define DB_PROC_CHUNK (MAX_IMSGSIZE - IMSG_HEADER_SIZE)
/* How long stop waits for the writer to exit before leaving it to finish. */
#define DB_PROC_EXIT_MS 5000

_Static_assert(sizeof(struct db_proc_job) <= DB_PROC_CHUNK,
    "a job's fixed part must fit one imsg");

/* Main process */

static int
db_proc_wait(struct db_proc *p, struct imsg *imsg)
{
	ssize_t n;

	for (;;) {
		n = imsgbuf_get(&p->ibuf, imsg);
		if (n == -1)
			return -1;
		if (n == 1)
			return 0;
		n = imsgbuf_read(&p->ibuf);
		if (n == -1 && errno == EINTR)
			continue;
		if (n <= 0)
			return -1;
	}
}

int
db_proc_start(struct db_proc *p, const char *db_path, unsigned int retention,
    char *error, size_t size)
{
	struct imsg imsg;
	int sv[2];
	char text[256];
	size_t length;

	memset(p, 0, sizeof(*p));
	p->fd = -1;
	p->pid = -1;
	if (socketpair(AF_UNIX, SOCK_STREAM, PF_UNSPEC, sv) == -1) {
		snprintf(error, size, "socketpair: %s", strerror(errno));
		return -1;
	}
	fflush(stdout);
	fflush(stderr);
	switch (p->pid = fork()) {
	case -1:
		snprintf(error, size, "fork: %s", strerror(errno));
		close(sv[0]);
		close(sv[1]);
		return -1;
	case 0:
		close(sv[0]);
		db_proc_main(sv[1], db_path, retention);
	}
	close(sv[1]);
	p->fd = sv[0];
	if (imsgbuf_init(&p->ibuf, p->fd) == -1) {
		snprintf(error, size, "imsgbuf_init: %s", strerror(errno));
		db_proc_stop(p);
		return -1;
	}
	p->running = 1;
	/* Opening can include a schema upgrade: no time limit here. */
	if (db_proc_wait(p, &imsg) == -1) {
		snprintf(error, size, "database writer exited while starting");
		db_proc_stop(p);
		return -1;
	}
	if (imsg_get_type(&imsg) == DB_PROC_READY) {
		imsg_free(&imsg);
		/* From here the main loop polls it: never block on it. */
		if (fcntl(p->fd, F_SETFL, fcntl(p->fd, F_GETFL) | O_NONBLOCK) ==
		    -1) {
			snprintf(error, size, "fcntl: %s", strerror(errno));
			db_proc_stop(p);
			return -1;
		}
		return 0;
	}
	/* imsg_get_strbuf reads exactly its size: take the message's own. */
	length = imsg_get_len(&imsg);
	if (imsg_get_type(&imsg) == DB_PROC_FAILED && length != 0 &&
	    length <= sizeof(text) &&
	    imsg_get_strbuf(&imsg, text, length) == 0)
		snprintf(error, size, "%s", text);
	else
		snprintf(error, size, "database writer failed to start");
	imsg_free(&imsg);
	db_proc_stop(p);
	return -1;
}

/*
 * Composes the job's arrays a piece at a time, keeping at most 64 pieces
 * queued: a large job is not copied whole before the socket takes it.
 */
static int
db_proc_fill(struct db_proc *p)
{
	size_t chunk;
	int i;

	for (i = 0; i < 2; i++)
		while (p->send_left[i] != 0 &&
		    imsgbuf_queuelen(&p->ibuf) < 64) {
			chunk = p->send_left[i] < DB_PROC_CHUNK ?
			    p->send_left[i] :
			    DB_PROC_CHUNK;
			if (imsg_compose(&p->ibuf, DB_PROC_DATA, 0, 0, -1,
				p->send[i], chunk) == -1)
				return -1;
			p->send[i] += chunk;
			p->send_left[i] -= chunk;
		}
	return 0;
}

void
db_proc_broken(struct db_proc *p)
{
	p->broken = 1;
	p->in_flight = 0;
	p->send_left[0] = p->send_left[1] = 0;
}

int
db_proc_usable(const struct db_proc *p)
{
	return p != NULL && p->running && !p->broken;
}

int
db_proc_submit(struct db_proc *p, const struct flush_job *job,
    const struct db_writer_sql_losses *losses, int history_tainted)
{
	struct db_proc_job header;

	if (!db_proc_usable(p) || p->in_flight)
		return -1;
	memset(&header, 0, sizeof(header));
	header.job = *job;
	header.job.sources = NULL;
	header.job.persist_rows = NULL;
	header.job.groups = NULL;
	if (job->persist_rows == NULL)
		header.job.source_count = 0;
	if (job->groups == NULL)
		header.job.group_count = 0;
	header.losses = *losses;
	header.history_tainted = history_tainted;
	if (imsg_compose(&p->ibuf, DB_PROC_JOB, 0, 0, -1, &header,
		sizeof(header)) == -1)
		return -1;
	p->send[0] = (const unsigned char *)job->groups;
	p->send_left[0] = header.job.group_count * sizeof(*job->groups);
	p->send[1] = (const unsigned char *)job->persist_rows;
	p->send_left[1] = header.job.source_count * sizeof(*job->persist_rows);
	p->in_flight = 1;
	if (db_proc_fill(p) == -1 || imsgbuf_write(&p->ibuf) == -1)
		return -1;
	return 0;
}

short
db_proc_events_wanted(const struct db_proc *p)
{
	return (short)(POLLIN |
	    (imsgbuf_queuelen((struct imsgbuf *)&p->ibuf) > 0 ||
		    p->send_left[0] != 0 || p->send_left[1] != 0 ?
		POLLOUT :
		0));
}

int
db_proc_events(struct db_proc *p, short revents, int *result)
{
	struct db_proc_done done;
	struct imsg imsg;
	ssize_t n;
	int gone = (revents & POLLNVAL) != 0;

	if (!db_proc_usable(p))
		return -1;
	if ((revents & POLLOUT) &&
	    (imsgbuf_write(&p->ibuf) == -1 || db_proc_fill(p) == -1 ||
		imsgbuf_write(&p->ibuf) == -1))
		return -1;
	if (revents & (POLLIN | POLLHUP | POLLERR)) {
		if ((n = imsgbuf_read(&p->ibuf)) == -1)
			return -1;
		/* 0: the writer went away; its answer may be here still. */
		gone |= n == 0;
	}
	if ((n = imsgbuf_get(&p->ibuf, &imsg)) <= 0)
		return n == 0 && !gone ? 0 : -1;
	if (!p->in_flight || imsg_get_type(&imsg) != DB_PROC_DONE ||
	    imsg_get_data(&imsg, &done, sizeof(done)) == -1) {
		imsg_free(&imsg);
		return -1;
	}
	imsg_free(&imsg);
	p->in_flight = 0;
	p->oldest_minute = done.oldest_minute;
	p->purge_behind = done.purge_behind;
	p->minute_complete = done.minute_complete != 0;
	p->amend_uncompleted = done.amend_uncompleted != 0;
	*result = done.result == 0 ? 0 : -1;
	return 1;
}

int
db_proc_process(struct db_proc *p, const struct flush_job *job,
    const struct db_writer_sql_losses *losses, int history_tainted)
{
	struct pollfd pfd;
	int n, result;

	if (db_proc_submit(p, job, losses, history_tainted) == -1)
		return -1;
	for (;;) {
		pfd = (struct pollfd){p->fd, db_proc_events_wanted(p), 0};
		if (poll(&pfd, 1, INFTIM) == -1) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if ((n = db_proc_events(p, pfd.revents, &result)) == -1)
			return -1;
		if (n == 1)
			return result;
	}
}

void
db_proc_cancel(struct db_proc *p)
{
	if (p != NULL && p->running)
		(void)shutdown(p->fd, SHUT_WR);
}

void
db_proc_abandon(struct db_proc *p)
{
	if (p != NULL && p->running)
		(void)shutdown(p->fd, SHUT_RDWR);
}

int
db_proc_stop(struct db_proc *p)
{
	struct timespec pause = {0, 10000000L};
	int status, waited;

	if (p->fd != -1) {
		if (p->running)
			imsgbuf_clear(&p->ibuf);
		close(p->fd);
		p->fd = -1;
	}
	p->running = 0;
	if (p->pid <= 0)
		return 0;
	for (waited = 0; waited < DB_PROC_EXIT_MS; waited += 10) {
		pid_t r = waitpid(p->pid, &status, WNOHANG);
		if (r == p->pid) {
			p->pid = -1;
			return WIFEXITED(status) && WEXITSTATUS(status) == 0 ?
			    0 :
			    -1;
		}
		if (r == -1 && errno != EINTR)
			break;
		nanosleep(&pause, NULL);
	}
	/* Still in SQLite I/O: it exits on its own when that returns. */
	log_warnx("database writer pid %ld still finishing; not waiting",
	    (long)p->pid);
	p->pid = -1;
	return -1;
}

/* Writer process */

static int writer_fd = -1;
static struct db_writer_sql_losses writer_losses;
static int writer_tainted;

static void
writer_loss_snapshot(void *context, struct db_writer_sql_losses *losses)
{
	(void)context;
	*losses = writer_losses;
}

/*
 * While a job runs nothing else is sent, so a readable socket means the
 * main process cancelled (shut down its side) or went away.
 */
static int
writer_cancel_poll(void *context)
{
	struct pollfd pfd = {writer_fd, POLLIN, 0};

	(void)context;
	return poll(&pfd, 1, 0) > 0;
}

static __dead void
writer_fail(struct imsgbuf *ibuf, const char *text)
{
	(void)imsg_compose(ibuf, DB_PROC_FAILED, 0, 0, -1, text,
	    strlen(text) + 1);
	(void)imsgbuf_flush(ibuf);
	_exit(1);
}

static int
writer_reply(struct imsgbuf *ibuf, const struct db_writer_sql *sql, int result)
{
	struct db_proc_done done;

	memset(&done, 0, sizeof(done));
	done.result = result;
	done.purge_behind = sql->purge_behind;
	done.oldest_minute = sql->oldest_minute;
	done.minute_complete = result == 0 && sql->minute_complete;
	done.amend_uncompleted = result == 0 && sql->amend_uncompleted;
	if (imsg_compose(ibuf, DB_PROC_DONE, 0, 0, -1, &done, sizeof(done)) ==
	    -1)
		return -1;
	return imsgbuf_flush(ibuf);
}


/* Keeps only the channel, as fd 3, and ignores stop signals. */
static int
writer_setup(int fd)
{
	struct sigaction action;
	int fdmax;

	if (fd != 3) {
		if (dup2(fd, 3) == -1)
			_exit(1);
		close(fd);
		fd = 3;
	}
	for (fdmax = getdtablesize(); fdmax > 4; fdmax--)
		(void)close(fdmax - 1);
	/*
	 * rcctl and a terminal's ^C signal every process: the writer leaves
	 * stopping to the main process, which drains it first.
	 */
	memset(&action, 0, sizeof(action));
	action.sa_handler = SIG_IGN;
	sigaction(SIGINT, &action, NULL);
	sigaction(SIGTERM, &action, NULL);
	sigaction(SIGHUP, &action, NULL);
	sigaction(SIGPIPE, &action, NULL);
	sigaction(SIGWINCH, &action, NULL);
	setproctitle("database writer");
	return fd;
}

/* Writes a fully received job: 0 written, -1 not. */
static int
writer_run(struct db_writer_sql *sql, struct writer_job *w)
{
	struct flush_job job = w->header.job;
	size_t group_bytes = job.group_count * sizeof(*job.groups);

	job.groups = job.group_count != 0 ?
	    (struct history_group *)(void *)w->payload :
	    NULL;
	job.persist_rows = job.source_count != 0 ?
	    (struct source_persist_row *)(void *)(w->payload + group_bytes) :
	    NULL;
	job.sources = NULL; /* the main process's pointers mean nothing here */
	writer_losses = w->header.losses;
	writer_tainted = w->header.history_tainted;
	w->pending = 0;
	return db_writer_sql_process(sql, &job);
}

/*
 * Writes a received job, reads the oldest minute kept, and answers. A job
 * with a row out of range is not written: it answers as a failed write.
 */
static int
writer_reply_job(struct imsgbuf *ibuf, struct db_writer_sql *sql,
    struct writer_job *w)
{
	static struct log_limit limit;
	char why[96];
	int result;

	if (!db_job_valid(w, time(NULL), why, sizeof(why))) {
		log_limited(&limit, (uint64_t)time(NULL) * 1000000000ULL,
		    "database writer: job refused: %s", why);
		w->pending = 0;
		result = -1;
	} else
		result = writer_run(sql, w);

	db_writer_sql_oldest(sql);
	return writer_reply(ibuf, sql, result);
}

void
db_proc_main(int fd, const char *db_path, unsigned int retention)
{
	struct database database;
	struct db_writer_sql sql;
	struct db_writer_sql_runtime runtime;
	struct sandbox_paths paths = {db_path, NULL, "off", 0};
	struct imsgbuf ibuf;
	struct imsg imsg;
	struct writer_job w;
	ssize_t n;

	writer_fd = fd = writer_setup(fd);
	if (imsgbuf_init(&ibuf, fd) == -1)
		_exit(1);
	/* Held until this process exits: one capture at a time, no vacuum. */
	if (database_mkdir_parent(db_path) == -1 ||
	    database_lock(db_path) == -1)
		writer_fail(&ibuf, errno == EWOULDBLOCK ?
			"the database is in use by another capture or by "
			"ntpgeo vacuum" :
			"cannot lock the database");
	database_init(&database, db_path);
	if (database_open(&database) == -1)
		writer_fail(&ibuf, "cannot open the database");
	memset(&sql, 0, sizeof(sql));
	db_writer_sql_attach(&sql, database.handle, &database.status);
	sql.retention_minutes = retention;
	memset(&runtime, 0, sizeof(runtime));
	runtime.history_tainted = &writer_tainted;
	runtime.snapshot_losses = writer_loss_snapshot;
	runtime.cancel_poll = writer_cancel_poll;
	db_writer_sql_set_runtime(&sql, &runtime);
	if (db_writer_sql_prepare(&sql) == -1)
		writer_fail(&ibuf, "cannot prepare the database");
	if (sandbox_apply(&paths, SANDBOX_WRITER, 0) == -1)
		writer_fail(&ibuf, "cannot sandbox the database writer");
	if (imsg_compose(&ibuf, DB_PROC_READY, 0, 0, -1, NULL, 0) == -1 ||
	    imsgbuf_flush(&ibuf) == -1)
		_exit(1);

	memset(&w, 0, sizeof(w));
	for (;;) {
		if ((n = imsgbuf_get(&ibuf, &imsg)) == -1)
			break;
		if (n == 0) {
			n = imsgbuf_read(&ibuf);
			if (n == -1 && errno == EINTR)
				continue;
			if (n <= 0)
				break; /* end of file: capture stopped */
			continue;
		}
		n = db_job_receive(&w, &imsg);
		imsg_free(&imsg);
		if (n == -1) {
			log_warnx("database writer: malformed message; "
				  "stopping");
			break;
		}
		if (w.pending && w.received == w.expected &&
		    writer_reply_job(&ibuf, &sql, &w) == -1)
			break;
	}
	free(w.payload);
	db_writer_sql_detach(&sql);
	(void)database_close(&database);
	_exit(0);
}
