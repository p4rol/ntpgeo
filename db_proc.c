#include <sys/types.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include <errno.h>
#include <imsg.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "database.h"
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

static int
db_proc_send(struct db_proc *p, const void *data, size_t length)
{
	const char *bytes = data;
	size_t chunk;

	while (length != 0) {
		chunk = length < DB_PROC_CHUNK ? length : DB_PROC_CHUNK;
		if (imsg_compose(&p->ibuf, DB_PROC_DATA, 0, 0, -1, bytes,
			chunk) == -1)
			return -1;
		/* Bound the memory a large job queues before it is written. */
		if (imsgbuf_queuelen(&p->ibuf) >= 64 &&
		    imsgbuf_flush(&p->ibuf) == -1)
			return -1;
		bytes += chunk;
		length -= chunk;
	}
	return 0;
}

int
db_proc_process(struct db_proc *p, const struct flush_job *job,
    const struct db_writer_sql_losses *losses, int history_tainted)
{
	struct db_proc_job header;
	struct db_proc_done done;
	struct imsg imsg;

	if (p == NULL || !p->running)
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
		sizeof(header)) == -1 ||
	    db_proc_send(p, job->groups,
		header.job.group_count * sizeof(*job->groups)) == -1 ||
	    db_proc_send(p, job->persist_rows,
		header.job.source_count * sizeof(*job->persist_rows)) == -1 ||
	    imsgbuf_flush(&p->ibuf) == -1)
		return -1;
	if (db_proc_wait(p, &imsg) == -1)
		return -1;
	if (imsg_get_type(&imsg) != DB_PROC_DONE ||
	    imsg_get_data(&imsg, &done, sizeof(done)) == -1)
		done.result = -1;
	else {
		p->oldest_minute = done.oldest_minute;
		p->purge_behind = done.purge_behind;
	}
	imsg_free(&imsg);
	return done.result == 0 ? 0 : -1;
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
static atomic_int writer_tainted;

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
	if (imsg_compose(ibuf, DB_PROC_DONE, 0, 0, -1, &done, sizeof(done)) ==
	    -1)
		return -1;
	return imsgbuf_flush(ibuf);
}

/* A job being received: its fixed part, then its arrays. */
struct writer_job {
	struct db_proc_job header;
	char *payload;
	size_t expected;
	size_t received;
	int pending;
};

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

/* Takes one message into w. 0, or -1 on a malformed message. */
static int
writer_receive(struct writer_job *w, struct imsg *imsg)
{
	struct flush_job *job = &w->header.job;
	size_t len;

	switch (imsg_get_type(imsg)) {
	case DB_PROC_JOB:
		if (w->pending ||
		    imsg_get_data(imsg, &w->header, sizeof(w->header)) == -1)
			return -1;
		if (job->group_count > HISTORY_GROUP_LIMIT ||
		    job->source_count >
			DB_WRITER_PAYLOAD_LIMIT / sizeof(*job->persist_rows))
			return -1;
		w->expected = job->group_count * sizeof(*job->groups) +
		    job->source_count * sizeof(*job->persist_rows);
		free(w->payload);
		w->payload = w->expected != 0 ? malloc(w->expected) : NULL;
		if (w->expected != 0 && w->payload == NULL)
			return -1;
		w->received = 0;
		w->pending = 1;
		return 0;
	case DB_PROC_DATA:
		/* imsg_get_data() consumes: take the length first. */
		len = imsg_get_len(imsg);
		if (!w->pending || len > w->expected - w->received ||
		    imsg_get_data(imsg, w->payload + w->received, len) == -1)
			return -1;
		w->received += len;
		return 0;
	default:
		return -1;
	}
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
	writer_losses = w->header.losses;
	atomic_store(&writer_tainted, w->header.history_tainted);
	w->pending = 0;
	return db_writer_sql_process(sql, &job);
}

/* Writes a received job, reads the oldest minute kept, and answers. */
static int
writer_reply_job(struct imsgbuf *ibuf, struct db_writer_sql *sql,
    struct writer_job *w)
{
	int result = writer_run(sql, w);

	db_writer_sql_oldest(sql);
	return writer_reply(ibuf, sql, result);
}

void
db_proc_main(int fd, const char *db_path, unsigned int retention)
{
	struct database database;
	struct db_writer_sql sql;
	struct db_writer_sql_runtime runtime;
	struct sandbox_paths paths = {db_path, NULL, "off", NULL, 0};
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
		n = writer_receive(&w, &imsg);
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
