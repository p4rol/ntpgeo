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
#ifndef NTPGEO_DB_PROC_H
#define NTPGEO_DB_PROC_H

#include <sys/types.h>
#include <sys/queue.h>

#include <stddef.h>
#include <stdint.h>
#include <imsg.h>

#include "db_writer.h"
#include "db_writer_sql.h"

/*
 * The database writer process: during capture it is the only process that
 * opens the database. It is forked from the main process (already the
 * database owner, never root), opens and prepares the database, upgrades
 * it if needed, pledges to the database directory and then writes each
 * minute the main process's poll loop sends it over imsg(3), one at a
 * time, answering each with the result. The main process keeps no
 * database handle and no write access to the directory.
 *
 * Cancel without signals: the main process shuts down its sending side; the
 * writer's SQLite progress handler sees the socket readable and interrupts
 * the job. The writer exits when its socket reaches end of file.
 */
struct db_proc {
	pid_t pid;
	int fd; /* non-blocking once the writer is ready */
	struct imsgbuf ibuf;
	int running;
	/* A job sent and not yet answered; the parts of it still to send. */
	int in_flight;
	int broken; /* the channel failed: nothing more is sent */
	const unsigned char *send[2];
	size_t send_left[2];
	/* From the last reply: oldest minute kept, deletion left over. */
	uint64_t oldest_minute;
	int purge_behind;
	/* The last job's minute is complete; its amendment uncompleted one. */
	int minute_complete, amend_uncompleted;
};

/* The writer's answer to a job. */
struct db_proc_done {
	int result;
	int purge_behind;
	uint64_t oldest_minute;
	int minute_complete, amend_uncompleted;
};

enum db_proc_message {
	DB_PROC_READY = 1, /* writer: database open and prepared */
	DB_PROC_FAILED, /* writer: could not start; text follows */
	DB_PROC_JOB, /* main: struct db_proc_job */
	DB_PROC_DATA, /* main: groups, then persist rows, in pieces */
	DB_PROC_DONE /* writer: int result of the job */
};

/* A job's fixed part; its arrays follow as DB_PROC_DATA. */
struct db_proc_job {
	struct flush_job job; /* pointers are not sent */
	struct db_writer_sql_losses losses;
	int history_tainted;
};

/*
 * Forks and waits for the writer to start; it keeps retention minutes of
 * history. 0, or -1 with a message.
 */
int db_proc_start(struct db_proc *, const char *db_path,
    unsigned int retention, char *error, size_t size);
/*
 * Without blocking, for the main loop: submit queues one job (its arrays
 * stay the caller's until it is answered); events_wanted is what to poll
 * for; events, after poll(2), writes what the socket takes and reads.
 * submit: 0, or -1 when a job is already in flight or the channel failed.
 * events: 1 with *result (0 written, -1 not) when the job is answered, 0
 * when not yet, -1 when the channel failed or the writer went away.
 */
int db_proc_submit(struct db_proc *, const struct flush_job *,
    const struct db_writer_sql_losses *, int history_tainted);
short db_proc_events_wanted(const struct db_proc *);
int db_proc_events(struct db_proc *, short revents, int *result);
/* After a failure: drop the job in flight and send nothing more. */
void db_proc_broken(struct db_proc *);
/* Running, and the channel has not failed. */
int db_proc_usable(const struct db_proc *);
/* Sends one job and waits for its result: 0 written, -1 not. */
int db_proc_process(struct db_proc *, const struct flush_job *,
    const struct db_writer_sql_losses *, int history_tainted);
/* Interrupts the job in progress; the writer then exits. */
void db_proc_cancel(struct db_proc *);
/*
 * Stops waiting for a reply after cancel (the writer is stuck in I/O): the
 * channel is shut both ways; a waiting db_proc_process gets -1.
 */
void db_proc_abandon(struct db_proc *);
/* Closes the channel and waits for the writer to finish and exit. */
int db_proc_stop(struct db_proc *);
/* The writer's main loop; fd is its end of the channel. Does not return. */
__dead void db_proc_main(int fd, const char *db_path, unsigned int retention);

#endif
