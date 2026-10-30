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
 * database owner, never root) before any thread starts, opens and prepares
 * the database, upgrades it if needed, pledges to the database directory
 * and then writes each minute the main process's writer thread sends it
 * over imsg(3), answering with the result. The main process keeps no
 * database handle and no write access to the directory.
 *
 * Cancel without signals: the main process shuts down its sending side; the
 * writer's SQLite progress handler sees the socket readable and interrupts
 * the job. The writer exits when its socket reaches end of file.
 */
struct db_proc {
	pid_t pid;
	int fd;
	struct imsgbuf ibuf;
	int running;
	/* From the last reply: oldest minute kept, deletion left over. */
	uint64_t oldest_minute;
	int purge_behind;
};

/* The writer's answer to a job. */
struct db_proc_done {
	int result;
	int purge_behind;
	uint64_t oldest_minute;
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
/* Sends one job and waits for its result: 0 written, -1 not. */
int db_proc_process(struct db_proc *, const struct flush_job *,
    const struct db_writer_sql_losses *, int history_tainted);
/* Interrupts the job in progress; the writer then exits. */
void db_proc_cancel(struct db_proc *);
/* Wakes a thread still waiting for a reply after cancel: it gets -1. */
void db_proc_abandon(struct db_proc *);
/* Closes the channel and waits for the writer to finish and exit. */
int db_proc_stop(struct db_proc *);
/* The writer's main loop; fd is its end of the channel. Does not return. */
__dead void db_proc_main(int fd, const char *db_path, unsigned int retention);

#endif
