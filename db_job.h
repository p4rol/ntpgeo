#ifndef NTPGEO_DB_JOB_H
#define NTPGEO_DB_JOB_H

#include <sys/types.h>
#include <sys/queue.h>

#include <imsg.h>
#include <stddef.h>
#include <time.h>

#include "db_proc.h"

/*
 * The database writer's side of a job: taking its messages, and checking
 * every row before anything is written. The writer can write the
 * database; its input comes from the main process, which parses every
 * downloaded file, so nothing it sends is trusted.
 */

/* A job being received: its fixed part, then its arrays. */
struct writer_job {
	struct db_proc_job header;
	char *payload;
	size_t expected;
	size_t received;
	int pending;
};

/* Takes one message into w. 0, or -1 on a malformed message. */
int db_job_receive(struct writer_job *, struct imsg *);
/* Whether a fully received job may be written, as of now; why if not. */
int db_job_valid(const struct writer_job *, time_t now, char *why,
    size_t size);

#endif
