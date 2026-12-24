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
#ifndef NTPGEO_DB_WRITER_SQL_H
#define NTPGEO_DB_WRITER_SQL_H

#include <sqlite3.h>
#include <stddef.h>
#include <stdint.h>

#include "db_sql_context.h"

struct flush_job;
struct source_persist_row;

struct db_writer_sql_losses {
	uint64_t dropped, lost_packets, write_failures;
};

struct db_writer_sql_runtime {
	const int *cancel_requested;
	const int *history_tainted;
	/* The callback snapshots all counters. */
	void (*snapshot_losses)(void *, struct db_writer_sql_losses *);
	void *loss_context;
	/* Required only for legacy jobs with sources but no persist_rows. */
	int (*source_row)(void *, const struct flush_job *, size_t,
	    struct source_persist_row *);
	void *source_context;
	/*
	 * Optional: polled with cancel_requested while SQLite works; non-zero
	 * interrupts the job (the writer process checks its socket).
	 */
	int (*cancel_poll)(void *);
	void *cancel_context;
};

struct db_writer_sql {
	sqlite3 *database;
	struct db_sql_context *context;
	int transaction_active;
	sqlite3_stmt *stmt_upsert, *stmt_minute, *stmt_source_history;
	/*
	 * capture_session key of run_session; forgotten on rollback and purge.
	 */
	sqlite3_int64 run;
	char run_session[33];
	int run_valid;
	struct db_writer_sql_runtime runtime;
	/* After each job: the oldest minute kept, and deletion left over. */
	uint64_t oldest_minute;
	int purge_behind;
	/*
	 * After each job: its minute's row is complete, and its amendment
	 * took an earlier minute's away.
	 */
	int minute_complete, amend_uncompleted;
	/* History kept, set after attach; 0 is HISTORY_RETENTION_MINUTES. */
	unsigned int retention_minutes;
};

/* Attach initializes fresh/detached storage and borrows both arguments. */
void db_writer_sql_attach(struct db_writer_sql *, sqlite3 *,
    struct db_sql_context *);
void db_writer_sql_set_runtime(struct db_writer_sql *,
    const struct db_writer_sql_runtime *);
int db_writer_sql_prepare(struct db_writer_sql *);
int db_writer_sql_begin(struct db_writer_sql *);
int db_writer_sql_commit(struct db_writer_sql *);
int db_writer_sql_rollback(struct db_writer_sql *);
void db_writer_sql_detach(struct db_writer_sql *);
int db_writer_sql_upsert(struct db_writer_sql *, uint64_t, const char *, int,
    uint64_t);
int db_writer_sql_mark_minute(struct db_writer_sql *, uint64_t, uint64_t);
int db_writer_sql_run(struct db_writer_sql *, const char *, sqlite3_int64 *);
int db_writer_sql_source_history_row(struct db_writer_sql *, const char *,
    const struct source_persist_row *);
int db_writer_sql_write_history(struct db_writer_sql *,
    const struct flush_job *, sqlite3_int64);
/*
 * write_job owns the transaction; process additionally installs progress/busy
 * hooks.
 */
int db_writer_sql_write_job(struct db_writer_sql *, const struct flush_job *);
int db_writer_sql_process(void *, struct flush_job *);
int db_writer_sql_cancel_progress(void *);
/* Retention: rows per transaction, and writer time per minute. */
#define DB_WRITER_PURGE_BATCH 20000
#define DB_WRITER_PURGE_MS 1000
/* Everything older than cutoff (a minute), in batches. */
int db_writer_sql_purge(struct db_writer_sql *, uint64_t cutoff);
/* Sets oldest_minute from the database, after a job. */
void db_writer_sql_oldest(struct db_writer_sql *);
int db_writer_sql_purge_step(struct db_writer_sql *, uint64_t cutoff,
    size_t limit);

#endif
