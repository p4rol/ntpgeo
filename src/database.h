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
#ifndef NTPGEO_DATABASE_H
#define NTPGEO_DATABASE_H

#include <stdint.h>

#include "db_sql_context.h"

/* The path is borrowed. Detach the writer before closing this handle. */
struct database {
	sqlite3 *handle;
	const char *path;
	int readonly;
	struct db_sql_context status;
};

void database_init(struct database *, const char *);
int database_mkdir_parent(const char *);
int database_exec(struct database *, const char *);
int database_schema_version(struct database *, int *);
void database_rollback_if_active(struct database *);
int database_source_interval_schema(struct database *);
int database_table_exists(struct database *, const char *, int *);
/*
 * Opening an older file upgrades it to schema 4: per-run tables in one
 * transaction (failure leaves the file unchanged and the open fails), then
 * any schema-2 address rows in resumable steps.
 */
int database_open(struct database *);
/*
 * The file, its WAL and its file system, by stat/statvfs only: no SQL and
 * no lock, so the live display can call it on every redraw.
 */
struct database_usage {
	uint64_t file_bytes, wal_bytes, free_bytes, total_bytes;
	int file_known, disk_known;
	int directory_shared; /* group or others may read the directory */
};
void database_usage(const char *path, struct database_usage *);
/* Under 1 GB or under 10% free: the disk is nearly full. */
int database_disk_low(const struct database_usage *);
int database_open_readonly(struct database *);
/* Untrusted-file settings for a read-only connection: 0 or -1. */
int database_reader_defensive(sqlite3 *);
int database_close(struct database *);
/*
 * path.lock beside the database, locked exclusively with flock(2) without
 * waiting: the capture's writer process holds it while it runs, ntpgeo
 * vacuum while it works. The descriptor, or -1 (errno EWOULDBLOCK when
 * someone holds it).
 */
int database_lock(const char *path);
/*
 * Moves the WAL into the file, then writes a compact copy of the database
 * to dest, which must not exist. 0, or -1 with a message logged.
 */
int database_vacuum_into(struct database *, const char *dest);

#endif
