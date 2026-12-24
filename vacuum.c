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

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "capture_session.h"
#include "database.h"
#include "log.h"
#include "sandbox.h"
#include "ui_format.h"
#include "vacuum.h"

/*
 * A compact copy beside the database, then renamed over it: free space for
 * one copy is enough, and nothing goes through /tmp. The copy left by an
 * interrupted run is removed first.
 */
static int
vacuum_copy(const char *db_path, const char *copy)
{
	struct database database;
	char sidecar[PATH_MAX];

	if (unlink(copy) == -1 && errno != ENOENT) {
		log_warn("%s", copy);
		return -1;
	}
	database_init(&database, db_path);
	if (database_open(&database) == -1)
		return -1;
	if (database_vacuum_into(&database, copy) == -1) {
		(void)database_close(&database);
		(void)unlink(copy);
		return -1;
	}
	if (database_close(&database) == -1) {
		(void)unlink(copy);
		return -1;
	}
	/* Empty after the checkpoint; SQLite removes them on close anyway. */
	(void)snprintf(sidecar, sizeof(sidecar), "%s-wal", db_path);
	(void)unlink(sidecar);
	(void)snprintf(sidecar, sizeof(sidecar), "%s-shm", db_path);
	(void)unlink(sidecar);
	if (rename(copy, db_path) == -1) {
		log_warn("rename %s", copy);
		(void)unlink(copy);
		return -1;
	}
	return 0;
}

int
vacuum_run(const char *db_path)
{
	const struct sandbox_paths paths = {db_path, NULL, "off", 0};
	struct database_usage before, after;
	char copy[PATH_MAX], a[32], b[32], c[32];
	int lock;

	if (access(db_path, F_OK) == -1) {
		log_warn("%s", db_path);
		return 1;
	}
	if (snprintf(copy, sizeof(copy), "%s.vacuum", db_path) >=
	    (int)sizeof(copy)) {
		log_warnx("%s: name too long", db_path);
		return 1;
	}
	if (capture_session_drop_privileges(db_path) == -1)
		return 1;
	if ((lock = database_lock(db_path)) == -1) {
		if (errno == EWOULDBLOCK)
			log_warnx("%s is in use by a capture; stop it first",
			    db_path);
		else
			log_warn("cannot lock %s", db_path);
		return 1;
	}
	if (sandbox_apply(&paths, SANDBOX_WRITER, 0) == -1)
		return 1;
	database_usage(db_path, &before);
	if (!before.file_known || !before.disk_known) {
		log_warnx("cannot measure %s or its file system", db_path);
		return 1;
	}
	if (before.free_bytes < before.file_bytes + before.wal_bytes) {
		ui_format_bytes(a, sizeof(a),
		    before.file_bytes + before.wal_bytes);
		ui_format_bytes(b, sizeof(b), before.free_bytes);
		log_warnx("vacuum needs %s free beside the database; %s is "
			  "free",
		    a, b);
		return 1;
	}
	if (vacuum_copy(db_path, copy) == -1)
		return 1;
	database_usage(db_path, &after);
	ui_format_bytes(a, sizeof(a), before.file_bytes + before.wal_bytes);
	ui_format_bytes(b, sizeof(b), after.file_bytes);
	ui_format_bytes(c, sizeof(c),
	    before.file_bytes + before.wal_bytes > after.file_bytes ?
		before.file_bytes + before.wal_bytes - after.file_bytes :
		0);
	printf("%s: %s before, %s after; %s returned to the disk\n", db_path,
	    a, b, c);
	close(lock);
	return 0;
}
