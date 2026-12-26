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
 * The writer sandbox leaves a writable SQLite database: the database module
 * opens (and creates) it, sandbox_apply() pledges and unveils, and a write
 * plus the attribute changes SQLite makes on its sidecars still succeed.
 * The capture sandbox (the main process) cannot write there at all, and the
 * report sandbox reads the database directory only. Links sandbox.o and
 * database.o only.
 */
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <assert.h>
#include <fcntl.h>
#include <limits.h>
#include <sqlite3.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "../src/database.h"
#include "../src/sandbox.h"

static void
check_writable_database(void)
{
	int fd;
	char directory[] = "/tmp/ntpgeo-sandbox.XXXXXXXX";
	char path[PATH_MAX], geo[PATH_MAX], sidecar[PATH_MAX];
	assert(mkdtemp(directory) != NULL);
	assert(snprintf(path, sizeof(path), "%s/database.db", directory) > 0);
	assert(snprintf(geo, sizeof(geo), "%s/country.mmdb", directory) > 0);
	fd = open(geo, O_CREAT | O_EXCL | O_WRONLY, 0600);
	assert(fd >= 0 && close(fd) == 0);
	pid_t child = fork();
	assert(child >= 0);
	if (child == 0) {
		int database_fd;
		struct database database;
		const struct sandbox_paths paths = {path, geo, "off", 0};
		database_init(&database, path);
		assert(database_open(&database) == 0);
		database_fd = open(path, O_RDONLY);
		assert(database_fd >= 0);
		assert(sandbox_apply(&paths, SANDBOX_WRITER, 0) == 0);
		/* SQLite can set sidecar attributes after the final sandbox. */
		assert(fchown(database_fd, (uid_t)-1, (gid_t)-1) == 0);
		assert(fchmod(database_fd, 0600) == 0);
		assert(close(database_fd) == 0);
		assert(database_exec(&database,
			   "INSERT INTO traffic VALUES(1,'US',2,3);") == 0);
		assert(database_close(&database) == 0);
		_exit(0);
	}
	int status;
	assert(waitpid(child, &status, 0) == child);
	sqlite3 *reader = NULL;
	sqlite3_stmt *statement = NULL;
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	assert(sqlite3_open_v2(path, &reader, SQLITE_OPEN_READONLY, NULL) ==
	    SQLITE_OK);
	assert(sqlite3_prepare_v2(reader, "SELECT SUM(packets) FROM traffic",
		   -1, &statement, NULL) == SQLITE_OK);
	assert(sqlite3_step(statement) == SQLITE_ROW &&
	    sqlite3_column_int(statement, 0) == 3);
	sqlite3_finalize(statement);
	assert(sqlite3_close(reader) == SQLITE_OK);
	assert(unlink(path) == 0 && unlink(geo) == 0);
	assert(snprintf(sidecar, sizeof(sidecar), "%s-wal", path) > 0);
	(void)unlink(sidecar);
	assert(snprintf(sidecar, sizeof(sidecar), "%s-shm", path) > 0);
	(void)unlink(sidecar);
	assert(rmdir(directory) == 0);
}

/* Report mode may read the database directory and nothing else. */
static void
check_report_mode(void)
{
	char directory[] = "/tmp/ntpgeo-sandbox.XXXXXXXX";
	char path[PATH_MAX];
	assert(mkdtemp(directory) != NULL);
	assert(snprintf(path, sizeof(path), "%s/database.db", directory) > 0);
	pid_t child = fork();
	assert(child >= 0);
	if (child == 0) {
		const struct sandbox_paths paths = {path, "/nonexistent", "off",
		    0};
		assert(sandbox_apply(&paths, SANDBOX_REPORT, 0) == 0);
		assert(open("/etc/passwd", O_RDONLY) == -1);
		_exit(0);
	}
	int status;
	assert(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
	    WEXITSTATUS(status) == 0);
	assert(rmdir(directory) == 0);
}

/*
 * No report writes a file: creating one beside the database violates the
 * report pledge and kills the process. Until 3.94.0 population could
 * write SQLite's temporary files in a directory of its own.
 */
static void
check_report_cannot_write(void)
{
	char directory[] = "/tmp/ntpgeo-sandbox.XXXXXXXX";
	char path[PATH_MAX], other[PATH_MAX];
	int status;
	pid_t child;

	assert(mkdtemp(directory) != NULL);
	assert(snprintf(path, sizeof(path), "%s/database.db", directory) > 0);
	assert(snprintf(other, sizeof(other), "%s/new-file", directory) > 0);
	child = fork();
	assert(child >= 0);
	if (child == 0) {
		const struct sandbox_paths paths = {path, "/nonexistent", "off",
		    0};
		assert(sandbox_apply(&paths, SANDBOX_REPORT, 0) == 0);
		(void)open(other, O_CREAT | O_WRONLY, 0600);
		_exit(0); /* not reached: pledge kills the process */
	}
	assert(waitpid(child, &status, 0) == child);
	assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
	assert(access(other, F_OK) == -1 && rmdir(directory) == 0);
}

/*
 * The capture main process may read the lookup files and the database
 * directory; creating a file there violates its pledge and kills it.
 */
static void
check_capture_mode(int terminal_needed)
{
	char directory[] = "/tmp/ntpgeo-sandbox.XXXXXXXX";
	char path[PATH_MAX], geo[PATH_MAX], other[PATH_MAX];
	int fd, status;
	pid_t child;

	assert(mkdtemp(directory) != NULL);
	assert(snprintf(path, sizeof(path), "%s/database.db", directory) > 0);
	assert(snprintf(geo, sizeof(geo), "%s/country.mmdb", directory) > 0);
	assert(snprintf(other, sizeof(other), "%s/new-file", directory) > 0);
	fd = open(geo, O_CREAT | O_EXCL | O_WRONLY, 0600);
	assert(fd >= 0 && close(fd) == 0);
	child = fork();
	assert(child >= 0);
	if (child == 0) {
		const struct sandbox_paths paths = {path, geo, "off", 0};
		assert(sandbox_apply(&paths, SANDBOX_CAPTURE,
			   terminal_needed) == 0);
		fd = open(geo, O_RDONLY);
		assert(fd >= 0 && close(fd) == 0);
		(void)open(other, O_CREAT | O_WRONLY, 0600);
		_exit(0); /* not reached: pledge kills the process */
	}
	assert(waitpid(child, &status, 0) == child);
	assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
	(void)unlink(other);
	assert(unlink(geo) == 0 && rmdir(directory) == 0);
}

int
main(void)
{
	check_writable_database();
	check_capture_mode(0);
	check_capture_mode(1);
	check_report_mode();
	check_report_cannot_write();
	puts("ntpgeo SQLite sandbox tests passed (writer writable with "
	     "sidecar attributes, capture and report cannot write)");
	return 0;
}
