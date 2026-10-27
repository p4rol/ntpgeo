/*
 * The capture sandbox leaves a writable SQLite database: the database module
 * opens (and creates) it, sandbox_apply() pledges and unveils, and a write
 * plus the attribute changes SQLite makes on its sidecars still succeed.
 * Links sandbox.o and database.o only.
 */
#include <sys/stat.h>
#include <sys/wait.h>

#include <assert.h>
#include <fcntl.h>
#include <limits.h>
#include <sqlite3.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "../database.h"
#include "../sandbox.h"

static void
check_writable_database(int terminal_needed)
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
		const struct sandbox_paths paths = {path, geo, "off"};
		database_init(&database, path);
		assert(database_open(&database) == 0);
		database_fd = open(path, O_RDONLY);
		assert(database_fd >= 0);
		assert(sandbox_apply(&paths, 1, terminal_needed) == 0);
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
		const struct sandbox_paths paths = {path, "/nonexistent",
		    "off"};
		assert(sandbox_apply(&paths, 0, 0) == 0);
#ifdef __OpenBSD__
		assert(open("/etc/passwd", O_RDONLY) == -1);
#endif
		_exit(0);
	}
	int status;
	assert(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
	    WEXITSTATUS(status) == 0);
	assert(rmdir(directory) == 0);
}

int
main(void)
{
	check_writable_database(0);
	check_writable_database(1);
	check_report_mode();
	puts("ntpgeo SQLite sandbox tests passed (capture/live writable with "
	     "sidecar attributes, report read-only)");
	return 0;
}
