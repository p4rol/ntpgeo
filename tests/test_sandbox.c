#define main ntpgeo_application_main
#include "../ntpgeo.c"
#undef main
#include "coordinator_fixture.h"

#include <assert.h>
#include <sys/wait.h>

static void
check_writable_database(int terminal_needed)
{
	char directory[] = "/tmp/ntpgeo-sandbox.XXXXXXXX";
	char path[PATH_MAX], geo[PATH_MAX], sidecar[PATH_MAX];
	assert(mkdtemp(directory) != NULL);
	assert(snprintf(path, sizeof(path), "%s/database.db", directory) > 0);
	assert(snprintf(geo, sizeof(geo), "%s/country.mmdb", directory) > 0);
	int fd = open(geo, O_CREAT | O_EXCL | O_WRONLY, 0600);
	assert(fd >= 0 && close(fd) == 0);
	pid_t child = fork();
	assert(child >= 0);
	if (child == 0) {
		strlcpy(db_path, path, sizeof(db_path));
		strlcpy(geoip_path, geo, sizeof(geoip_path));
		strlcpy(asn_mode, "off", sizeof(asn_mode));
		assert(db_open() == 0);
		int database_fd = open(path, O_RDONLY);
		assert(database_fd >= 0);
		assert(apply_sandbox(1, terminal_needed) == 0);
		/* SQLite can set sidecar attributes after the final sandbox. */
		assert(fchown(database_fd, (uid_t)-1, (gid_t)-1) == 0);
		assert(fchmod(database_fd, 0600) == 0);
		assert(close(database_fd) == 0);
		assert(db_exec("INSERT INTO traffic VALUES(1,'US',2,3);") == 0);
		db_close();
		_exit(0);
	}
	int status;
	assert(waitpid(child, &status, 0) == child);
	sqlite3 *reader = NULL;
	sqlite3_stmt *statement = NULL;
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	assert(sqlite3_open_v2(path, &reader, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
	assert(sqlite3_prepare_v2(reader, "SELECT SUM(packets) FROM traffic", -1,
	    &statement, NULL) == SQLITE_OK);
	assert(sqlite3_step(statement) == SQLITE_ROW && sqlite3_column_int(statement, 0) == 3);
	sqlite3_finalize(statement);
	assert(sqlite3_close(reader) == SQLITE_OK);
	assert(unlink(path) == 0 && unlink(geo) == 0);
	assert(snprintf(sidecar, sizeof(sidecar), "%s-wal", path) > 0);
	(void)unlink(sidecar);
	assert(snprintf(sidecar, sizeof(sidecar), "%s-shm", path) > 0);
	(void)unlink(sidecar);
	assert(rmdir(directory) == 0);
}

int
main(void)
{
	check_writable_database(0);
	check_writable_database(1);
	puts("ntpgeo writable SQLite sandbox tests passed (capture/live, sidecar attributes, read-only verification)");
	return 0;
}
