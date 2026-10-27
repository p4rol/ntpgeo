/* Synthetic native workflow fixture, NOT an ntpgeo correctness test. */
#include <sys/types.h>

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef CANDIDATE
#define CANDIDATE 0
#endif

static int
unsafe_archive(const char *name, char type)
{
	size_t i;
	unsigned char header[512] = {0}, zeros[1024] = {0};
	unsigned sum = 0;
	if (strlen(name) >= 100)
		return 2;
	memcpy(header, name, strlen(name));
	(void)snprintf((char *)header + 100, 8, "%07o", 0644);
	(void)snprintf((char *)header + 108, 8, "%07o", 0);
	(void)snprintf((char *)header + 116, 8, "%07o", 0);
	(void)snprintf((char *)header + 124, 12, "%011o", 0);
	(void)snprintf((char *)header + 136, 12, "%011o", 0);
	memset(header + 148, ' ', 8);
	header[156] = (unsigned char)type;
	if (type == '1' || type == '2')
		memcpy(header + 157, "../escape", 9);
	memcpy(header + 257, "ustar", 5);
	memcpy(header + 263, "00", 2);
	for (i = 0; i < sizeof(header); i++)
		sum += header[i];
	(void)snprintf((char *)header + 148, 7, "%06o", sum);
	header[155] = ' ';
	return fwrite(header, 1, sizeof(header), stdout) != sizeof(header) ||
	    fwrite(zeros, 1, sizeof(zeros), stdout) != sizeof(zeros);
}

int
main(int argc, char **argv)
{
	const char *failure = getenv("WORKFLOW_FAILURE");
	sqlite3 *database = NULL;
	sqlite3_stmt *statement = NULL;
	alarm(30);
	if (argc >= 3 && strcmp(argv[1], "--exec") == 0) {
		execv(argv[2], argv + 2);
		perror("workflow exec");
		return 127;
	}
	if (argc == 4 && strcmp(argv[1], "--tar") == 0)
		return unsafe_archive(argv[2], argv[3][0]);
	if (argc == 2 && strcmp(argv[1], "-V") == 0) {
		if (CANDIDATE && failure != NULL &&
		    strcmp(failure, "version") == 0) {
			puts("ntpgeo ../../unsafe");
			return 0;
		}
		puts(CANDIDATE ? "ntpgeo 9.8.7" : "ntpgeo 9.8.6");
		return 0;
	}
	if (argc == 2 && strcmp(argv[1], "empty") == 0) {
		if (access("fixture.db", F_OK) == 0)
			return 2;
		if (sqlite3_open("fixture.db", &database) != SQLITE_OK)
			return 3;
		if (sqlite3_exec(database,
			"CREATE TABLE schema_version(version INTEGER);"
			"INSERT INTO schema_version VALUES(2);",
			NULL, NULL, NULL) != SQLITE_OK)
			return 4;
		return sqlite3_close(database) == SQLITE_OK ? 0 : 5;
	}
	if (argc != 4 || strcmp(argv[1], "status") != 0 ||
	    strcmp(argv[2], "-d") != 0)
		return 2;
	if (CANDIDATE && failure != NULL && strcmp(failure, "smoke") == 0) {
		fputs("synthetic candidate smoke failure\n", stderr);
		return 23;
	}
	if (CANDIDATE && failure != NULL && strcmp(failure, "mutate") == 0) {
		if (sqlite3_open(argv[3], &database) != SQLITE_OK)
			return 6;
		if (sqlite3_exec(database, "CREATE TABLE unexpected_write(x);",
			NULL, NULL, NULL) != SQLITE_OK)
			return 7;
		sqlite3_close(database);
		database = NULL;
	}
	if (sqlite3_open_v2(argv[3], &database, SQLITE_OPEN_READONLY, NULL) !=
	    SQLITE_OK)
		return 8;
	if (sqlite3_prepare_v2(database, "SELECT version FROM schema_version",
		-1, &statement, NULL) != SQLITE_OK)
		return 9;
	if (sqlite3_step(statement) != SQLITE_ROW ||
	    sqlite3_column_int(statement, 0) != 2)
		return 10;
	if (sqlite3_finalize(statement) != SQLITE_OK ||
	    sqlite3_close(database) != SQLITE_OK)
		return 11;
	puts("synthetic workflow status: schema=2; read-only");
	return 0;
}
