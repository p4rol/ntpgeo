/*
 * The report commands link and run without the coordinator: reports.o reads
 * a fixture database inside the report sandbox and formats each report.
 * Links reports.o, sandbox.o, history_query.o and the database module only.
 */
#include <sys/wait.h>

#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "../cloud_table.h"
#include "../database.h"
#include "../peeringdb.h"
#include "../reports.h"

static char directory[] = "/tmp/ntpgeo-reports.XXXXXXXX";
static char path[PATH_MAX];
/* The countries report's registration section reads these two. */
static const char *run_geoip = "/nonexistent", *run_registry;
/* The kinds report's ranges and PeeringDB names. */
static char run_kinds[PATH_MAX], run_peeringdb[PATH_MAX];

static void
fixture(void)
{
	struct database database;
	char sql[512];
	uint64_t minute = (uint64_t)time(NULL) / 60;
	assert(mkdtemp(directory) != NULL);
	assert(snprintf(path, sizeof(path), "%s/fixture.db", directory) > 0);
	database_init(&database, path);
	assert(database_open(&database) == 0);
	assert(
	    snprintf(sql, sizeof(sql),
		"INSERT INTO traffic VALUES(%llu,'US',4,100),(%llu,'GB',4,300);"
		"INSERT INTO minute_stats VALUES(%llu,100),(%llu,300);",
		(unsigned long long)minute, (unsigned long long)minute - 1,
		(unsigned long long)minute,
		(unsigned long long)minute - 1) > 0);
	assert(database_exec(&database, sql) == 0);
	assert(database_close(&database) == 0);
}

/* Runs one report in a child (the sandbox is permanent) and captures stdout. */
static int
run(int (*report)(const struct report_context *, const char *),
    const char *argument, const char *db, char *text, size_t size)
{
	pid_t child;
	const struct report_context ctx = {.db_path = db,
	    .geoip_path = run_geoip,
	    .registry_path = run_registry,
	    .asn_mode = "off",
	    .version = "test-version",
	    .filters = {"", -1, 0, ""}};
	FILE *output = tmpfile();
	int status;
	assert(output != NULL);
	fflush(stdout);
	child = fork();
	assert(child >= 0);
	if (child == 0) {
		int rc;
		assert(dup2(fileno(output), STDOUT_FILENO) >= 0);
		rc = report(&ctx, argument);
		fflush(stdout);
		_exit(rc);
	}
	assert(waitpid(child, &status, 0) == child && WIFEXITED(status));
	rewind(output);
	size_t length = fread(text, 1, size - 1, output);
	text[length] = '\0';
	fclose(output);
	return WEXITSTATUS(status);
}

static int
top(const struct report_context *c, const char *a)
{
	(void)a;
	return report_top(c, 1, 15);
}
static int
countries(const struct report_context *c, const char *a)
{
	(void)a;
	return report_countries(c);
}
static int
status(const struct report_context *c, const char *a)
{
	(void)a;
	return report_status(c);
}
static int
rate(const struct report_context *c, const char *a)
{
	(void)a;
	return report_rate(c, 1);
}
static int
stats(const struct report_context *c, const char *a)
{
	return report_stats(c, a);
}
static int
kinds(const struct report_context *c, const char *a)
{
	(void)a;
	return report_clouds(c, 1, 10, run_kinds, run_peeringdb);
}
static int
population(const struct report_context *c, const char *a)
{
	(void)a;
	return report_population(c, 1);
}

/*
 * The countries report's registration section: 8.8.8.8, located in the
 * United States, registered (here) in Canada. Needs a country database.
 */
static void
registration(void)
{
	static const char *const databases[] = {
	    "/var/db/ntpgeo-dbip/dbip-country-lite.mmdb",
	    "/var/db/dbip/dbip-country-lite.mmdb",
	    "/var/db/GeoIP/GeoLite2-Country.mmdb"};
	struct database database;
	char sql[1024], registry[PATH_MAX], text[8192];
	uint64_t minute = (uint64_t)time(NULL) / 60;
	FILE *f;
	size_t i;

	for (i = 0; i < 3 && access(databases[i], R_OK) == -1; i++)
		;
	if (i == 3) {
		printf("countries registration skipped: no country database\n");
		return;
	}
	database_init(&database, path);
	assert(database_open(&database) == 0);
	/* One minute of a capture run, and one address row in it. */
	assert(snprintf(sql, sizeof(sql),
		   "INSERT INTO capture_minute VALUES(%llu,1,0,0,0,1,1,0,50,0,"
		   "0,0,50,50,50,0,0,0,0,0,0,0,0);"
		   "INSERT INTO source_history VALUES(1,%llu,2,X'08080808',"
		   "'US',0,50,50,%llu.0,NULL,NULL,NULL,0,0,0,'',0,0,0,NULL);",
		   (unsigned long long)minute, (unsigned long long)minute,
		   (unsigned long long)minute * 60) > 0);
	assert(database_exec(&database, sql) == 0);
	assert(database_close(&database) == 0);
	assert(snprintf(registry, sizeof(registry), "%s/registry.tsv",
		   directory) > 0);
	assert((f = fopen(registry, "w")) != NULL);
	fputs("# ntpgeo-registry 1\n8.8.8.0\t8.8.8.255\tCA\n", f);
	fclose(f);
	run_geoip = databases[i];
	run_registry = registry;
	assert(run(countries, NULL, path, text, sizeof(text)) == 0);
	assert(strstr(text, "Registered elsewhere (address rows") != NULL);
	assert(strstr(text, "US                   50     100.00%") != NULL);
	/* Off: no section. */
	run_registry = "off";
	assert(run(countries, NULL, path, text, sizeof(text)) == 0);
	assert(strstr(text, "Registered elsewhere") == NULL);
	run_geoip = "/nonexistent";
	run_registry = NULL;
	unlink(registry);
}

/*
 * Stored text from a file written by an older version or by hand: a country
 * with an escape in it reaches no report raw.
 */
static void
hostile_country(void)
{
	struct database database;
	char file[PATH_MAX], sql[768], text[8192];
	uint64_t minute = (uint64_t)time(NULL) / 60;
	const char *report[] = {"top", "countries"};
	int i;

	assert(snprintf(file, sizeof(file), "%s/hostile.db", directory) > 0);
	database_init(&database, file);
	assert(database_open(&database) == 0);
	assert(snprintf(sql, sizeof(sql),
		   "WITH RECURSIVE m(x) AS (SELECT %llu UNION ALL SELECT x-1 "
		   "FROM m WHERE x>%llu) "
		   "INSERT INTO traffic SELECT x,char(27)||'[',4,10 FROM m;"
		   "WITH RECURSIVE m(x) AS (SELECT %llu UNION ALL SELECT x-1 "
		   "FROM m WHERE x>%llu) "
		   "INSERT INTO minute_stats SELECT x,10 FROM m;",
		   (unsigned long long)minute,
		   (unsigned long long)minute - 70,
		   (unsigned long long)minute,
		   (unsigned long long)minute - 70) > 0);
	assert(database_exec(&database, sql) == 0);
	assert(database_close(&database) == 0);
	for (i = 0; i < 2; i++) {
		const char *c;
		assert(run(i == 0 ? top : countries, NULL, file, text,
			   sizeof(text)) == 0);
		for (c = text; *c != '\0'; c++)
			if ((unsigned char)*c < 0x20 && *c != '\n') {
				fprintf(stderr, "%s report: raw byte %d\n",
				    report[i], *c);
				abort();
			}
		assert(strstr(text, "?[") != NULL);
	}
	assert(unlink(file) == 0);
}

/*
 * A crafted file: a view calling a built-in function SQLite marks neither
 * innocuous nor direct-only, so the view works only where the schema is
 * trusted. An ordinary connection can read it; a report's cannot, while
 * the file's tables still read.
 */
static void
crafted_view(void)
{
	struct database database;
	sqlite3 *db;
	sqlite3_stmt *st;
	char name[64], sql[256];
	int narg;

	assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE, NULL) ==
	    SQLITE_OK);
	/* SQLITE_INNOCUOUS 0x200000, SQLITE_DIRECTONLY 0x80000. */
	assert(sqlite3_prepare_v2(db,
		   "SELECT name, narg FROM pragma_function_list WHERE builtin "
		   "AND flags & 2621440 = 0 AND narg IN (0, 1) "
		   "ORDER BY name LIMIT 1",
		   -1, &st, NULL) == SQLITE_OK);
	if (sqlite3_step(st) != SQLITE_ROW) {
		/* Every built-in is innocuous here: nothing to show. */
		sqlite3_finalize(st);
		sqlite3_close(db);
		printf("crafted view check skipped: no such function\n");
		return;
	}
	strlcpy(name, (const char *)sqlite3_column_text(st, 0), sizeof(name));
	narg = sqlite3_column_int(st, 1);
	sqlite3_finalize(st);
	snprintf(sql, sizeof(sql), "CREATE VIEW crafted AS SELECT %s(%s) AS x",
	    name, narg ? "1" : "");
	assert(sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK);
	assert(sqlite3_exec(db, "SELECT * FROM crafted", NULL, NULL, NULL) ==
	    SQLITE_OK);
	sqlite3_close(db);

	database_init(&database, path);
	assert(database_open_readonly(&database) == 0);
	assert(sqlite3_exec(database.handle, "SELECT * FROM crafted", NULL,
		   NULL, NULL) != SQLITE_OK);
	assert(sqlite3_exec(database.handle, "SELECT count(*) FROM traffic",
		   NULL, NULL, NULL) == SQLITE_OK);
	(void)database_close(&database);

	assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE, NULL) ==
	    SQLITE_OK);
	assert(sqlite3_exec(db, "DROP VIEW crafted", NULL, NULL, NULL) ==
	    SQLITE_OK);
	sqlite3_close(db);
}

/*
 * ntpgeo kinds: after the kinds, each network type's share of the packets
 * from the per-minute network breakdown, as the networks declare it in
 * PeeringDB; none with PeeringDB off.
 */
static void
kinds_types(void)
{
	struct database database;
	char sql[2048], text[8192];
	uint64_t minute = (uint64_t)time(NULL) / 60;
	unsigned long long m = (unsigned long long)minute;
	FILE *f;

	database_init(&database, path);
	assert(database_open(&database) == 0);
	assert(snprintf(sql, sizeof(sql),
		   "INSERT OR IGNORE INTO capture_session(run,session_id,"
		   "start_us) VALUES(1,'types',0);"
		   "INSERT OR IGNORE INTO capture_minute VALUES(%llu,1,0,0,0,1,"
		   "1,0,100,0,0,0,100,30,100,0,0,0,0,0,0,0,0);"
		   "INSERT INTO capture_dimension VALUES"
		   "(%llu,1,'US',100,2,30,60,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0),"
		   "(%llu,1,'US',200,2,0,25,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0),"
		   "(%llu,1,'DE',300,2,0,10,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0),"
		   "(%llu,1,char(63,63),0,2,0,5,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0);"
		   "INSERT OR IGNORE INTO source_history VALUES(1,%llu,2,"
		   "X'08080808','US',0,50,50,%llu.0,NULL,NULL,NULL,0,0,0,'',0,"
		   "0,0,NULL);",
		   m, m, m, m, m, m, m * 60) > 0);
	assert(database_exec(&database, sql) == 0);
	assert(database_close(&database) == 0);
	assert(snprintf(run_kinds, sizeof(run_kinds), "%s/kinds.tsv",
		   directory) > 0);
	assert((f = fopen(run_kinds, "w")) != NULL);
	fputs(CLOUD_HEADER "\n8.8.8.0/24\tgoogle\t-\n", f);
	fclose(f);
	assert(snprintf(run_peeringdb, sizeof(run_peeringdb),
		   "%s/networks.tsv", directory) > 0);
	assert((f = fopen(run_peeringdb, "w")) != NULL);
	fputs(PEERINGDB_HEADER "\n100\tHome ISP\t\tCable/DSL/ISP\tEurope\t1\n"
			       "200\tHoster\t\tContent\tGlobal\t2\n",
	    f);
	fclose(f);
	assert(run(kinds, NULL, path, text, sizeof(text)) == 0);
	assert(strstr(text, "ADDRESS KINDS - LAST 1h") != NULL &&
	    strstr(text, "NETWORK TYPES - LAST 1h") != NULL);
	assert(strstr(text, "Cable/DSL/ISP") != NULL &&
	    strstr(text, "60.000%") != NULL &&
	    strstr(text, "25.000%") != NULL &&
	    strstr(text, "not in PeeringDB") != NULL &&
	    strstr(text, "no network") != NULL &&
	    strstr(text, "5.000%") != NULL);
	strlcpy(run_peeringdb, "off", sizeof(run_peeringdb));
	assert(run(kinds, NULL, path, text, sizeof(text)) == 0);
	assert(strstr(text, "NETWORK TYPES") == NULL);
	unlink(run_kinds);
	assert(snprintf(sql, sizeof(sql), "%s/networks.tsv", directory) > 0);
	unlink(sql);
}

/* A report's connection takes the file as untrusted. */
static void
defensive(void)
{
	struct database database;
	sqlite3_stmt *st;

	database_init(&database, path);
	assert(database_open_readonly(&database) == 0);
	assert(sqlite3_prepare_v2(database.handle, "PRAGMA trusted_schema", -1,
		   &st, NULL) == SQLITE_OK &&
	    sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == 0);
	sqlite3_finalize(st);
	assert(sqlite3_prepare_v2(database.handle, "PRAGMA cell_size_check",
		   -1, &st, NULL) == SQLITE_OK &&
	    sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == 1);
	sqlite3_finalize(st);
	/* Defensive mode: the schema cannot be made writable. */
	assert(sqlite3_exec(database.handle, "PRAGMA writable_schema=ON",
		   NULL, NULL, NULL) == SQLITE_OK);
	assert(sqlite3_prepare_v2(database.handle, "PRAGMA writable_schema",
		   -1, &st, NULL) == SQLITE_OK &&
	    sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == 0);
	sqlite3_finalize(st);
	(void)database_close(&database);
	crafted_view();
}

int
main(void)
{
	char text[8192], missing[PATH_MAX];
	fixture();

	assert(run(top, NULL, path, text, sizeof(text)) == 0);
	assert(strstr(text, "NTP PACKET ORIGINS - LAST 1h") != NULL);
	assert(
	    strstr(text, "1    GB") != NULL && strstr(text, "2    US") != NULL);
	assert(strstr(text, "Total packets: 400") != NULL);

	assert(run(report_country, "gb", path, text, sizeof(text)) == 0);
	assert(strncmp(text, "GB\n\n", 4) == 0 &&
	    strstr(text, " 1h  300") != NULL);
	assert(run(report_country, "ZZ", path, text, sizeof(text)) == 0);
	assert(strncmp(text, "ZZ\n\n", 4) == 0 &&
	    strstr(text, " 1h  0\n") != NULL);
	assert(run(report_country, "G1", path, text, sizeof(text)) == 1);

	assert(run(countries, NULL, path, text, sizeof(text)) == 0);
	assert(strstr(text, "No complete reporting windows available yet.") !=
	    NULL);

	assert(run(status, NULL, path, text, sizeof(text)) == 0);
	assert(strstr(text, "ntpgeo test-version\n") != NULL &&
	    strstr(text, "rows:     2\n") != NULL);

	assert(run(rate, NULL, path, text, sizeof(text)) == 0);
	assert(strstr(text, "NTP TRAFFIC RATE - LAST 1h") != NULL &&
	    strstr(text, "Total packets (legacy rows untyped): 400") != NULL);

	assert(run(stats, "7x", path, text, sizeof(text)) == 1);
	assert(run(stats, "1h", path, text, sizeof(text)) == 0);
	assert(strstr(text, "STATS 1h:") != NULL);

	assert(run(population, NULL, path, text, sizeof(text)) == 0);
	assert(strstr(text, "SOURCE POPULATION") != NULL);

	/*
	 * A missing database is an error, never an empty report or a new file.
	 */
	assert(
	    snprintf(missing, sizeof(missing), "%s/missing.db", directory) > 0);
	assert(run(top, NULL, missing, text, sizeof(text)) == 1 &&
	    text[0] == '\0');
	assert(access(missing, F_OK) == -1);

	registration();
	hostile_country();
	kinds_types();
	defensive();
	assert(unlink(path) == 0);
	(void)rmdir(directory);
	puts("report module tests passed: top, country, countries, status, "
	     "rate, stats, population, kinds and network types, stored "
	     "escapes, missing database");
	return 0;
}
