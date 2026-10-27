#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../history_query.h"

static void
sql(sqlite3 *db, const char *text)
{
	char *error = NULL;
	int rc = sqlite3_exec(db, text, NULL, NULL, &error);
	if (rc != SQLITE_OK)
		fprintf(stderr, "%s: %s\n", text, error);
	sqlite3_free(error);
	assert(rc == SQLITE_OK);
}

static void
schema(sqlite3 *db)
{
	sql(db,
	    "CREATE TABLE source_minute(minute INTEGER,family INTEGER,source "
	    "BLOB,"
	    "country TEXT,asn INTEGER,packets INTEGER,first_seen "
	    "REAL,last_seen REAL,"
	    "interval_count INTEGER,interval_sum REAL,interval_min "
	    "REAL,interval_max REAL)");
}

static void
insert(sqlite3 *db, int minute, int family, unsigned int key,
    const char *country, int asn, int packets, double first, double last)
{
	sqlite3_stmt *statement = NULL;
	/*
	 * Embedded zero and non-ASCII bytes must remain part of source
	 * identity.
	 */
	unsigned char source[4] = {0, (unsigned char)(key >> 16),
	    (unsigned char)(key >> 8), (unsigned char)key};
	assert(sqlite3_prepare_v2(db,
		   "INSERT INTO source_minute VALUES(?,?,?,?,?,?,?,?,0,0,0,0)",
		   -1, &statement, NULL) == SQLITE_OK);
	assert(sqlite3_bind_int(statement, 1, minute) == SQLITE_OK);
	assert(sqlite3_bind_int(statement, 2, family) == SQLITE_OK);
	assert(sqlite3_bind_blob(statement, 3, source, sizeof(source),
		   SQLITE_STATIC) == SQLITE_OK);
	assert(sqlite3_bind_text(statement, 4, country, -1, SQLITE_STATIC) ==
	    SQLITE_OK);
	assert(sqlite3_bind_int(statement, 5, asn) == SQLITE_OK);
	assert(sqlite3_bind_int(statement, 6, packets) == SQLITE_OK);
	assert(sqlite3_bind_double(statement, 7, first) == SQLITE_OK);
	assert(sqlite3_bind_double(statement, 8, last) == SQLITE_OK);
	assert(sqlite3_step(statement) == SQLITE_DONE);
	assert(sqlite3_finalize(statement) == SQLITE_OK);
}

static void
clean(sqlite3 *db)
{
	sqlite3_stmt *statement = NULL;
	assert(sqlite3_next_stmt(db, NULL) == NULL);
	assert(sqlite3_prepare_v2(db,
		   "SELECT COUNT(*) FROM sqlite_temp_master WHERE name IN"
		   "('source_minute','pop_minute','pop_source')",
		   -1, &statement, NULL) == SQLITE_OK);
	assert(sqlite3_step(statement) == SQLITE_ROW);
	assert(sqlite3_column_int(statement, 0) == 0);
	assert(sqlite3_finalize(statement) == SQLITE_OK);
}

static struct history_legacy_population_result
run(sqlite3 *db, int hours, const char *country, int asn, int family)
{
	struct history_query query;
	struct history_legacy_population_result result;
	history_query_attach(&query, db);
	assert(history_query_legacy_population(&query, hours, country, asn,
		   family, "", &result) == 0);
	clean(db);
	history_query_close(&query);
	assert(sqlite3_get_autocommit(db));
	return result;
}

static void
empty_and_malformed(void)
{
	sqlite3 *db = NULL;
	struct history_query query;
	struct history_legacy_population_result result;
	assert(sqlite3_open(":memory:", &db) == SQLITE_OK);
	schema(db);
	result = run(db, 1, "", -1, 0);
	assert(result.session_supported && !result.has_data && !result.end &&
	    !result.hour_count);
	assert(sqlite3_close(db) == SQLITE_OK);
	assert(sqlite3_open(":memory:", &db) == SQLITE_OK);
	sql(db,
	    "CREATE TABLE source_minute(minute INTEGER);INSERT INTO "
	    "source_minute VALUES(700)");
	history_query_attach(&query, db);
	memset(&result, 0xff, sizeof(result));
	assert(history_query_legacy_population(&query, 1, "", -1, 0, "",
		   &result) == -1);
	assert(!result.sources && !result.has_data);
	assert(strstr(history_query_error(&query), "column") != NULL);
	clean(db);
	history_query_close(&query);
	assert(sqlite3_get_autocommit(db));
	/*
	 * An unsupported run must not query/reinterpret even a malformed
	 * schema.
	 */
	history_query_attach(&query, db);
	assert(history_query_legacy_population(&query, 1, "", -1, 0, "run",
		   &result) == 0);
	assert(
	    !result.session_supported && !result.has_data && !result.sources);
	history_query_close(&query);
	assert(sqlite3_close(db) == SQLITE_OK);
	/*
	 * Schema-4 files have no legacy table: that is no legacy data, not an
	 * error.
	 */
	assert(sqlite3_open(":memory:", &db) == SQLITE_OK);
	history_query_attach(&query, db);
	assert(history_query_legacy_population(&query, 1, "", -1, 0, "",
		   &result) == 0);
	assert(!result.has_data && result.session_supported && !result.sources);
	history_query_close(&query);
	assert(sqlite3_get_autocommit(db));
	assert(sqlite3_close(db) == SQLITE_OK);
}

static void
mixed_filters_hourly(void)
{
	int i;
	sqlite3 *db = NULL;
	struct history_legacy_population_result result;
	assert(sqlite3_open(":memory:", &db) == SQLITE_OK);
	schema(db);
	insert(db, 359, AF_INET, 99, "US", 10, 1000, 21540, 21540);
	insert(db, 360, AF_INET, 1, "US", 10, 2, 21600, 21660);
	insert(db, 420, AF_INET, 1, "GB", 20, 3, 25200, 25201);
	insert(db, 360, AF_INET6, 1, "US", 10, 1, 21600, 21600);
	insert(db, 420, AF_INET, 2, "GB", 20, 6, 25200, 25500);
	insert(db, 719, AF_INET, 3, "US", 10, 11, 43140, 43140);
	insert(db, 360, AF_INET, 4, "US", 10, 31, 21600, 43140);
	result = run(db, 6, "", -1, 0);
	assert(result.has_data && result.start == 360 && result.end == 720);
	assert(result.sources == 5 && result.packets == 54);
	assert(result.packet_sources[0] == 1 && result.bucket_packets[0] == 1);
	assert(result.packet_sources[1] == 1 && result.bucket_packets[1] == 5);
	assert(result.packet_sources[2] == 1 && result.bucket_packets[2] == 6);
	assert(result.packet_sources[3] == 1 && result.bucket_packets[3] == 11);
	assert(result.packet_sources[4] == 1 && result.bucket_packets[4] == 31);
	assert(result.lifetime[0] == 2 && result.lifetime[2] == 1 &&
	    result.lifetime[4] == 2);
	assert(result.lifetime[7] == 1);
	for (i = 0; i < 4; i++)
		assert(result.top_packets[i] == 54);
	assert(result.hour_count == 6 && result.hours[0].hour == 6);
	assert(result.hours[0].active == 3 && result.hours[0].new_sources == 3);
	assert(result.hours[0].preexisting == 0 &&
	    result.hours[0].absent_now == 0 && result.hours[0].cumulative == 3);
	assert(result.hours[1].active == 2 && result.hours[1].new_sources == 1);
	assert(result.hours[1].preexisting == 1 &&
	    result.hours[1].absent_now == 2 && result.hours[1].cumulative == 4);
	assert(result.hours[2].active == 0 && result.hours[2].absent_now == 2);
	assert(result.hours[5].active == 1 &&
	    result.hours[5].new_sources == 1 &&
	    result.hours[5].cumulative == 5);
	result = run(db, 6, "US", -1, 0);
	assert(result.sources == 4 && result.packets == 45 &&
	    result.bucket_packets[1] == 2);
	assert(result.hours[1].active == 0 && result.hours[1].absent_now == 3);
	result = run(db, 6, "", 20, 0);
	assert(result.sources == 2 && result.packets == 9 &&
	    result.hours[1].new_sources == 2);
	result = run(db, 6, "", -1, AF_INET6);
	assert(result.sources == 1 && result.packets == 1);
	result = run(db, 6, "US", 10, AF_INET);
	assert(result.sources == 3 && result.packets == 44);
	result = run(db, 6, "ZZ", 10, AF_INET);
	assert(result.has_data && result.sources == 0 && result.packets == 0 &&
	    result.hour_count == 6);
	/*
	 * Exact source keys, not text casts or printable address
	 * approximations.
	 */
	insert(db, 719, AF_INET, 256, "US", 10, 1, 43140, 43140);
	result = run(db, 6, "", -1, 0);
	assert(result.sources == 6 && result.packets == 55);
	insert(db, 720, AF_INET, 5, "US", 10, 1, 43200, 43200);
	result = run(db, 72, "", -1, 0);
	/* Window clamped to Unix minute zero. */
	assert(result.hour_count == 13);
	insert(db, 5000, AF_INET, 6, "US", 10, 1, 300000, 300000);
	result = run(db, 72, "", -1, 0);
	assert(result.start == 681 && result.end == 5001 &&
	    result.hour_count == 73);
	assert(result.hours[0].hour == 11 && result.hours[72].hour == 83);
	assert(sqlite3_close(db) == SQLITE_OK);
}

static void
buckets_and_concentration(void)
{
	static const int packets[] = {1, 2, 5, 6, 10, 11, 30, 31, 100, 101,
	    1000, 1001, 10000, 10001, 100000, 100001};
	static const int lifetimes[] = {0, 59, 60, 299, 300, 1799, 1800, 3599,
	    3600, 21599, 21600, 43199, 43200, 86399, 86400, -1};
	static const uint64_t counts[] = {1, 2, 2, 2, 2, 2, 2, 2, 1};
	static const uint64_t weights[] = {1, 7, 16, 41, 131, 1101, 11001,
	    110001, 100001};
	sqlite3 *db = NULL;
	struct history_legacy_population_result result;
	assert(sqlite3_open(":memory:", &db) == SQLITE_OK);
	schema(db);
	for (unsigned int i = 0; i < sizeof(packets) / sizeof(packets[0]); i++)
		insert(db, 719, AF_INET, i, "US", 10, packets[i], 43140,
		    43140 + lifetimes[i]);
	result = run(db, 1, "", -1, 0);
	assert(result.sources == 16);
	for (int i = 0; i < HISTORY_LEGACY_PACKET_BUCKETS; i++) {
		assert(result.packet_sources[i] == counts[i]);
		assert(result.bucket_packets[i] == weights[i]);
	}
	assert(result.lifetime[0] == 3);
	for (int i = 1; i < 7; i++)
		assert(result.lifetime[i] == 2);
	sql(db, "DELETE FROM source_minute;BEGIN");
	for (unsigned int i = 1; i <= 10005; i++)
		insert(db, 719, AF_INET, i, "US", 10, (int)i, 43140, 43140);
	sql(db, "COMMIT");
	result = run(db, 1, "", -1, 0);
	assert(
	    result.sources == 10005 && result.packets == 10005ULL * 10006 / 2);
	for (unsigned int i = 0, top = 10; i < 4; i++, top *= 10)
		assert(
		    result.top_packets[i] == (uint64_t)top * (20011 - top) / 2);
	assert(sqlite3_close(db) == SQLITE_OK);
}

static int
deny_sum(void *context, int action, const char *one, const char *two,
    const char *database, const char *trigger)
{
	(void)one;
	(void)database;
	(void)trigger;
	if (action == SQLITE_FUNCTION && two != NULL &&
	    strcmp(two, "sum") == 0 &&
	    (context == NULL || --*(int *)context == 0))
		return SQLITE_DENY;
	return SQLITE_OK;
}

static int
interrupt_once(void *context)
{
	int *remaining = context;
	return --*remaining == 0;
}

static void
failures_and_transactions(void)
{
	int i;
	sqlite3 *db = NULL;
	struct history_query query;
	struct history_legacy_population_result result;
	assert(sqlite3_open(":memory:", &db) == SQLITE_OK);
	schema(db);
	insert(db, 719, AF_INET, 1, "US", 1, 1, 43140, 43140);
	history_query_attach(&query, db);
	assert(sqlite3_set_authorizer(db, deny_sum, NULL) == SQLITE_OK);
	assert(history_query_legacy_population(&query, 1, "", -1, 0, "",
		   &result) == -1);
	assert(!result.has_data && !result.packets);
	assert(sqlite3_set_authorizer(db, NULL, NULL) == SQLITE_OK);
	clean(db);
	history_query_close(&query);
	for (i = 1; i <= 40; i++) {
		int rc;
		int remaining = i;
		history_query_attach(&query, db);
		assert(sqlite3_set_authorizer(db, deny_sum, &remaining) ==
		    SQLITE_OK);
		rc = history_query_legacy_population(&query, 1, "", -1, 0, "",
		    &result);
		assert(rc == (remaining <= 0 ? -1 : 0));
		assert(sqlite3_set_authorizer(db, NULL, NULL) == SQLITE_OK);
		clean(db);
		history_query_close(&query);
		assert(sqlite3_get_autocommit(db));
	}
	char oversized_country[2048];
	memset(oversized_country, 'X', sizeof(oversized_country) - 1);
	oversized_country[sizeof(oversized_country) - 1] = '\0';
	int old_limit = sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 1024);
	history_query_attach(&query, db);
	assert(history_query_legacy_population(&query, 1, oversized_country, -1,
		   0, "", &result) == -1);
	assert(strstr(history_query_error(&query), "too big") != NULL);
	clean(db);
	history_query_close(&query);
	(void)sqlite3_limit(db, SQLITE_LIMIT_LENGTH, old_limit);
	/*
	 * Interrupt preparation/materialization/aggregation at different VM
	 * steps.
	 */
	for (i = 1; i < 1500; i += 7) {
		int rc;
		int remaining = i;
		history_query_attach(&query, db);
		sqlite3_progress_handler(db, 1, interrupt_once, &remaining);
		rc = history_query_legacy_population(&query, 1, "", -1, 0, "",
		    &result);
		sqlite3_progress_handler(db, 0, NULL, NULL);
		assert(rc == 0 || rc == -1);
		if (rc == -1)
			assert(!result.has_data && !result.packets);
		clean(db);
		history_query_close(&query);
		assert(sqlite3_get_autocommit(db));
	}
	/*
	 * Population inside a caller-owned transaction leaves no temp objects
	 * behind.
	 */
	sql(db, "BEGIN");
	history_query_attach(&query, db);
	assert(history_query_legacy_population(&query, 1, "", -1, 0, "",
		   &result) == 0);
	assert(result.has_data && result.sources == 1 && result.packets == 1);
	history_query_close(&query);
	/* Caller-owned transaction is preserved. */
	assert(!sqlite3_get_autocommit(db));
	clean(db);
	sql(db, "ROLLBACK");
	history_query_close(&query);
	assert(sqlite3_close(db) == SQLITE_OK);
}

static uint64_t
checksum(const char *path, struct stat *st)
{
	FILE *file = fopen(path, "rb");
	uint64_t hash = 1469598103934665603ULL;
	int byte;
	assert(file != NULL && stat(path, st) == 0);
	while ((byte = fgetc(file)) != EOF)
		hash = (hash ^ (unsigned int)byte) * 1099511628211ULL;
	assert(!ferror(file) && fclose(file) == 0);
	return hash;
}

static void
readonly_snapshot(void)
{
	char path[] = "/tmp/ntpgeo-legacy-test.XXXXXXXX";
	int fd = mkstemp(path);
	sqlite3 *db = NULL;
	struct history_query query;
	struct history_legacy_population_result result, again;
	struct stat before, after;
	uint64_t hash;
	assert(fd >= 0 && close(fd) == 0);
	assert(sqlite3_open(path, &db) == SQLITE_OK);
	schema(db);
	insert(db, 719, AF_INET, 1, "US", 1, 2, 43140, 43140);
	assert(sqlite3_close(db) == SQLITE_OK);
	hash = checksum(path, &before);
	assert(history_query_open(&query, path) == 0);
	assert(sqlite3_db_readonly(query.database, "main") == 1);
	assert(history_query_legacy_population(&query, 1, "", -1, 0, "",
		   &result) == 0);
	assert(result.sources == 1 && result.packets == 2);
	history_query_close(&query);
	assert(checksum(path, &after) == hash &&
	    before.st_size == after.st_size &&
	    before.st_mtime == after.st_mtime);
	assert(sqlite3_open(path, &db) == SQLITE_OK);
	sql(db, "PRAGMA journal_mode=WAL");
	assert(history_query_open(&query, path) == 0);
	assert(history_query_legacy_population(&query, 1, "", -1, 0, "",
		   &result) == 0);
	insert(db, 719, AF_INET6, 1, "GB", 2, 5, 43140, 43140);
	assert(history_query_legacy_population(&query, 1, "", -1, 0, "",
		   &again) == 0);
	assert(memcmp(&result, &again, sizeof(result)) == 0);
	history_query_close(&query);
	/*
	 * The typed result remains usable after its query and temporary tables
	 * close.
	 */
	assert(result.packets == 2 && result.hours[0].active == 1);
	assert(history_query_open(&query, path) == 0);
	assert(history_query_legacy_population(&query, 1, "", -1, 0, "",
		   &again) == 0);
	assert(again.sources == 2 && again.packets == 7);
	history_query_close(&query);
	assert(sqlite3_close(db) == SQLITE_OK);
	assert(unlink(path) == 0);
}

int
main(void)
{
	empty_and_malformed();
	mixed_filters_hourly();
	buckets_and_concentration();
	failures_and_transactions();
	readonly_snapshot();
	puts("legacy history tests passed: exact aggregates, filters, "
	     "identity, cleanup, readonly snapshot");
	return 0;
}
