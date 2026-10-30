#include <sys/socket.h>

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#include "../history_query.h"
#include "history_v2_schema.h"

/*
 * Deterministic database-row decoder fuzzing: every history table receives
 * rows whose columns carry random SQLite storage classes and boundary values,
 * then every typed query must return 0 or -1 without undefined behavior.
 * Built with -fsanitize=undefined -fsanitize-trap=undefined.
 */
#ifdef NDEBUG
#error "fuzz_history_rows requires assertions"
#endif

static uint64_t state = UINT64_C(0x9e3779b97f4a7c15);

static uint64_t
next(void)
{
	state ^= state << 13;
	state ^= state >> 7;
	state ^= state << 17;
	return state;
}

static void
exec(sqlite3 *db, const char *sql)
{
	char *error = NULL;
	if (sqlite3_exec(db, sql, NULL, NULL, &error) != SQLITE_OK) {
		fprintf(stderr, "%s: %s\n", sql, error);
		abort();
	}
}

static void
bind_random(sqlite3_stmt *st, int index, uint64_t minute_base)
{
	static const sqlite3_int64 edges[] = {0, 1, -1, 2, 10, 11, 60, 123, 255,
	    256, INT32_MAX, INT32_MIN, INT64_MAX, INT64_MIN, 28000000, 28000059,
	    1680000000000000LL};
	static const char *const texts[] = {"", "US", "??", "None",
	    "0,0,0,0,0,0,0,0,0,0,0", "1,2,3",
	    "18446744073709551616,0,0,0,0,0,0,0,0,0,0", "-1", "x",
	    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"};
	unsigned char blob[20];
	switch (next() % 8) {
		size_t i;
	case 0:
		(void)sqlite3_bind_null(st, index);
		break;
	case 1:
		(void)sqlite3_bind_int64(st, index,
		    edges[next() % (sizeof(edges) / sizeof(edges[0]))]);
		break;
	case 2:
		(void)sqlite3_bind_int64(st, index,
		    (sqlite3_int64)(minute_base + next() % 180));
		break;
	case 3:
		(void)sqlite3_bind_double(st, index,
		    (double)(int64_t)next() / 65536.0);
		break;
	case 4:
		(void)sqlite3_bind_text(st, index,
		    texts[next() % (sizeof(texts) / sizeof(texts[0]))], -1,
		    SQLITE_STATIC);
		break;
	case 5:
		for (i = 0; i < sizeof(blob); i++)
			blob[i] = (unsigned char)next();
		(void)sqlite3_bind_blob(st, index, blob,
		    (int)(1 + next() % sizeof(blob)), SQLITE_TRANSIENT);
		break;
	case 6:
		(void)sqlite3_bind_int64(st, index,
		    (sqlite3_int64)(next() % 4));
		break;
	default:
		(void)sqlite3_bind_int64(st, index, (sqlite3_int64)next());
		break;
	}
}

static void
fill(sqlite3 *db, const char *table, int rows, uint64_t minute_base)
{
	size_t used;
	int i;
	int r;
	char sql[4096];
	sqlite3_stmt *info = NULL, *insert = NULL;
	int columns = 0;
	(void)snprintf(sql, sizeof(sql), "PRAGMA table_info(%s)", table);
	assert(sqlite3_prepare_v2(db, sql, -1, &info, NULL) == SQLITE_OK);
	while (sqlite3_step(info) == SQLITE_ROW)
		columns++;
	assert(sqlite3_finalize(info) == SQLITE_OK);
	if (columns == 0)
		return;
	used = (size_t)snprintf(sql, sizeof(sql),
	    "INSERT OR IGNORE INTO %s VALUES(?", table);
	for (i = 1; i < columns; i++)
		used += (size_t)snprintf(sql + used, sizeof(sql) - used, ",?");
	(void)snprintf(sql + used, sizeof(sql) - used, ")");
	assert(sqlite3_prepare_v2(db, sql, -1, &insert, NULL) == SQLITE_OK);
	for (r = 0; r < rows; r++) {
		int c;
		(void)sqlite3_reset(insert);
		(void)sqlite3_clear_bindings(insert);
		for (c = 1; c <= columns; c++)
			bind_random(insert, c, minute_base);
		/* CHECK/NOT NULL rejections are expected. */
		(void)sqlite3_step(insert);
	}
	/* reports the last expected rejection */
	(void)sqlite3_finalize(insert);
}

static void
queries(sqlite3 *db, uint64_t minute_base)
{
	static const char *const countries[] = {"", "US", "GB", "??"};
	static const char *const sessions[] = {"",
	    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "x"};
	static const int hours[] = {1, 6, 24, 72};
	static const unsigned int windows[] = {5, 60, 360, 1440, 4320, 10080};
	struct history_query query;
	struct history_status_result status;
	struct history_stats_result stats;
	struct history_rate_result rate;
	struct history_country_result country;
	static struct history_countries_result all;
	static struct historical_result historical;
	static struct source_history_result sources;
	static struct history_legacy_population_result legacy;
	struct row rows[64];
	size_t count;
	uint64_t total, minute;
	const char *code = countries[next() % 4];
	int asn = (int)(next() % 3) - 1,
	    family = next() % 3 == 0 ? 0 :
	    next() % 2               ? AF_INET :
				       AF_INET6;
	int h = hours[next() % 4];
	history_query_attach(&query, db);
#define RC(call)                               \
	do {                                   \
		int rc_ = (call);              \
		assert(rc_ == 0 || rc_ == -1); \
	} while (0)
	RC(history_query_status(&query, &status));
	RC(history_query_stats(&query, minute_base, minute_base + next() % 240,
	    &stats));
	RC(history_query_rows(&query, h, rows, sizeof(rows) / sizeof(rows[0]),
	    &count, &total));
	if (count > sizeof(rows) / sizeof(rows[0]))
		abort();
	RC(history_query_latest_minute(&query, &minute));
	RC(history_query_rate(&query, h, &rate));
	RC(history_query_country(&query, "US", &country));
	RC(history_query_countries(&query, &all));
	if (all.row_count > 256)
		abort();
	RC(history_query_historical(&query, windows[next() % 6], code, asn,
	    family, &historical));
	RC(history_query_source_population(&query, minute_base,
	    minute_base + 1 + next() % 180, code, asn, family,
	    sessions[next() % 3], &sources));
	RC(history_query_source_coverage(&query, minute_base, minute_base + 60,
	    sessions[next() % 3]));
	RC(history_query_legacy_population(&query, h, code, asn, family,
	    sessions[next() % 2], &legacy));
	if (legacy.hour_count > HISTORY_LEGACY_HOURS)
		abort();
#undef RC
	history_query_close(&query);
	assert(sqlite3_get_autocommit(db));
}

int
main(int argc, char **argv)
{
	uint64_t seed;
	unsigned long i;
	static const char *const tables[] = {"schema_version",
	    "capture_session", "capture_minute", "capture_source",
	    "capture_run", "source_history", "capture_dimension",
	    "capture_interval", "traffic", "minute_stats", "source_minute"};
	unsigned long iterations = argc > 1 ?
	    (unsigned long)strtonum(argv[1], 0, 10000000, NULL) :
	    300;
	if (argc > 2)
		state = (uint64_t)strtonum(argv[2], 0, LLONG_MAX, NULL) | 1;
	seed = state;
	if (iterations == 0 || iterations > 1000000)
		return 2;
	for (i = 0; i < iterations; i++) {
		size_t t;
		int q;
		sqlite3 *db = NULL;
		uint64_t base = UINT64_C(28000000) + next() % 600;
		assert(sqlite3_open(":memory:", &db) == SQLITE_OK);
		/*
		 * Schema 4 or older per-run tables; address tables of either
		 * kind, both (a move part way) or neither; with or without
		 * reader views.
		 */
		if (next() % 4 != 0)
			exec(db,
			    next() % 2 ? history_schema_sql :
					 history_v2_schema_sql);
		if (next() % 2)
			exec(db, history_source_schema_sql);
		if (next() % 2)
			exec(db, history_v2_source_schema_sql);
		if (next() % 3 == 0)
			exec(db, history_v3_run_schema_sql);
		if (next() % 2)
			(void)sqlite3_exec(db, history_view_sql, NULL, NULL,
			    NULL);
		if (next() % 2)
			exec(db,
			    "CREATE TABLE IF NOT EXISTS traffic(minute "
			    "INTEGER,country TEXT,family INTEGER,packets "
			    "INTEGER);"
			    "CREATE TABLE IF NOT EXISTS minute_stats(minute "
			    "INTEGER PRIMARY KEY,packets INTEGER);"
			    "CREATE TABLE IF NOT EXISTS source_minute(minute "
			    "INTEGER,family INTEGER,source BLOB,country "
			    "TEXT,asn INTEGER,"
			    "packets INTEGER,first_seen REAL,last_seen "
			    "REAL,interval_count INTEGER,interval_sum "
			    "REAL,interval_min REAL,interval_max REAL)");
		else if (next() % 3 == 0)
			exec(db,
			    "CREATE TABLE IF NOT EXISTS source_minute(minute "
			    "INTEGER,family INTEGER,source BLOB)");
		for (t = 0; t < sizeof(tables) / sizeof(tables[0]); t++) {
			int present;
			sqlite3_stmt *exists = NULL;
			assert(sqlite3_prepare_v2(db,
				   "SELECT 1 FROM sqlite_master WHERE "
				   "type='table' AND name=?",
				   -1, &exists, NULL) == SQLITE_OK);
			assert(sqlite3_bind_text(exists, 1, tables[t], -1,
				   SQLITE_STATIC) == SQLITE_OK);
			present = sqlite3_step(exists) == SQLITE_ROW;
			assert(sqlite3_finalize(exists) == SQLITE_OK);
			if (present)
				fill(db, tables[t], (int)(next() % 40), base);
		}
		for (q = 0; q < 3; q++)
			queries(db, base);
		assert(sqlite3_close(db) == SQLITE_OK);
	}
	printf("history row fuzz passed: iterations=%lu seed=0x%llx\n",
	    iterations, (unsigned long long)seed);
	return 0;
}
