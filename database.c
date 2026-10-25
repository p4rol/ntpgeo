#include "database.h"

#include <sys/stat.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

#include "historical_stats.h"

static int
database_error(struct database *database, int rc)
{
	db_sql_context_set_error(&database->status, rc,
	    database->handle ? sqlite3_errmsg(database->handle) : "database is closed");
	return -1;
}

void
database_init(struct database *database, const char *path)
{
	memset(database, 0, sizeof(*database));
	database->path = path;
	db_sql_context_init(&database->status, NULL, path, 0);
}

int
database_mkdir_parent(const char *path)
{
	char tmp[PATH_MAX];
	char *slash;
	if (path == NULL || strlen(path) >= sizeof(tmp)) return -1;
	memcpy(tmp, path, strlen(path) + 1);
	slash = strrchr(tmp, '/');
	if (slash == NULL || slash == tmp) return 0;
	*slash = '\0';
	if (mkdir(tmp, 0755) == -1 && errno != EEXIST) return -1;
	return 0;
}

int
database_exec(struct database *database, const char *sql)
{
	char *error = NULL;
	int rc;
	if (database == NULL || database->handle == NULL || sql == NULL) return -1;
	rc = sqlite3_exec(database->handle, sql, NULL, NULL, &error);
	if (rc != SQLITE_OK) {
		fprintf(stderr, "ntpgeo: sqlite: %s\n",
		    error ? error : sqlite3_errmsg(database->handle));
		database_error(database, rc);
		sqlite3_free(error);
		return -1;
	}
	return 0;
}

int
database_schema_version(struct database *database, int *version)
{
	sqlite3_stmt *st = NULL;
	int rc;
	sqlite3_int64 raw_version;
	if (database == NULL || database->handle == NULL || version == NULL) return -1;
	*version = 0;
	rc = sqlite3_prepare_v2(database->handle, "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_version'", -1, &st, NULL);
	if (rc != SQLITE_OK) return database_error(database, rc);
	rc = sqlite3_step(st);
	sqlite3_finalize(st);
	if (rc == SQLITE_DONE) return 0;
	if (rc != SQLITE_ROW) return database_error(database, rc);
	rc = sqlite3_prepare_v2(database->handle, "SELECT id,version FROM schema_version", -1, &st, NULL);
	if (rc != SQLITE_OK) return database_error(database, rc);
	rc = sqlite3_step(st);
	if (rc != SQLITE_ROW || sqlite3_column_type(st, 0) != SQLITE_INTEGER ||
	    sqlite3_column_int64(st, 0) != 1 || sqlite3_column_type(st, 1) != SQLITE_INTEGER) {
		sqlite3_finalize(st);
		return database_error(database, rc == SQLITE_ROW || rc == SQLITE_DONE ? SQLITE_CORRUPT : rc);
	}
	raw_version = sqlite3_column_int64(st, 1);
	if (raw_version < 1 || raw_version > HISTORY_SCHEMA_VERSION) {
		fprintf(stderr, "ntpgeo: unsupported schema_version %lld; refusing database\n", (long long)raw_version);
		sqlite3_finalize(st);
		return database_error(database, SQLITE_CORRUPT);
	}
	*version = (int)raw_version;
	rc = sqlite3_step(st);
	sqlite3_finalize(st);
	if (rc != SQLITE_DONE) {
		fprintf(stderr, "ntpgeo: unsupported/corrupt schema_version %d; refusing database\n", *version);
		return database_error(database, rc == SQLITE_ROW ? SQLITE_CORRUPT : rc);
	}
	return 0;
}

void
database_rollback_if_active(struct database *database)
{
	if (database != NULL && database->handle != NULL && !sqlite3_get_autocommit(database->handle))
		(void)database_exec(database, "ROLLBACK;");
}

int
database_source_interval_schema(struct database *database)
{
	sqlite3_stmt *st = NULL;
	int found = 0, rc, own_transaction;
	if (database == NULL || database->handle == NULL) return -1;
	own_transaction = sqlite3_get_autocommit(database->handle);
	if (own_transaction && database_exec(database, "BEGIN IMMEDIATE;") == -1) return -1;
	rc = sqlite3_prepare_v2(database->handle, "PRAGMA table_info(source_minute)", -1, &st, NULL);
	if (rc != SQLITE_OK) goto rollback;
	while ((rc = sqlite3_step(st)) == SQLITE_ROW)
		if (strcmp((const char *)sqlite3_column_text(st, 1), "interval_format") == 0) found = 1;
	sqlite3_finalize(st); st = NULL;
	if (rc != SQLITE_DONE) goto rollback;
	/* Old rows remain format 0; tagged rows must have the 11-bin shape. */
	if (!found && database_exec(database, "ALTER TABLE source_minute ADD COLUMN interval_format INTEGER NOT NULL DEFAULT 0 "
	    "CHECK(interval_format=0 OR (interval_format=1 AND "
	    "length(interval_hist)-length(replace(interval_hist,',',''))=10));") == -1) goto rollback;
	if (own_transaction && database_exec(database, "COMMIT;") == -1) goto rollback;
	return 0;
rollback:
	if (rc != SQLITE_OK && rc != SQLITE_DONE) database_error(database, rc);
	if (st != NULL) sqlite3_finalize(st);
	if (own_transaction) database_rollback_if_active(database);
	return -1;
}

int
database_source_history_schema(struct database *database)
{
	sqlite3_stmt *st = NULL;
	int format = 0, coverage = 0, rc;
	if (database == NULL || database->handle == NULL) return -1;
	rc = sqlite3_prepare_v2(database->handle, "PRAGMA table_info(capture_minute)", -1, &st, NULL);
	if (rc != SQLITE_OK) return database_error(database, rc);
	while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
		const char *name = (const char *)sqlite3_column_text(st, 1);
		if (strcmp(name, "source_format") == 0) format = 1;
		if (strcmp(name, "source_coverage") == 0) coverage = 1;
	}
	sqlite3_finalize(st);
	if (rc != SQLITE_DONE) return database_error(database, rc);
	if (!format && database_exec(database, "ALTER TABLE capture_minute ADD COLUMN source_format INTEGER NOT NULL DEFAULT 0;") == -1) return -1;
	if (!coverage && database_exec(database, "ALTER TABLE capture_minute ADD COLUMN source_coverage INTEGER NOT NULL DEFAULT 0;") == -1) return -1;
	return database_exec(database, history_source_schema_sql);
}

int
database_open(struct database *database)
{
	int schema, rc;
	if (database == NULL || database->handle != NULL || database->path == NULL) return -1;
	database->readonly = 0;
	if (database_mkdir_parent(database->path) == -1) {
		perror("ntpgeo: mkdir");
		return database_error(database, SQLITE_CANTOPEN);
	}
	rc = sqlite3_open(database->path, &database->handle);
	db_sql_context_init(&database->status, database->handle, database->path, 0);
	if (rc != SQLITE_OK) {
		fprintf(stderr, "ntpgeo: sqlite open %s: %s\n", database->path,
		    database->handle ? sqlite3_errmsg(database->handle) : "allocation failed");
		database_error(database, rc);
		goto fail;
	}
	rc = sqlite3_busy_timeout(database->handle, 5000);
	if (rc != SQLITE_OK) {
		fprintf(stderr, "ntpgeo: sqlite busy timeout: %s\n", sqlite3_errmsg(database->handle));
		database_error(database, rc);
		goto fail;
	}
	if (database_schema_version(database, &schema) == -1 ||
	    database_exec(database, "BEGIN IMMEDIATE;") == -1 ||
	    database_schema_version(database, &schema) == -1) goto fail;
	if (database_exec(database,
	    "CREATE TABLE IF NOT EXISTS traffic ("
	    "minute INTEGER NOT NULL,"
	    "country TEXT NOT NULL,"
	    "family INTEGER NOT NULL,"
	    "packets INTEGER NOT NULL,"
	    "PRIMARY KEY(minute,country,family));") == -1 ||
	    database_exec(database, "CREATE INDEX IF NOT EXISTS traffic_minute "
	    "ON traffic(minute);") == -1) goto fail;
	if (database_exec(database, "CREATE TABLE IF NOT EXISTS minute_stats ("
	    "minute INTEGER PRIMARY KEY,packets INTEGER NOT NULL);") == -1) goto fail;
	if (database_exec(database, "CREATE TABLE IF NOT EXISTS source_minute ("
	    "minute INTEGER NOT NULL,family INTEGER NOT NULL,source BLOB NOT NULL,"
	    "country TEXT NOT NULL,asn INTEGER NOT NULL,packets INTEGER NOT NULL,"
	    "first_seen REAL NOT NULL,last_seen REAL NOT NULL,interval_count INTEGER NOT NULL,"
	    "interval_sum REAL NOT NULL,interval_min REAL NOT NULL,interval_max REAL NOT NULL,"
	    "interval_hist TEXT NOT NULL,PRIMARY KEY(minute,family,source));") == -1 ||
	    database_exec(database, "CREATE INDEX IF NOT EXISTS source_minute_minute ON source_minute(minute);") == -1 ||
	    database_exec(database, "CREATE INDEX IF NOT EXISTS source_minute_country_minute ON source_minute(country,minute);") == -1 ||
	    database_exec(database, "CREATE INDEX IF NOT EXISTS source_minute_asn_minute ON source_minute(asn,minute);") == -1 ||
	    database_exec(database, "CREATE INDEX IF NOT EXISTS source_minute_family_source ON source_minute(family,source);") == -1) goto fail;
	if (database_source_interval_schema(database) == -1 ||
	    database_exec(database, history_schema_sql) == -1 ||
	    database_source_history_schema(database) == -1 ||
	    database_exec(database, "INSERT INTO schema_version(id,version) VALUES(1,2) ON CONFLICT(id) DO UPDATE SET version=2;") == -1 ||
	    database_exec(database, "COMMIT;") == -1) goto fail;
	if (database_exec(database, "PRAGMA journal_mode=WAL;") == -1 ||
	    database_exec(database, "PRAGMA synchronous=NORMAL;") == -1 ||
	    database_exec(database, "PRAGMA cache_size=-32768;") == -1) goto fail;
	return 0;
fail:
	(void)database_close(database);
	return -1;
}

int
database_open_readonly(struct database *database)
{
	int schema, rc;
	if (database == NULL || database->handle != NULL || database->path == NULL) return -1;
	database->readonly = 1;
	rc = sqlite3_open_v2(database->path, &database->handle, SQLITE_OPEN_READONLY, NULL);
	db_sql_context_init(&database->status, database->handle, database->path, 1);
	if (rc != SQLITE_OK) {
		fprintf(stderr, "ntpgeo: read-only SQLite open: %s\n",
		    database->handle ? sqlite3_errmsg(database->handle) : "allocation failed");
		database_error(database, rc);
		goto fail;
	}
	/* TEMP tables are in memory; never migrate, change WAL, or create a DB. */
	rc = sqlite3_busy_timeout(database->handle, 5000);
	if (rc != SQLITE_OK) { database_error(database, rc); goto fail; }
	if (database_exec(database, "PRAGMA temp_store=MEMORY;") == -1 ||
	    database_exec(database, "BEGIN;") == -1) goto fail;
	if (database_schema_version(database, &schema) == -1) {
		/* Reports must say why they cannot read; WAL readers commonly fail
		 * because the -shm file cannot be created beside the database. */
		rc = sqlite3_errcode(database->handle);
		fprintf(stderr, "ntpgeo: cannot read database %s: %s\n", database->path, sqlite3_errmsg(database->handle));
		if (rc == SQLITE_CANTOPEN || rc == SQLITE_READONLY)
			fprintf(stderr, "ntpgeo: reading a WAL database needs its -wal and -shm files, "
			    "or write access to its directory to create them\n");
		goto fail;
	}
	return 0;
fail:
	(void)database_close(database);
	return -1;
}

int
database_close(struct database *database)
{
	int rc;
	if (database == NULL || database->handle == NULL) return 0;
	rc = sqlite3_close(database->handle);
	if (rc != SQLITE_OK) return database_error(database, rc);
	database->handle = NULL;
	database->status.database = NULL;
	database->status.transaction_active = 0;
	return 0;
}
