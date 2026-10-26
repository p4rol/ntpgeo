#ifndef NTPGEO_TESTS_HISTORY_V2_SCHEMA_H
#define NTPGEO_TESTS_HISTORY_V2_SCHEMA_H

/* The schema-2 address table as 3.7.0 created it, for upgrade and reader
 * tests. Production code never creates it; it only reads and drops it. */
static const char history_v2_source_schema_sql[] =
	"CREATE TABLE IF NOT EXISTS capture_source("
	"session_id TEXT NOT NULL,minute INTEGER NOT NULL,family INTEGER NOT NULL,source BLOB NOT NULL,"
	"country TEXT NOT NULL,asn INTEGER NOT NULL,packets INTEGER NOT NULL,client_requests INTEGER NOT NULL,"
	"first_seen REAL NOT NULL,last_seen REAL NOT NULL,client_first REAL NOT NULL,client_last REAL NOT NULL,"
	"interval_format INTEGER NOT NULL,interval_count INTEGER NOT NULL,interval_sum REAL NOT NULL,"
	"interval_hist TEXT NOT NULL,version_mask INTEGER NOT NULL,poll_flags INTEGER NOT NULL,"
	"first_interval_prev REAL NOT NULL,first_interval REAL NOT NULL,"
	"PRIMARY KEY(session_id,minute,family,source)) WITHOUT ROWID;"
	"CREATE INDEX IF NOT EXISTS capture_source_time ON capture_source(minute);"
	"CREATE INDEX IF NOT EXISTS capture_source_country_time ON capture_source(country,minute);"
	"CREATE INDEX IF NOT EXISTS capture_source_asn_time ON capture_source(asn,minute);";

#endif
