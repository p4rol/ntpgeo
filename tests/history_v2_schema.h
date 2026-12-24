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
#ifndef NTPGEO_TESTS_HISTORY_V2_SCHEMA_H
#define NTPGEO_TESTS_HISTORY_V2_SCHEMA_H

/*
 * Per-run tables as schemas 1 to 3 created them (session id text keys,
 * format tags), for upgrade and reader tests.
 */
static const char history_v2_schema_sql[] =
    "CREATE TABLE IF NOT EXISTS schema_version(id INTEGER PRIMARY KEY "
    "CHECK(id=1),version INTEGER NOT NULL);"
    "CREATE TABLE IF NOT EXISTS capture_session("
    "session_id TEXT PRIMARY KEY,session_format INTEGER NOT NULL,metric_format "
    "INTEGER NOT NULL,"
    "interval_format INTEGER NOT NULL,start_us INTEGER NOT NULL,end_us "
    "INTEGER,closed INTEGER NOT NULL DEFAULT 0,"
    "lost_jobs INTEGER NOT NULL DEFAULT 0,lost_packets INTEGER NOT NULL "
    "DEFAULT 0,write_failures INTEGER NOT NULL DEFAULT 0);"
    "CREATE TABLE IF NOT EXISTS capture_minute("
    "session_id TEXT NOT NULL,minute INTEGER NOT NULL,start_us INTEGER NOT "
    "NULL,end_us INTEGER NOT NULL,"
    "duration_us INTEGER NOT NULL,closed INTEGER NOT NULL,complete INTEGER NOT "
    "NULL,"
    "metric_format INTEGER NOT NULL,interval_format INTEGER NOT NULL,errors "
    "INTEGER NOT NULL,"
    "seen INTEGER NOT NULL,rejected INTEGER NOT NULL,ignored INTEGER NOT "
    "NULL,pre_truncated INTEGER NOT NULL,"
    "accounted INTEGER NOT NULL,requests INTEGER NOT NULL,data INTEGER NOT "
    "NULL,control INTEGER NOT NULL,"
    "private INTEGER NOT NULL,invalid INTEGER NOT NULL,truncated INTEGER NOT "
    "NULL,"
    "interval_count INTEGER NOT NULL,interval_sum REAL NOT NULL,interval_hist "
    "TEXT NOT NULL,"
    "PRIMARY KEY(session_id,minute));"
    "CREATE INDEX IF NOT EXISTS capture_minute_time ON capture_minute(minute);"
    "CREATE TABLE IF NOT EXISTS capture_dimension("
    "session_id TEXT NOT NULL,minute INTEGER NOT NULL,country TEXT NOT "
    "NULL,asn INTEGER NOT NULL,family INTEGER NOT NULL,"
    "requests INTEGER NOT NULL,data INTEGER NOT NULL,control INTEGER NOT "
    "NULL,private INTEGER NOT NULL,"
    "invalid INTEGER NOT NULL,truncated INTEGER NOT NULL,"
    "v1 INTEGER NOT NULL,v2 INTEGER NOT NULL,v3 INTEGER NOT NULL,v4 INTEGER "
    "NOT NULL,"
    "m1 INTEGER NOT NULL,m2 INTEGER NOT NULL,m3 INTEGER NOT NULL,m4 INTEGER "
    "NOT NULL,"
    "m5 INTEGER NOT NULL,m6 INTEGER NOT NULL,m7 INTEGER NOT NULL,"
    "PRIMARY KEY(session_id,minute,country,asn,family));"
    "CREATE INDEX IF NOT EXISTS capture_dimension_time ON "
    "capture_dimension(minute);"
    "CREATE TABLE IF NOT EXISTS capture_interval(session_id TEXT NOT "
    "NULL,minute INTEGER NOT NULL,"
    "bin INTEGER NOT NULL,interval_format INTEGER NOT NULL,count INTEGER NOT "
    "NULL,PRIMARY KEY(session_id,minute,bin));"
    "CREATE INDEX IF NOT EXISTS capture_interval_time ON "
    "capture_interval(minute);";

/* Schema 3 (3.8.0) kept run keys in their own table. */
static const char history_v3_run_schema_sql[] =
    "CREATE TABLE IF NOT EXISTS capture_run(run INTEGER PRIMARY KEY,session_id "
    "TEXT NOT NULL UNIQUE);";

/*
 * The schema-2 address table as 3.7.0 created it, for upgrade and reader
 * tests. Production code never creates it; it only reads and drops it.
 */
static const char history_v2_source_schema_sql[] =
    "CREATE TABLE IF NOT EXISTS capture_source("
    "session_id TEXT NOT NULL,minute INTEGER NOT NULL,family INTEGER NOT "
    "NULL,source BLOB NOT NULL,"
    "country TEXT NOT NULL,asn INTEGER NOT NULL,packets INTEGER NOT "
    "NULL,client_requests INTEGER NOT NULL,"
    "first_seen REAL NOT NULL,last_seen REAL NOT NULL,client_first REAL NOT "
    "NULL,client_last REAL NOT NULL,"
    "interval_format INTEGER NOT NULL,interval_count INTEGER NOT "
    "NULL,interval_sum REAL NOT NULL,"
    "interval_hist TEXT NOT NULL,version_mask INTEGER NOT NULL,poll_flags "
    "INTEGER NOT NULL,"
    "first_interval_prev REAL NOT NULL,first_interval REAL NOT NULL,"
    "PRIMARY KEY(session_id,minute,family,source)) WITHOUT ROWID;"
    "CREATE INDEX IF NOT EXISTS capture_source_time ON capture_source(minute);"
    "CREATE INDEX IF NOT EXISTS capture_source_country_time ON "
    "capture_source(country,minute);"
    "CREATE INDEX IF NOT EXISTS capture_source_asn_time ON "
    "capture_source(asn,minute);";

#endif
