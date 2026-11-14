#ifndef HISTORICAL_STATS_H
#define HISTORICAL_STATS_H

#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "observability_stats.h"
#include "polling_stats.h"

#define HISTORY_SCHEMA_VERSION 5
/* History older than this is deleted by the writer, a batch at a time. */
#define HISTORY_RETENTION_MINUTES (7 * 24 * 60)
#define HISTORY_SOURCE_FORMAT 1
#define HISTORY_GROUP_SLOTS 4096
#define HISTORY_GROUP_LIMIT 3072
#define DB_DRAIN_TIMEOUT_MS 5000
#define DB_CANCEL_TIMEOUT_MS 1000
/* Under rc.d's 30 s stop timeout, with the drain timeout before it. */
#define DB_DRAIN_BUSY_MS 20000
#define HISTORY_ERROR_SOURCE_TRACKING 128ULL
/* Set by the schema-4 upgrade where old per-row format tags were not 1. */
#define HISTORY_ERROR_INCOMPATIBLE 256ULL
#ifndef HIST_BINS
#define HIST_BINS POLL_BINS
#endif

struct history_protocol {
	uint64_t outcomes[5], requests, versions[5], modes[8];
};
struct history_group {
	struct history_protocol counts;
	uint32_t asn;
	int family, used;
	char country[3];
};
struct history_totals {
	uint64_t seen, rejected, ignored, pre_truncated, accounted,
	    account_errors;
	uint64_t source_errors, gap_epoch, intervals, hist[11];
	double interval_sum;
};
struct history_period {
	char session[33];
	uint64_t minute, start_us, end_us, duration_us, errors;
	uint64_t session_start_us;
	struct history_protocol protocol;
	struct history_totals totals;
	int closed, session_closed;
	/*
	 * An earlier minute of the run to mark as well: its row gets these
	 * bits and is no longer complete. 0 and 0 for none.
	 */
	uint64_t amend_minute, amend_errors;
};
struct historical_result {
	uint64_t start_minute, end_minute, requested_minutes, covered_minutes;
	uint64_t complete_minutes, partial_minutes, missing_minutes,
	    incompatible_minutes;
	uint64_t observed_us, countries, asns;
	uint64_t actual_end_us;
	uint64_t sources, associations;
	int sources_available;
	struct history_protocol protocol;
	int qps_available;
	double request_qps;
	/* The newest minute was unfinished and the window ends before it. */
	int newest_left_out;
};

struct source_history_result {
	uint64_t sources, associations, runs, packets, requests, new_sources,
	    preexisting;
	uint64_t intervals, hist[11], boundary_excluded, ambiguous_rows,
	    incompatible_rows;
	double interval_sum;
	struct poll_summary cohorts;
	uint64_t top_packets[3];
	uint64_t request_sources[OBS_REQUEST_BUCKETS],
	    request_packets[OBS_REQUEST_BUCKETS];
	uint64_t zero_requests, zero_request_packets;
	uint64_t lifetime[OBS_LIFETIME_BUCKETS];
};

struct history_rate_result {
	uint64_t oldest, newest, start, end;
	uint64_t total, minutes, peak_packets, peak_minute;
	uint64_t rolling_packets[4], rolling_minutes[4];
	/* Minutes capture did not watch whole (rates leave them out). */
	uint64_t partial_minutes, rolling_partial[4];
	int has_data;
	/* The newest minute was unfinished and the window ends before it. */
	int newest_left_out;
};

struct history_country_result {
	uint64_t end, packets[6];
	int has_data;
};

struct history_country_row {
	char code[3];
	uint64_t values[6];
};

struct history_countries_result {
	uint64_t oldest, newest, present_minutes;
	uint64_t coverage[6], grand_totals[6];
	struct history_country_row rows[256];
	size_t row_count;
};

#define HISTORY_LEGACY_PACKET_BUCKETS 9
#define HISTORY_LEGACY_LIFETIME_BUCKETS 8
/* A half-open 72-hour minute window can intersect 73 UTC hours. */
#define HISTORY_LEGACY_HOURS 73

struct history_legacy_hour {
	uint64_t hour;
	uint64_t active, new_sources, preexisting, absent_now, cumulative;
};

/* Untyped packet evidence only: no mode-3, polling, or device inference. */
struct history_legacy_population_result {
	uint64_t start, end, sources, packets;
	uint64_t packet_sources[HISTORY_LEGACY_PACKET_BUCKETS];
	uint64_t bucket_packets[HISTORY_LEGACY_PACKET_BUCKETS];
	/* The last lifetime counter overlaps the seven duration buckets. */
	uint64_t lifetime[HISTORY_LEGACY_LIFETIME_BUCKETS];
	uint64_t top_packets[4]; /* 10, 100, 1000, 10000 sources. */
	struct history_legacy_hour hours[HISTORY_LEGACY_HOURS];
	size_t hour_count;
	int has_data, session_supported;
};

static inline unsigned int
history_window_minutes(const char *window)
{
	unsigned int i;
	static const char *const names[] = {"5m", "1h", "6h", "24h", "72h",
	    "7d"};
	static const unsigned int minutes[] = {5, 60, 360, 1440, 4320, 10080};
	for (i = 0; i < 6; i++)
		if (strcmp(window, names[i]) == 0)
			return minutes[i];
	return 0;
}

/*
 * Schema 4. One row per run in capture_session, whose integer run keys
 * every per-run table. Per-minute tables are keyed minute first: readers and
 * purge select minute ranges, and writers know both minute and run. Readers
 * use only the *_rows views, so schema 2 and 3 files can be read through
 * TEMP views of the same shape (history_query.c).
 */
static const char history_schema_sql[] =
    "CREATE TABLE IF NOT EXISTS schema_version(id INTEGER PRIMARY KEY "
    "CHECK(id=1),version INTEGER NOT NULL);"
    "CREATE TABLE IF NOT EXISTS capture_session("
    "run INTEGER PRIMARY KEY,session_id TEXT NOT NULL UNIQUE,start_us INTEGER "
    "NOT NULL,end_us INTEGER,"
    "closed INTEGER NOT NULL DEFAULT 0,lost_jobs INTEGER NOT NULL DEFAULT "
    "0,lost_packets INTEGER NOT NULL DEFAULT 0,"
    "write_failures INTEGER NOT NULL DEFAULT 0);"
    "CREATE TABLE IF NOT EXISTS capture_minute("
    "minute INTEGER NOT NULL,run INTEGER NOT NULL,start_us INTEGER NOT "
    "NULL,end_us INTEGER NOT NULL,"
    "duration_us INTEGER NOT NULL,closed INTEGER NOT NULL,complete INTEGER NOT "
    "NULL,errors INTEGER NOT NULL,"
    "seen INTEGER NOT NULL,rejected INTEGER NOT NULL,ignored INTEGER NOT "
    "NULL,pre_truncated INTEGER NOT NULL,"
    "accounted INTEGER NOT NULL,requests INTEGER NOT NULL,data INTEGER NOT "
    "NULL,control INTEGER NOT NULL,"
    "private INTEGER NOT NULL,invalid INTEGER NOT NULL,truncated INTEGER NOT "
    "NULL,"
    "interval_count INTEGER NOT NULL,interval_sum REAL NOT NULL,"
    "source_format INTEGER NOT NULL DEFAULT 0,source_coverage INTEGER NOT NULL "
    "DEFAULT 0,"
    "PRIMARY KEY(minute,run)) WITHOUT ROWID;"
    "CREATE TABLE IF NOT EXISTS capture_dimension("
    "minute INTEGER NOT NULL,run INTEGER NOT NULL,country TEXT NOT NULL,asn "
    "INTEGER NOT NULL,family INTEGER NOT NULL,"
    "requests INTEGER NOT NULL,data INTEGER NOT NULL,control INTEGER NOT "
    "NULL,private INTEGER NOT NULL,"
    "invalid INTEGER NOT NULL,truncated INTEGER NOT NULL,"
    "v1 INTEGER NOT NULL,v2 INTEGER NOT NULL,v3 INTEGER NOT NULL,v4 INTEGER "
    "NOT NULL,"
    "m1 INTEGER NOT NULL,m2 INTEGER NOT NULL,m3 INTEGER NOT NULL,m4 INTEGER "
    "NOT NULL,"
    "m5 INTEGER NOT NULL,m6 INTEGER NOT NULL,m7 INTEGER NOT NULL,"
    "PRIMARY KEY(minute,run,country,asn,family)) WITHOUT ROWID;"
    "CREATE TABLE IF NOT EXISTS capture_interval(minute INTEGER NOT NULL,run "
    "INTEGER NOT NULL,"
    "bin INTEGER NOT NULL,count INTEGER NOT NULL,PRIMARY KEY(minute,run,bin)) "
    "WITHOUT ROWID;";

/*
 * Address rows. source_history (schema 4) has one per address per run and
 * minute; it is no longer written and empties as retention deletes it.
 * source_hour (schema 5) has one per address per run and hour, keyed by the
 * hour's first minute, which leads the key so an hour's rows are together
 * and retention deletes a key range; minutes are added into it. NULL in
 * last_seen, client_first, client_last and first_interval means "same as"
 * first_seen, first_seen, last_seen and interval_sum (source_history only);
 * interval_hist is history_hist_pack() output. source_rows shows both, with
 * span 1 or 60: the minutes a row covers.
 */
#define HISTORY_SOURCE_VIEW_COLUMNS                                     \
	"run,minute,family,source,country,asn,packets,client_requests," \
	"first_seen,COALESCE(last_seen,first_seen) AS "                 \
	"last_seen,COALESCE(client_first,first_seen) AS client_first,"  \
	"COALESCE(client_last,last_seen,first_seen) AS "                \
	"client_last,interval_format,interval_count,interval_sum,"      \
	"interval_hist,version_mask,poll_flags,first_interval_prev,"    \
	"COALESCE(first_interval,interval_sum) AS first_interval"
static const char history_source_schema_sql[] =
    "CREATE TABLE IF NOT EXISTS source_history("
    "run INTEGER NOT NULL,minute INTEGER NOT NULL,family INTEGER NOT "
    "NULL,source BLOB NOT NULL,"
    "country TEXT NOT NULL,asn INTEGER NOT NULL,packets INTEGER NOT "
    "NULL,client_requests INTEGER NOT NULL,"
    "first_seen REAL NOT NULL,last_seen REAL,client_first REAL,client_last "
    "REAL,"
    "interval_format INTEGER NOT NULL,interval_count INTEGER NOT "
    "NULL,interval_sum REAL NOT NULL,"
    "interval_hist NOT NULL,version_mask INTEGER NOT NULL,poll_flags INTEGER "
    "NOT NULL,"
    "first_interval_prev REAL NOT NULL,first_interval REAL,"
    "PRIMARY KEY(run,minute,family,source)) WITHOUT ROWID;"
    "CREATE INDEX IF NOT EXISTS source_history_time ON source_history(minute);"
    "CREATE TABLE IF NOT EXISTS source_hour("
    "run INTEGER NOT NULL,minute INTEGER NOT NULL,family INTEGER NOT "
    "NULL,source BLOB NOT NULL,"
    "country TEXT NOT NULL,asn INTEGER NOT NULL,packets INTEGER NOT "
    "NULL,client_requests INTEGER NOT NULL,"
    "first_seen REAL NOT NULL,last_seen REAL,client_first REAL,client_last "
    "REAL,"
    "interval_format INTEGER NOT NULL,interval_count INTEGER NOT "
    "NULL,interval_sum REAL NOT NULL,"
    "interval_hist NOT NULL,version_mask INTEGER NOT NULL,poll_flags INTEGER "
    "NOT NULL,"
    "first_interval_prev REAL NOT NULL,first_interval REAL,"
    "PRIMARY KEY(minute,run,family,source)) WITHOUT ROWID;"
    "DROP VIEW IF EXISTS source_rows;"
    "CREATE VIEW source_rows AS SELECT " HISTORY_SOURCE_VIEW_COLUMNS
    ",1 AS span FROM source_history UNION ALL "
    "SELECT " HISTORY_SOURCE_VIEW_COLUMNS ",60 AS span FROM source_hour;";

/* Columns of the reader views after the run column, in order. */
#define HISTORY_RUN_COLUMNS                                               \
	"session_id,start_us,end_us,closed,lost_jobs,lost_packets,write_" \
	"failures"
#define HISTORY_MINUTE_COLUMNS                                              \
	"start_us,end_us,duration_us,closed,complete,errors,seen,rejected," \
	"ignored,"                                                          \
	"pre_truncated,accounted,requests,data,control,private,invalid,"    \
	"truncated,interval_count,interval_sum,"                            \
	"source_format,source_coverage"
#define HISTORY_DIMENSION_COLUMNS                                             \
	"country,asn,family,requests,data,control,private,invalid,truncated," \
	"v1,v2,v3,v4,m1,m2,m3,m4,m5,m6,m7"
#define HISTORY_SOURCE_COLUMNS                                           \
	"minute,family,source,country,asn,packets,client_requests,"      \
	"first_seen,last_seen,client_first,client_last,interval_format," \
	"interval_count,interval_sum,interval_hist,"                     \
	"version_mask,poll_flags,first_interval_prev,first_interval"

static const char history_view_sql[] =
    "CREATE VIEW IF NOT EXISTS run_rows AS SELECT run," HISTORY_RUN_COLUMNS
    " FROM capture_session;"
    "CREATE VIEW IF NOT EXISTS minute_rows AS SELECT "
    "minute,run," HISTORY_MINUTE_COLUMNS " FROM capture_minute;"
    "CREATE VIEW IF NOT EXISTS dimension_rows AS SELECT "
    "minute,run," HISTORY_DIMENSION_COLUMNS " FROM capture_dimension;";

/*
 * Sparse histogram: (bin byte, LEB128 count) for each non-zero bin in bin
 * order; all-zero is the empty blob. At most HIST_BINS * 11 bytes.
 */
#define HISTORY_HIST_PACKED_MAX (HIST_BINS * 11)

static inline size_t
history_hist_pack(const uint64_t hist[HIST_BINS],
    unsigned char out[HISTORY_HIST_PACKED_MAX])
{
	int i;
	size_t used = 0;
	for (i = 0; i < HIST_BINS; i++) {
		uint64_t value = hist[i];
		if (value == 0)
			continue;
		out[used++] = (unsigned char)i;
		do {
			out[used++] = (unsigned char)((value & 0x7f) |
			    (value > 0x7f ? 0x80 : 0));
			value >>= 7;
		} while (value != 0);
	}
	return used;
}

static inline int
history_hist_unpack(const unsigned char *in, size_t size,
    uint64_t hist[HIST_BINS])
{
	size_t used = 0;
	int previous = -1;
	memset(hist, 0, sizeof(uint64_t) * HIST_BINS);
	while (used < size) {
		int bin = in[used++];
		uint64_t value = 0;
		unsigned int shift = 0;
		unsigned char byte;
		if (bin <= previous || bin >= HIST_BINS || used == size)
			return -1;
		do {
			if (used == size || shift > 63)
				return -1;
			byte = in[used++];
			if (shift == 63 && (byte & 0x7e) != 0)
				return -1;
			value |= (uint64_t)(byte & 0x7f) << shift;
			shift += 7;
		} while (byte & 0x80);
		if (value == 0)
			return -1;
		hist[bin] = value;
		previous = bin;
	}
	return 0;
}

/* The schema-2 text form: HIST_BINS decimal counts separated by commas. */
static inline int
history_hist_parse_text(const char *text, uint64_t hist[HIST_BINS])
{
	int i;
	const char *cursor = text;
	if (cursor == NULL)
		return -1;
	for (i = 0; i < HIST_BINS; i++) {
		char digits[24];
		const char *errstr;
		size_t length = strspn(cursor, "0123456789");
		if (length == 0 || length >= sizeof(digits) ||
		    (i < HIST_BINS - 1 ? cursor[length] != ',' :
					 cursor[length] != '\0'))
			return -1;
		memcpy(digits, cursor, length);
		digits[length] = '\0';
		hist[i] = (uint64_t)strtonum(digits, 0, LLONG_MAX, &errstr);
		if (errstr != NULL)
			return -1;
		cursor += length + (i < HIST_BINS - 1);
	}
	return 0;
}

#endif
