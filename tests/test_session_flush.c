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
/*
 * Session history and persistence on their own: session_flush.o with a real
 * SQLite database and writer thread, fed by accounting.o. A minute of history
 * is recorded, crosses the minute boundary, is committed by the writer and
 * read back; a stopped writer rejects work and lost minutes are counted.
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sqlite3.h>

#include "../src/history_query.h"
#include "../src/session_flush.h"
#include "../src/source_persist_types.h"

/* Set to fail the next per-minute job allocations (rows and groups). */
static int fail_job_allocation;
void *__real_calloc(size_t, size_t);
void *__wrap_calloc(size_t, size_t);

void *
__wrap_calloc(size_t count, size_t size)
{
	if (fail_job_allocation &&
	    (size == sizeof(struct source_persist_row) ||
		size == sizeof(struct history_group)))
		return NULL;
	return __real_calloc(count, size);
}

static uint64_t clock_real_us =
    28000000ULL * 60000000ULL + 5000000ULL; /* 5 s into a minute */
static uint64_t clock_mono_ns = 1000000000ULL;
static struct poll_scheduler polls;
static struct diagnostic_sink diagnostics;
static struct session_flush session;

static uint64_t
monotonic(void)
{
	return clock_mono_ns;
}
static uint64_t
realtime(void)
{
	return clock_real_us;
}
static time_t
wall(void)
{
	return (time_t)(clock_real_us / 1000000ULL);
}
static uint64_t
poll_clock(void)
{
	return clock_mono_ns;
}
static int
country(void *c, const struct sockaddr *sa, char code[CODELEN])
{
	(void)c;
	(void)sa;
	strlcpy(code, "US", CODELEN);
	return 1;
}
static int
asn_off(void *c)
{
	(void)c;
	return 0;
}
static const struct asn_range *
no_asn(void *c, const struct sockaddr *sa)
{
	(void)c;
	(void)sa;
	return NULL;
}
static int
tracking(void *c)
{
	(void)c;
	return 1;
}
static time_t
acct_wall(void *c)
{
	(void)c;
	return wall();
}
static uint64_t
acct_mono(void *c)
{
	(void)c;
	return clock_mono_ns;
}
static int history(void *c, const char *cc, uint32_t asn, int f,
    enum packet_outcome o, unsigned int v, unsigned int m);
static int
rollover(void *c)
{
	(void)c;
	return 1;
}
static void
poll_client(void *c, struct live_source *src)
{
	(void)c;
	(void)src;
}

static struct accounting accounting = {.hooks = {.country = country,
					   .asn_enabled = asn_off,
					   .asn = no_asn,
					   .tracking = tracking,
					   .wall = acct_wall,
					   .monotonic_ns = acct_mono,
					   .history = history,
					   .rollover = rollover,
					   .poll_client = poll_client}};

static int
history(void *c, const char *cc, uint32_t asn, int f, enum packet_outcome o,
    unsigned int v, unsigned int m)
{
	(void)c;
	return session_flush_record(&session, cc, asn, f, o, v, m);
}

static void
request(void)
{
	struct packet_parse r;
	memset(&r, 0, sizeof(r));
	r.outcome = PACKET_DATA;
	r.recognized = 1;
	r.source.sin.sin_family = AF_INET;
	r.source.sin.sin_addr.s_addr = htonl(0xc0000201);
	r.version = 4;
	r.mode = 3;
	r.stratum = 0;
	session_flush_advance(&session, clock_real_us, clock_mono_ns);
	accounting_begin_packet(&accounting, 0, clock_mono_ns / 1000000000ULL,
	    (double)clock_real_us / 1e6);
	accounting_finish_packet(&accounting,
	    accounting_apply(&accounting, &r));
}

/* Both clocks move together, so no minute looks like a clock jump. */
static void
clocks_to(uint64_t real_us)
{
	clock_mono_ns += (real_us - clock_real_us) * 1000ULL;
	clock_real_us = real_us;
}

/* Into the next minute: the last one closes, and its job is written. */
static uint64_t
next_minute(void)
{
	uint64_t minute = clock_real_us / 60000000ULL + 1;

	clocks_to(minute * 60000000ULL + 1000ULL);
	request();
	session_flush_pump(&session);
	return minute;
}

/* At SECONDS into the open minute: a request, so the minute is checked. */
static void
at_second(double seconds)
{
	clocks_to(clock_real_us / 60000000ULL * 60000000ULL +
	    (uint64_t)(seconds * 1e6));
	request();
}

/* A minute row's error bits and complete flag. */
static void
minute_row(uint64_t minute, uint64_t *errors, int *complete)
{
	sqlite3_stmt *st;

	assert(sqlite3_prepare_v2(session.database_state.handle,
		   "SELECT errors, complete FROM capture_minute WHERE "
		   "minute=?1",
		   -1, &st, NULL) == SQLITE_OK);
	assert(sqlite3_bind_int64(st, 1, (sqlite3_int64)minute) == SQLITE_OK);
	assert(sqlite3_step(st) == SQLITE_ROW);
	*errors = (uint64_t)sqlite3_column_int64(st, 0);
	*complete = sqlite3_column_int(st, 1);
	assert(sqlite3_finalize(st) == SQLITE_OK);
}

static void
expect_minute(uint64_t minute, uint64_t errors, int complete)
{
	uint64_t got;
	int whole;

	minute_row(minute, &got, &whole);
	if (got != errors || whole != complete)
		fprintf(stderr, "minute +%llu: errors %llu complete %d, "
				"want %llu and %d\n",
		    (unsigned long long)(minute % 100),
		    (unsigned long long)got, whole,
		    (unsigned long long)errors, complete);
	assert(got == errors && whole == complete);
}

/*
 * test_minute_errors' minutes: each loss marks its own minute, and the one
 * before when it should, and the next clean minute is complete.
 */
static void
expect_minutes(const uint64_t m[19])
{
	int i;

	expect_minute(m[1], 0, 1);
	expect_minute(m[2], 8, 0);
	expect_minute(m[3], 0, 1);
	expect_minute(m[4], 8, 0);
	expect_minute(m[5], 8, 0); /* amended by m[6]'s early drops */
	expect_minute(m[6], 8, 0);
	expect_minute(m[7], 0, 1);
	expect_minute(m[8], 64, 0);
	expect_minute(m[9], 64, 0); /* amended: the pause began there */
	expect_minute(m[10], 64, 0);
	expect_minute(m[11], 64, 0);
	expect_minute(m[12], 64, 0); /* the pause ran into it */
	expect_minute(m[13], 0, 1);
	expect_minute(m[14], HISTORY_ERROR_SOURCE_TRACKING, 0);
	expect_minute(m[15], 0, 1);
	expect_minute(m[16], 2, 0);
	expect_minute(m[17], 0, 1);
	/* Health: 18 closing minutes written, 6 complete in the end. */
	assert(session.minutes_closed == 18 && session.minutes_complete == 6);
	for (i = 0; i < 19; i++)
		assert(m[i] == m[0] + (uint64_t)i);
}

/*
 * A loss marks only the minute it happened in (3.88.0). Before, every error
 * bit stayed set for the rest of the run, so one drop, stall or failed
 * write left no complete minute after it. Each minute here meets one kind
 * of loss, or none; the ones after it must be complete again.
 */
static void
test_minute_errors(const char *path)
{
	uint64_t m[19];

	session = (struct session_flush){.accounting = &accounting,
	    .polls = &polls,
	    .diagnostics = &diagnostics,
	    .db_path = path,
	    .monotonic_ns = monotonic,
	    .realtime_us = realtime,
	    .wall = wall};
	db_writer_context_init(&session.db_writer_context);
	assert(session_flush_open(&session) == 0);
	session_flush_begin(&session, clock_real_us, clock_mono_ns);
	request();
	m[0] = clock_real_us / 60000000ULL;
	m[1] = next_minute();			/* clean */
	m[2] = next_minute();
	accounting.packets_accounting_failed++; /* an accounting error */
	m[3] = next_minute();			/* clean */
	m[4] = next_minute();
	at_second(2.5);
	at_second(3);
	polls.live_polling.gap_epoch++; /* drops found 3 s in: this minute */
	at_second(4);
	m[5] = next_minute();
	m[6] = next_minute();
	at_second(1);
	polls.live_polling.gap_epoch++; /* found 1 s in: the last one too */
	at_second(2.5);
	m[7] = next_minute();
	m[8] = next_minute();
	at_second(10);
	session_flush_note_gap(&session, 3000000000ULL, clock_real_us);
	m[9] = next_minute();
	m[10] = next_minute();
	at_second(1); /* a pause of 5 s that began in m[9] */
	session_flush_note_gap(&session, 5000000000ULL, clock_real_us);
	m[11] = next_minute();
	/* Noticed in m[12] before m[11] closes: a pause that ran into it. */
	clocks_to((m[11] + 1) * 60000000ULL + 1000000ULL);
	session_flush_note_gap(&session, 5000000000ULL, clock_real_us);
	at_second(1.5);
	session_flush_pump(&session);
	m[12] = m[11] + 1;
	m[13] = next_minute();
	m[14] = next_minute();
	accounting.source_capacity.limit_rejections++; /* an address refused */
	m[15] = next_minute();
	m[16] = next_minute();
	/* A summary of m[16] fails to write; its later jobs are tainted. */
	at_second(10);
	assert(sqlite3_exec(session.database_state.handle,
		   "CREATE TEMP TRIGGER fail_summary BEFORE INSERT ON "
		   "capture_minute BEGIN SELECT RAISE(ABORT,'fixture'); END;",
		   NULL, NULL, NULL) == SQLITE_OK);
	assert(session_flush_counters(&session, 0) == 0);
	session_flush_pump(&session);
	assert(session.failed_minute_set &&
	    session.failed_minute == m[16]);
	assert(sqlite3_exec(session.database_state.handle,
		   "DROP TRIGGER temp.fail_summary", NULL, NULL,
		   NULL) == SQLITE_OK);
	m[17] = next_minute();
	m[18] = next_minute();

	expect_minutes(m);
	session_flush_close(&session);
	db_writer_context_destroy(&session.db_writer_context);
	accounting_dispose_sources(&accounting);
	accounting_reset(&accounting);
}

int
main(void)
{
	struct db_writer_result result;
	uint64_t second_minute;
	sqlite3 *db;
	sqlite3_stmt *st;
	int i;
	char directory[] = "/tmp/ntpgeo-session.XXXXXXXX", path[256],
	     sidecar[272];
	assert(mkdtemp(directory) != NULL);
	assert(snprintf(path, sizeof(path), "%s/fixture.db", directory) > 0);
	polls.monotonic_ns = poll_clock;
	diagnostic_init(&diagnostics);
	assert(snprintf(sidecar, sizeof(sidecar), "%s/minutes.db", directory) >
	    0);
	test_minute_errors(sidecar);
	assert(unlink(sidecar) == 0);
	(void)strlcat(sidecar, "-wal", sizeof(sidecar));
	(void)unlink(sidecar);
	sidecar[strlen(sidecar) - 4] = '\0';
	(void)strlcat(sidecar, "-shm", sizeof(sidecar));
	(void)unlink(sidecar);
	polls.live_polling.gap_epoch = 0;
	accounting.packets_accounting_failed = 0;
	accounting.source_capacity.limit_rejections = 0;
	session = (struct session_flush){.accounting = &accounting,
	    .polls = &polls,
	    .diagnostics = &diagnostics,
	    .db_path = path,
	    .monotonic_ns = monotonic,
	    .realtime_us = realtime,
	    .wall = wall};
	db_writer_context_init(&session.db_writer_context);

	assert(session_flush_open(&session) == 0);

	session_flush_begin(&session, clock_real_us, clock_mono_ns);
	assert(session.session_history.active &&
	    accounting.mem_minute == clock_real_us / 60000000ULL);

	/*
	 * Ten requests in the first minute, then one in the next: the boundary
	 * closes and enqueues the first minute with its own ten requests.
	 */
	for (i = 0; i < 10; i++) {
		request();
		clock_real_us += 1000000ULL;
		clock_mono_ns += 1000000000ULL;
	}
	clock_real_us =
	    (clock_real_us / 60000000ULL + 1) * 60000000ULL + 1000ULL;
	clock_mono_ns += 60000000000ULL;
	request();
	assert(session.session_history.delta.requests == 1 &&
	    accounting.mem_minute == clock_real_us / 60000000ULL);

	/*
	 * Short of memory at the next boundary: the second minute is saved
	 * with its totals and without address rows, never dropped.
	 */
	for (i = 0; i < 4; i++) {
		clock_real_us += 1000000ULL;
		clock_mono_ns += 1000000000ULL;
		request();
	}
	second_minute = clock_real_us / 60000000ULL;
	clock_real_us = (second_minute + 1) * 60000000ULL + 1000ULL;
	clock_mono_ns += 60000000000ULL;
	fail_job_allocation = 1;
	request();
	fail_job_allocation = 0;
	assert(session.db_jobs_dropped == 0);

	/* Shutdown drains the queue; the minute is in the database. */
	assert(session_flush_shutdown(&session, 5000, &result) == 0);
	assert(result.committed >= 1 && result.failed == 0 &&
	    result.drain_complete);
	struct history_query query;
	struct historical_result stats;
	assert(history_query_open(&query, path) == 0);
	assert(history_query_historical(&query, 5, "", -1, 0, &stats) == 0);
	/* Historical totals use complete minutes only: the first. */
	assert(stats.protocol.requests == 10);
	history_query_close(&query);
	assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) ==
	    SQLITE_OK);
	assert(sqlite3_prepare_v2(db,
		   "SELECT errors & 32, source_coverage, requests FROM "
		   "capture_minute WHERE minute=?1",
		   -1, &st, NULL) == SQLITE_OK);
	assert(sqlite3_bind_int64(st, 1, (sqlite3_int64)second_minute) ==
	    SQLITE_OK);
	assert(sqlite3_step(st) == SQLITE_ROW);
	assert(sqlite3_column_int(st, 0) == 32 &&
	    sqlite3_column_int(st, 1) == 0 && sqlite3_column_int(st, 2) == 5);
	assert(sqlite3_finalize(st) == SQLITE_OK && sqlite3_close(db) == 0);

	/*
	 * A stopped writer rejects the next minute; the retained minute is lost
	 * explicitly when discarded, never silently.
	 */
	assert(session_flush_enqueue(&session, 1) == -1);
	assert(session.session_history.errors & 16);
	session_flush_discard(&session);
	assert(session.db_jobs_dropped >= 1 && session.db_packets_lost >= 1);

	session_flush_close(&session);
	db_writer_context_destroy(&session.db_writer_context);
	diagnostic_destroy(&diagnostics);
	accounting_dispose_sources(&accounting);
	assert(unlink(path) == 0);
	(void)snprintf(sidecar, sizeof(sidecar), "%s-wal", path);
	(void)unlink(sidecar);
	(void)snprintf(sidecar, sizeof(sidecar), "%s-shm", path);
	(void)unlink(sidecar);
	assert(rmdir(directory) == 0);
	puts("session flush tests passed: history across a minute boundary, "
	     "writer commit, minute kept when short of memory, drain, "
	     "rejection, discard");
	return 0;
}
