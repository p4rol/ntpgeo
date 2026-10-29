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

#include "../history_query.h"
#include "../session_flush.h"
#include "../source_persist_types.h"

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
    enum packet_outcome o, unsigned int v, unsigned int m) REQUIRES(state_lock);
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
	owned_lock_acquire(&state_lock);
	session_flush_advance(&session, clock_real_us, clock_mono_ns);
	accounting_begin_packet(&accounting, 0, clock_mono_ns / 1000000000ULL,
	    (double)clock_real_us / 1e6);
	accounting_finish_packet(&accounting,
	    accounting_apply(&accounting, &r));
	owned_lock_release(&state_lock);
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
	session = (struct session_flush){.accounting = &accounting,
	    .polls = &polls,
	    .diagnostics = &diagnostics,
	    .db_path = path,
	    .monotonic_ns = monotonic,
	    .realtime_us = realtime,
	    .wall = wall};
	db_writer_context_init(&session.db_writer_context);

	assert(session_flush_open(&session) == 0);
	db_writer_context_set_processor(&session.db_writer_context,
	    session_flush_process, &session);
	assert(db_writer_start(&session.db_writer_context.queue,
		   db_writer_worker, &session.db_writer_context) == 0);

	owned_lock_acquire(&state_lock);
	session_flush_begin(&session, clock_real_us, clock_mono_ns);
	assert(session.session_history.active &&
	    accounting.mem_minute == clock_real_us / 60000000ULL);
	owned_lock_release(&state_lock);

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
	owned_lock_acquire(&state_lock);
	assert(session.session_history.delta.requests == 1 &&
	    accounting.mem_minute == clock_real_us / 60000000ULL);
	owned_lock_release(&state_lock);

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
	owned_lock_acquire(&state_lock);
	assert(session_flush_enqueue(&session, 1) == -1);
	assert(session.session_history.errors & 16);
	session_flush_discard(&session);
	owned_lock_release(&state_lock);
	assert(session.db_jobs_dropped >= 1 && session.db_packets_lost >= 1);

	session_flush_close(&session);
	db_writer_context_destroy(&session.db_writer_context);
	diagnostic_destroy(&diagnostics);
	owned_lock_acquire(&state_lock);
	accounting_dispose_sources(&accounting);
	owned_lock_release(&state_lock);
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
