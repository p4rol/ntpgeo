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
 * Standalone: database.c db_writer_sql.c db_sql_context.c, -lsqlite3.
 * Link with --wrap for prepare_v2, bind_{int,int64,double,text,blob}, step,
 * and exec (all names prefixed sqlite3_). No reset/finalize fault hooks.
 */
#include <sys/socket.h>

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../src/database.h"
#include "../src/db_writer.h"
#include "../src/db_writer_sql.h"
#include "../src/source_persist_types.h"

#ifdef NDEBUG
#error "test_db_faults requires assertions"
#endif

enum stage {
	PREPARE,
	BIND_INT,
	BIND_INT64,
	BIND_DOUBLE,
	BIND_TEXT,
	BIND_BLOB,
	STEP,
	COMMIT,
	ROLLBACK,
	STAGES
};

static const char *const stage_names[STAGES] = {"prepare", "bind_int",
    "bind_int64", "bind_double", "bind_text", "bind_blob", "step", "commit",
    "rollback"};

static struct {
	int armed;
	size_t calls[STAGES], nth[STAGES], hits[STAGES];
	int code[STAGES];
	size_t real_interrupts;
} fault;

struct fixture {
	struct database database;
	struct db_writer_sql sql;
	int cancel, taint;
	struct db_writer_sql_losses losses;
};

struct job_values {
	struct flush_job job;
	struct source_persist_row rows[2];
	struct history_group groups[2];
};

static size_t cases, recovery_jobs, lifecycles;

int __real_sqlite3_prepare_v2(sqlite3 *, const char *, int, sqlite3_stmt **,
    const char **);
int __real_sqlite3_bind_int(sqlite3_stmt *, int, int);
int __real_sqlite3_bind_int64(sqlite3_stmt *, int, sqlite3_int64);
int __real_sqlite3_bind_double(sqlite3_stmt *, int, double);
int __real_sqlite3_bind_text(sqlite3_stmt *, int, const char *, int,
    void (*)(void *));
int __real_sqlite3_bind_blob(sqlite3_stmt *, int, const void *, int,
    void (*)(void *));
int __real_sqlite3_step(sqlite3_stmt *);
int __real_sqlite3_exec(sqlite3 *, const char *,
    int (*)(void *, int, char **, char **), void *, char **);

int __wrap_sqlite3_prepare_v2(sqlite3 *, const char *, int, sqlite3_stmt **,
    const char **);
int __wrap_sqlite3_bind_int(sqlite3_stmt *, int, int);
int __wrap_sqlite3_bind_int64(sqlite3_stmt *, int, sqlite3_int64);
int __wrap_sqlite3_bind_double(sqlite3_stmt *, int, double);
int __wrap_sqlite3_bind_text(sqlite3_stmt *, int, const char *, int,
    void (*)(void *));
int __wrap_sqlite3_bind_blob(sqlite3_stmt *, int, const void *, int,
    void (*)(void *));
int __wrap_sqlite3_step(sqlite3_stmt *);
int __wrap_sqlite3_exec(sqlite3 *, const char *,
    int (*)(void *, int, char **, char **), void *, char **);

static int
injected(enum stage stage)
{
	if (!fault.armed)
		return SQLITE_OK;
	fault.calls[stage]++;
	if (fault.nth[stage] == 0 || fault.calls[stage] != fault.nth[stage])
		return SQLITE_OK;
	fault.hits[stage]++;
	assert(fault.code[stage] != SQLITE_OK);
	return fault.code[stage];
}

int
__wrap_sqlite3_prepare_v2(sqlite3 *db, const char *text, int length,
    sqlite3_stmt **statement, const char **tail)
{
	int rc = injected(PREPARE);
	if (rc != SQLITE_OK) {
		*statement = NULL;
		return rc;
	}
	return __real_sqlite3_prepare_v2(db, text, length, statement, tail);
}

int
__wrap_sqlite3_bind_int(sqlite3_stmt *statement, int index, int value)
{
	int rc = injected(BIND_INT);
	return rc != SQLITE_OK ?
	    rc :
	    __real_sqlite3_bind_int(statement, index, value);
}

int
__wrap_sqlite3_bind_int64(sqlite3_stmt *statement, int index,
    sqlite3_int64 value)
{
	int rc = injected(BIND_INT64);
	return rc != SQLITE_OK ?
	    rc :
	    __real_sqlite3_bind_int64(statement, index, value);
}

int
__wrap_sqlite3_bind_double(sqlite3_stmt *statement, int index, double value)
{
	int rc = injected(BIND_DOUBLE);
	return rc != SQLITE_OK ?
	    rc :
	    __real_sqlite3_bind_double(statement, index, value);
}

int
__wrap_sqlite3_bind_text(sqlite3_stmt *statement, int index, const char *value,
    int length, void (*destroy)(void *))
{
	int rc = injected(BIND_TEXT);
	return rc != SQLITE_OK ?
	    rc :
	    __real_sqlite3_bind_text(statement, index, value, length, destroy);
}

int
__wrap_sqlite3_bind_blob(sqlite3_stmt *statement, int index, const void *value,
    int length, void (*destroy)(void *))
{
	int rc = injected(BIND_BLOB);
	return rc != SQLITE_OK ?
	    rc :
	    __real_sqlite3_bind_blob(statement, index, value, length, destroy);
}

int
__wrap_sqlite3_step(sqlite3_stmt *statement)
{
	int rc = injected(STEP);
	if (rc != SQLITE_OK)
		return rc;
	rc = __real_sqlite3_step(statement);
	if (rc == SQLITE_INTERRUPT)
		fault.real_interrupts++;
	return rc;
}

int
__wrap_sqlite3_exec(sqlite3 *db, const char *text,
    int (*callback)(void *, int, char **, char **), void *context, char **error)
{
	int rc = SQLITE_OK;
	if (strcmp(text, "COMMIT;") == 0)
		rc = injected(COMMIT);
	else if (strcmp(text, "ROLLBACK;") == 0)
		rc = injected(ROLLBACK);
	if (rc != SQLITE_OK) {
		if (error != NULL)
			*error = NULL;
		return rc;
	}
	return __real_sqlite3_exec(db, text, callback, context, error);
}

static void
arm(enum stage stage, size_t nth, int code)
{
	assert(!fault.armed);
	memset(&fault, 0, sizeof(fault));
	fault.nth[stage] = nth;
	fault.code[stage] = code;
	fault.armed = 1;
}

static void
disarm(void)
{
	fault.armed = 0;
}

static sqlite3_int64
scalar(sqlite3 *db, const char *query)
{
	sqlite3_stmt *statement = NULL;
	sqlite3_int64 value;
	assert(!fault.armed);
	assert(
	    sqlite3_prepare_v2(db, query, -1, &statement, NULL) == SQLITE_OK);
	assert(sqlite3_step(statement) == SQLITE_ROW);
	value = sqlite3_column_int64(statement, 0);
	assert(sqlite3_step(statement) == SQLITE_DONE);
	assert(sqlite3_finalize(statement) == SQLITE_OK);
	return value;
}

static void
snapshot_losses(void *context, struct db_writer_sql_losses *losses)
{
	const struct fixture *f = context;
	*losses = f->losses;
}

static void
attach(struct fixture *f)
{
	struct db_writer_sql_runtime runtime;
	db_writer_sql_attach(&f->sql, f->database.handle, &f->database.status);
	memset(&runtime, 0, sizeof(runtime));
	runtime.cancel_requested = &f->cancel;
	runtime.history_tainted = &f->taint;
	runtime.snapshot_losses = snapshot_losses;
	runtime.loss_context = f;
	db_writer_sql_set_runtime(&f->sql, &runtime);
}

static void
fixture_open(struct fixture *f, const char *path)
{
	assert(!fault.armed);
	memset(f, 0, sizeof(*f));
	f->cancel = 0;
	f->taint = 0;
	database_init(&f->database, path);
	assert(database_open(&f->database) == 0);
	attach(f);
	assert(db_writer_sql_prepare(&f->sql) == 0);
	lifecycles++;
}

static void
fixture_close(struct fixture *f)
{
	assert(!fault.armed);
	db_writer_sql_detach(&f->sql);
	assert(sqlite3_next_stmt(f->database.handle, NULL) == NULL);
	assert(sqlite3_get_autocommit(f->database.handle));
	assert(f->sql.database == NULL && f->sql.context == NULL);
	assert(database_close(&f->database) == 0);
	assert(
	    f->database.handle == NULL && f->database.status.database == NULL);
}

static void
make_job(struct job_values *values, uint64_t minute)
{
	size_t i;
	struct flush_job *job = &values->job;
	memset(values, 0, sizeof(*values));
	job->minute = minute;
	job->packets = 7;
	memcpy(job->countries[0].code, "US", 3);
	job->countries[0].v4 = 3;
	job->countries[0].v6 = 4;
	job->countries[0].total = 7;
	job->persist_sources = 1;
	job->persist_rows = values->rows;
	job->source_count = 2;
	job->groups = values->groups;
	job->group_count = 2;
	memcpy(job->history.session, "fault-session", sizeof("fault-session"));
	job->history.minute = minute;
	job->history.start_us = minute * 60000000ULL;
	job->history.end_us = (minute + 1) * 60000000ULL;
	job->history.duration_us = 60000000ULL;
	job->history.session_start_us = 60000000ULL;
	job->history.closed = 1;
	job->history.totals.seen = job->history.totals.accounted = 7;
	job->history.protocol.requests = job->history.protocol.outcomes[0] = 7;
	job->history.totals.intervals = 7;
	job->history.totals.hist[1] = 3;
	job->history.totals.hist[2] = 4;
	job->history.totals.interval_sum = 25.0;
	for (i = 0; i < 2; i++) {
		struct source_persist_row *row = &values->rows[i];
		struct history_group *group = &values->groups[i];
		uint64_t packets = i == 0 ? 3 : 4;
		row->family = i == 0 ? AF_INET : AF_INET6;
		row->addr4.s_addr = 0x0100007f;
		memset(&row->addr6, 1, sizeof(row->addr6));
		memcpy(row->country, "US", 3);
		row->asn = 64512;
		row->minute = minute;
		row->minute_packets = row->minute_client_requests = packets;
		row->minute_first_seen = row->minute_client_first =
		    (double)(minute * 60);
		row->minute_last_seen = row->minute_client_last =
		    (double)(minute * 60 + 59);
		row->interval_count = row->interval_hist[i + 1] = packets;
		row->interval_sum = (double)packets * (double)(i + 3);
		row->interval_min = row->interval_max = (double)(i + 3);
		row->minute_version_mask = 8;
		row->poll_flags = 3;
		row->minute_first_interval_prev = 17.0;
		row->minute_first_interval = (double)(i + 3);
		memcpy(group->country, "US", 3);
		group->asn = row->asn;
		group->family = row->family;
		group->counts.requests = group->counts.outcomes[0] = packets;
		group->counts.versions[4] = group->counts.modes[3] = packets;
	}
}

static void
seed(struct fixture *f, int warm)
{
	struct job_values values;
	if (!warm)
		return;
	make_job(&values, 9);
	f->losses.dropped = 2;
	f->losses.lost_packets = 3;
	f->losses.write_failures = 4;
	assert(db_writer_sql_process(&f->sql, &values.job) == 0);
}

static void
assert_inactive(struct fixture *f)
{
	assert(sqlite3_get_autocommit(f->database.handle));
	assert(!f->sql.transaction_active);
	assert(!f->database.status.transaction_active);
}

static void
assert_failed(struct fixture *f, int code, int result)
{
	assert(f->database.status.last_error == code);
	assert(f->database.status.last_result == result);
}

static void
assert_rolled_back(struct fixture *f, int warm)
{
	size_t i;
	static const char *const tables[] = {"traffic", "minute_stats",
	    "source_rows", "capture_minute", "capture_dimension",
	    "capture_interval"};
	char query[160];
	assert_inactive(f);
	for (i = 0; i < sizeof(tables) / sizeof(tables[0]); i++) {
		assert(snprintf(query, sizeof(query),
			   "SELECT count(*) FROM %s WHERE minute=10",
			   tables[i]) > 0);
		assert(scalar(f->database.handle, query) == 0);
		assert(snprintf(query, sizeof(query), "SELECT count(*) FROM %s",
			   tables[i]) > 0);
		assert(scalar(f->database.handle, query) ==
		    (warm ? (i == 1 || i == 3 ? 1 : 2) : 0));
	}
	assert(scalar(f->database.handle,
		   "SELECT count(*) FROM sqlite_master WHERE "
		   "name='source_minute'") == 0);
	assert(scalar(f->database.handle,
		   "SELECT count(*) FROM capture_minute WHERE minute=10 AND "
		   "complete=1") == 0);
	assert(scalar(f->database.handle,
		   "SELECT count(*) FROM capture_session") == warm);
	if (warm) {
		assert(scalar(f->database.handle,
			   "SELECT end_us FROM capture_session") == 600000000);
		assert(scalar(f->database.handle,
			   "SELECT closed FROM capture_session") == 0);
		assert(
		    scalar(f->database.handle,
			"SELECT lost_jobs*100+lost_packets*10+write_failures "
			"FROM capture_session") == 234);
	}
}

static void
recover(struct fixture *f, struct job_values *values, int warm)
{
	assert(db_writer_sql_process(&f->sql, &values->job) == 0);
	assert_failed(f, SQLITE_OK, SQLITE_DONE);
	assert_inactive(f);
	assert(scalar(f->database.handle,
		   "SELECT sum(packets) FROM traffic WHERE minute=10") == 7);
	assert(scalar(f->database.handle,
		   "SELECT packets FROM minute_stats WHERE minute=10") == 7);
	/* Address rows add into the hour, like traffic (a warm minute). */
	assert(scalar(f->database.handle,
		   "SELECT sum(packets) FROM source_rows WHERE minute=0") ==
	    (warm ? 14 : 7));
	assert(
	    scalar(f->database.handle,
		"SELECT accounted FROM capture_minute WHERE minute=10") == 7);
	assert(scalar(f->database.handle,
		   "SELECT complete*10+source_coverage FROM capture_minute "
		   "WHERE minute=10") == 11);
	assert(scalar(f->database.handle,
		   "SELECT sum(requests) FROM capture_dimension WHERE "
		   "minute=10") == 7);
	assert(scalar(f->database.handle,
		   "SELECT sum(count) FROM capture_interval WHERE minute=10") ==
	    7);
	assert(scalar(f->database.handle,
		   "SELECT end_us FROM capture_session") == 660000000);
	assert(scalar(f->database.handle,
		   "SELECT closed FROM capture_session") == 1);
	assert(scalar(f->database.handle,
		   "SELECT lost_jobs*100+lost_packets*10+write_failures FROM "
		   "capture_session") == 567);
	assert(scalar(f->database.handle, "SELECT sum(packets) FROM traffic") ==
	    (warm ? 14 : 7));
	recovery_jobs++;
}

static void
target_job(struct fixture *f, struct job_values *values)
{
	make_job(values, 10);
	values->job.history.session_closed = 1;
	f->losses.dropped = 5;
	f->losses.lost_packets = 6;
	f->losses.write_failures = 7;
}

struct fault_class {
	const char *name;
	int code;
	unsigned int stages;
};

#define BIT(stage) (1U << (stage))
#define BINDS                                                                  \
	(BIT(BIND_INT) | BIT(BIND_INT64) | BIT(BIND_DOUBLE) | BIT(BIND_TEXT) | \
	    BIT(BIND_BLOB))

static const struct fault_class classes[] = {{"nomem", SQLITE_NOMEM,
						 BIT(PREPARE) | BINDS |
						     BIT(STEP) | BIT(COMMIT)},
    {"sql", SQLITE_ERROR, BIT(PREPARE)}, {"toobig", SQLITE_TOOBIG, BINDS},
    {"range", SQLITE_RANGE, BINDS},
    {"full", SQLITE_FULL, BIT(STEP) | BIT(COMMIT)},
    {"ioerr-write", SQLITE_IOERR_WRITE, BIT(STEP) | BIT(COMMIT)},
    {"constraint", SQLITE_CONSTRAINT, BIT(STEP)},
    {"busy", SQLITE_BUSY, BIT(STEP) | BIT(COMMIT)},
    {"locked", SQLITE_LOCKED, BIT(STEP) | BIT(COMMIT)},
    {"interrupt", SQLITE_INTERRUPT, BIT(STEP) | BIT(COMMIT)}};

static void
test_matrix(int warm)
{
	int stage;
	size_t c;
	struct fixture f;
	struct job_values values;
	size_t counts[STAGES], expected = 0, tested = 0;
	fixture_open(&f, ":memory:");
	seed(&f, warm);
	target_job(&f, &values);
	/*
	 * Counting starts after schema and the successful cached-prepare
	 * baseline.
	 */
	arm(PREPARE, 0, SQLITE_OK);
	assert(db_writer_sql_process(&f.sql, &values.job) == 0);
	disarm();
	memcpy(counts, fault.calls, sizeof(counts));
	for (stage = 0; stage < STAGES; stage++) {
		printf("baseline %s %-11s %zu\n", warm ? "warm" : "cold",
		    stage_names[stage], counts[stage]);
		if (stage == ROLLBACK)
			assert(counts[stage] == 0);
		else
			assert(counts[stage] > 0);
	}
	fixture_close(&f);
	for (c = 0; c < sizeof(classes) / sizeof(classes[0]); c++) {
		size_t class_expected = 0, class_tested = 0;
		for (stage = 0; stage < STAGES; stage++)
			if (classes[c].stages & BIT(stage))
				class_expected += counts[stage];
		assert(class_expected > 0);
		expected += class_expected;
		for (stage = 0; stage < STAGES; stage++) {
			size_t nth;
			if (!(classes[c].stages & BIT(stage)))
				continue;
			for (nth = 1; nth <= counts[stage]; nth++) {
				/*
				 * Recreate the identical cache state for every
				 * measured position.
				 */
				fixture_open(&f, ":memory:");
				seed(&f, warm);
				target_job(&f, &values);
				arm((enum stage)stage, nth, classes[c].code);
				assert(db_writer_sql_process(&f.sql,
					   &values.job) == -1);
				disarm();
				assert(fault.hits[stage] == 1 &&
				    fault.calls[stage] == nth);
				assert(fault.calls[COMMIT] ==
				    (stage == COMMIT ? 1U : 0U));
				assert(fault.calls[ROLLBACK] == 1);
				assert_failed(&f, classes[c].code,
				    SQLITE_ERROR);
				assert_rolled_back(&f, warm);
				/*
				 * Queries and successful rollback must not
				 * erase the typed error.
				 */
				assert_failed(&f, classes[c].code,
				    SQLITE_ERROR);
				recover(&f, &values, warm);
				fixture_close(&f);
				class_tested++;
			}
		}
		assert(class_tested == class_expected);
		tested += class_tested;
		printf("matrix %s %-12s tested=%zu expected=%zu\n",
		    warm ? "warm" : "cold", classes[c].name, class_tested,
		    class_expected);
	}
	/*
	 * Both exact accounting and a floor prevent an accidentally empty
	 * matrix.
	 */
	assert(tested == expected && tested > 300);
	cases += tested;
}

static void
test_prepare_lifecycle(void)
{
	size_t nth;
	struct fixture f;
	size_t count;
	fixture_open(&f, ":memory:");
	db_writer_sql_detach(&f.sql);
	attach(&f);
	arm(PREPARE, 0, SQLITE_OK);
	assert(db_writer_sql_prepare(&f.sql) == 0);
	disarm();
	count = fault.calls[PREPARE];
	/* traffic and minute_stats; address rows prepare on first use. */
	assert(count == 2);
	fixture_close(&f);
	for (nth = 1; nth <= count; nth++) {
		fixture_open(&f, ":memory:");
		db_writer_sql_detach(&f.sql);
		attach(&f);
		arm(PREPARE, nth, SQLITE_NOMEM);
		assert(db_writer_sql_prepare(&f.sql) == -1);
		disarm();
		assert(fault.hits[PREPARE] == 1);
		assert_failed(&f, SQLITE_NOMEM, SQLITE_NOMEM);
		assert(sqlite3_next_stmt(f.database.handle, NULL) == NULL);
		assert(db_writer_sql_prepare(&f.sql) == 0);
		fixture_close(&f);
		cases++;
	}
	printf("prepare lifecycle tested=%zu\n", count);
}

static void
test_rollback_failure(void)
{
	size_t i;
	static const enum stage stages[] = {BIND_INT64, STEP, COMMIT};
	for (i = 0; i < sizeof(stages) / sizeof(stages[0]); i++) {
		int process;
		for (process = 0; process < 2; process++) {
			struct fixture f;
			struct job_values values;
			fixture_open(&f, ":memory:");
			seed(&f, 1);
			target_job(&f, &values);
			db_sql_context_reset_error(&f.database.status);
			arm(stages[i], 1, SQLITE_CONSTRAINT);
			fault.nth[ROLLBACK] = 1;
			fault.code[ROLLBACK] = SQLITE_IOERR;
			assert((process ? db_writer_sql_process(&f.sql,
					      &values.job) :
					  db_writer_sql_write_job(&f.sql,
					      &values.job)) == -1);
			disarm();
			assert(fault.hits[stages[i]] == 1 &&
			    fault.hits[ROLLBACK] == 1);
			assert_failed(&f, SQLITE_CONSTRAINT,
			    process ? SQLITE_ERROR : SQLITE_CONSTRAINT);
			assert(!sqlite3_get_autocommit(f.database.handle));
			assert(f.sql.transaction_active &&
			    f.database.status.transaction_active);
			assert(fault.calls[COMMIT] ==
			    (stages[i] == COMMIT ? 1U : 0U));
			/*
			 * Uncommitted rows may be visible locally, never claim
			 * rollback/commit.
			 */
			if (stages[i] == COMMIT)
				assert(
				    scalar(f.database.handle,
					"SELECT count(*) FROM capture_minute "
					"WHERE minute=10") == 1);
			assert(db_writer_sql_rollback(&f.sql) == 0);
			assert_failed(&f, SQLITE_CONSTRAINT,
			    process ? SQLITE_ERROR : SQLITE_CONSTRAINT);
			assert_rolled_back(&f, 1);
			recover(&f, &values, 1);
			fixture_close(&f);
			cases++;
		}
	}
	puts("rollback failure tested=6 (original error, active transaction, "
	     "explicit recovery)");
}

static void
test_real_cached_errors(void)
{
	size_t i;
	static const char *const tables[] = {"traffic", "minute_stats",
	    "source_hour"};
	for (i = 0; i < sizeof(tables) / sizeof(tables[0]); i++) {
		struct fixture f;
		struct job_values values;
		char trigger[256];
		fixture_open(&f, ":memory:");
		seed(&f, 1);
		target_job(&f, &values);
		assert(
		    snprintf(trigger, sizeof(trigger),
			"CREATE TRIGGER fault_cached BEFORE INSERT ON %s "
			"BEGIN SELECT RAISE(ABORT,'fault cached step'); END;",
			tables[i]) > 0);
		assert(database_exec(&f.database, trigger) == 0);
		assert(db_writer_sql_process(&f.sql, &values.job) == -1);
		assert_failed(&f, SQLITE_CONSTRAINT, SQLITE_ERROR);
		assert_rolled_back(&f, 1);
		assert(database_exec(&f.database,
			   "DROP TRIGGER fault_cached;") == 0);
		/*
		 * Real step errors poison reset's return; the 0.20 rebind fix
		 * must ignore it.
		 */
		recover(&f, &values, 1);
		fixture_close(&f);
		cases++;
	}
	puts("real cached step errors tested=4 (first valid job commits)");
}

static void
test_busy(void)
{
	struct fixture f;
	struct job_values values;
	sqlite3 *blocker = NULL;
	char path[] = "/tmp/ntpgeo-fault-busy.XXXXXXXX";
	int fd = mkstemp(path);
	assert(fd >= 0);
	assert(close(fd) == 0);
	fixture_open(&f, path);
	seed(&f, 1);
	target_job(&f, &values);
	assert(sqlite3_open(path, &blocker) == SQLITE_OK);
	assert(sqlite3_busy_timeout(f.database.handle, 0) == SQLITE_OK);
	assert(sqlite3_exec(blocker, "BEGIN IMMEDIATE;", NULL, NULL, NULL) ==
	    SQLITE_OK);
	db_sql_context_reset_error(&f.database.status);
	/*
	 * write_job preserves this test's zero timeout; process normally sets
	 * 100ms.
	 */
	assert(db_writer_sql_write_job(&f.sql, &values.job) == -1);
	assert_failed(&f, SQLITE_BUSY, SQLITE_BUSY);
	assert_rolled_back(&f, 1);
	assert(
	    sqlite3_exec(blocker, "ROLLBACK;", NULL, NULL, NULL) == SQLITE_OK);
	assert(sqlite3_close(blocker) == SQLITE_OK);
	recover(&f, &values, 1);
	fixture_close(&f);
	assert(unlink(path) == 0);
	cases++;
	puts("real BUSY tested=1 (second connection, zero busy timeout)");
}

static void
test_locked(void)
{
	struct fixture f;
	struct job_values values;
	sqlite3 *blocker = NULL;
	char path[] = "/tmp/ntpgeo-fault-locked.XXXXXXXX";
	int fd = mkstemp(path);
	assert(fd >= 0);
	assert(close(fd) == 0);
	/* Shared-cache reader takes a table lock, not a timed file lock. */
	assert(sqlite3_enable_shared_cache(1) == SQLITE_OK);
	fixture_open(&f, path);
	seed(&f, 1);
	target_job(&f, &values);
	assert(sqlite3_open_v2(path, &blocker,
		   SQLITE_OPEN_READWRITE | SQLITE_OPEN_SHAREDCACHE,
		   NULL) == SQLITE_OK);
	assert(sqlite3_exec(blocker, "BEGIN; SELECT * FROM traffic;", NULL,
		   NULL, NULL) == SQLITE_OK);
	assert(sqlite3_busy_timeout(f.database.handle, 0) == SQLITE_OK);
	db_sql_context_reset_error(&f.database.status);
	assert(db_writer_sql_write_job(&f.sql, &values.job) == -1);
	assert_failed(&f, SQLITE_LOCKED, SQLITE_LOCKED);
	assert_rolled_back(&f, 1);
	assert(
	    sqlite3_exec(blocker, "ROLLBACK;", NULL, NULL, NULL) == SQLITE_OK);
	assert(sqlite3_close(blocker) == SQLITE_OK);
	recover(&f, &values, 1);
	fixture_close(&f);
	assert(sqlite3_enable_shared_cache(0) == SQLITE_OK);
	assert(unlink(path) == 0);
	cases++;
	puts("real LOCKED tested=1 (shared-cache connection table lock)");
}

static int
cancel_at_step(unsigned int event, void *context, void *statement, void *text)
{
	struct fixture *f = context;
	const char *sql;
	(void)text;
	assert(event == SQLITE_TRACE_STMT);
	sql = sqlite3_sql(statement);
	if (sql != NULL && strncmp(sql, "INSERT INTO traffic", 19) == 0)
		f->cancel = 1;
	return 0;
}

static void
test_cancellation(void)
{
	int progress;
	for (progress = 0; progress < 2; progress++) {
		struct fixture f;
		struct job_values values;
		size_t before;
		fixture_open(&f, ":memory:");
		seed(&f, 1);
		target_job(&f, &values);
		if (progress) {
			assert(
			    database_exec(&f.database,
				"CREATE TABLE fault_work(x);"
				"CREATE TRIGGER fault_work_insert AFTER INSERT "
				"ON traffic BEGIN "
				"INSERT INTO fault_work WITH RECURSIVE n(x) AS "
				"(VALUES(1) UNION ALL SELECT x+1 FROM n WHERE "
				"x<10000) SELECT x FROM n; END;") == 0);
			assert(sqlite3_trace_v2(f.database.handle,
				   SQLITE_TRACE_STMT, cancel_at_step,
				   &f) == SQLITE_OK);
		} else
			f.cancel = 1;
		before = fault.real_interrupts;
		/*
		 * No handler in the direct path: cancellation must reach the
		 * precommit guard.
		 */
		db_sql_context_reset_error(&f.database.status);
		assert((progress ? db_writer_sql_process(&f.sql, &values.job) :
				   db_writer_sql_write_job(&f.sql,
				       &values.job)) == -1);
		assert_failed(&f, SQLITE_INTERRUPT,
		    progress ? SQLITE_ERROR : SQLITE_INTERRUPT);
		if (progress) {
			assert(fault.real_interrupts > before);
			assert(sqlite3_trace_v2(f.database.handle, 0, NULL,
				   NULL) == SQLITE_OK);
			assert(scalar(f.database.handle,
				   "SELECT count(*) FROM fault_work") == 0);
		}
		assert(f.cancel == 1);
		assert_rolled_back(&f, 1);
		/*
		 * While still cancelled, >1000 VM operations prove process
		 * removed its hook.
		 */
		assert(scalar(f.database.handle,
			   "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT "
			   "x+1 FROM n WHERE x<10000) SELECT max(x) FROM n") ==
		    10000);
		assert_failed(&f, SQLITE_INTERRUPT,
		    progress ? SQLITE_ERROR : SQLITE_INTERRUPT);
		f.cancel = 0;
		if (progress)
			assert(database_exec(&f.database,
				   "DROP TRIGGER fault_work_insert;") == 0);
		recover(&f, &values, 1);
		fixture_close(&f);
		cases++;
	}
	puts("cancellation tested=2 (atomic precommit, real progress "
	     "interruption, handler cleanup)");
}

int
main(void)
{
	assert(setvbuf(stdout, NULL, _IOLBF, 0) == 0);
	test_prepare_lifecycle();
	test_matrix(0);
	test_matrix(1);
	test_rollback_failure();
	test_real_cached_errors();
	test_busy();
	test_locked();
	test_cancellation();
	assert(!fault.armed);
	assert(cases > 600 && recovery_jobs > 600 && lifecycles > cases);
	printf("SQL fault tests passed: cases=%zu recovery_jobs=%zu "
	       "lifecycles=%zu\n",
	    cases, recovery_jobs, lifecycles);
	return 0;
}
