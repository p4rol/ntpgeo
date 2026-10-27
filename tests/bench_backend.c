#include <sys/resource.h>
#include <sys/socket.h>

#include <arpa/inet.h>

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../analysis.h"
#include "../database.h"
#include "../db_writer.h"
#include "../db_writer_sql.h"
#include "../history_query.h"
#include "../source_persist_types.h"
#include "../ui_output.h"

#define JOBS 16U
#define SOURCES 64U
#define ITERATIONS 100U
#define FIRST_MINUTE 28000000ULL

struct backend {
	struct database database;
	struct db_writer_sql sql;
	struct db_writer_context writer;
	pthread_mutex_t input_lock, gate_lock;
	struct ts_mutex publication_lock;
	pthread_cond_t gate;
	int go;
	unsigned int ready;
	atomic_int writer_done;
	uint64_t total, submitted[JOBS];
	uint64_t queue_age_ns, lock_samples, wait_ns, hold_ns;
	double analysis_ms;
	unsigned int published, reads;
	struct analysis_result *snapshot;
	struct analysis_publication publication;
	struct analysis_runtime analysis;
	struct live_source sources[SOURCES];
};

static uint64_t
nanoseconds(void)
{
	struct timespec now;
	assert(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
	return (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
}

static void
await_start(struct backend *backend)
{
	assert(pthread_mutex_lock(&backend->gate_lock) == 0);
	if (!backend->go) {
		backend->ready++;
		assert(pthread_cond_broadcast(&backend->gate) == 0);
	}
	while (!backend->go)
		assert(pthread_cond_wait(&backend->gate, &backend->gate_lock) ==
		    0);
	assert(pthread_mutex_unlock(&backend->gate_lock) == 0);
}

static uint64_t
input_lock(struct backend *backend)
{
	uint64_t start = nanoseconds();
	assert(pthread_mutex_lock(&backend->input_lock) == 0);
	uint64_t acquired = nanoseconds();
	uint64_t waited = acquired - start;
	backend->lock_samples++;
	if (waited > backend->wait_ns)
		backend->wait_ns = waited;
	return acquired;
}

static void
input_unlock(struct backend *backend, uint64_t acquired)
{
	uint64_t held = nanoseconds() - acquired;
	if (held > backend->hold_ns)
		backend->hold_ns = held;
	assert(pthread_mutex_unlock(&backend->input_lock) == 0);
}

static int
process_job(void *context, struct flush_job *job)
{
	size_t index;
	struct backend *backend = context;
	await_start(backend);
	index = (size_t)(job->minute - FIRST_MINUTE);
	assert(index < JOBS);
	uint64_t age = nanoseconds() - backend->submitted[index];
	if (age > backend->queue_age_ns)
		backend->queue_age_ns = age;
	uint64_t acquired = input_lock(backend);
	backend->total += job->packets;
	input_unlock(backend, acquired);
	int result = db_writer_sql_process(&backend->sql, job);
	assert(result == 0);
	if (index == JOBS - 1)
		atomic_store(&backend->writer_done, 1);
	return result;
}

static int
probe(void *context, size_t *sources, size_t *asns)
{
	struct backend *backend = context;
	uint64_t acquired = input_lock(backend);
	*sources = SOURCES;
	*asns = 1;
	input_unlock(backend, acquired);
	return 0;
}

static int
copy_input(void *context, struct analysis_result *result,
    struct obs_observation *observation, size_t sources, size_t asns)
{
	uint64_t acquired;
	size_t i;
	struct backend *backend = context;
	assert(sources == SOURCES && asns == 1);
	acquired = input_lock(backend);
	result->asof_ns = nanoseconds();
	result->start_ns = result->asof_ns > 3600000000000ULL ?
	    result->asof_ns - 3600000000000ULL :
	    0;
	memset(observation, 0, sizeof(*observation));
	obs_rate_add(&observation->rates[0], result->asof_ns / 1000000000ULL,
	    backend->total);
	obs_rate_add(&observation->rates[1], result->asof_ns / 1000000000ULL,
	    backend->total);
	result->requests = result->mode3_requests = backend->total;
	result->source_total = SOURCES;
	result->asn_total = 1;
	assert(result->sources != NULL && result->asns != NULL);
	result->source_count = SOURCES;
	result->asn_count = 1;
	strcpy(result->countries[0].code, "US");
	result->countries[0].total = result->countries[0].v4 = backend->total;
	result->country_stats[0].sources = SOURCES;
	memcpy(result->sources, backend->sources, sizeof(backend->sources));
	for (i = 0; i < SOURCES; i++) {
		result->sources[i].packets =
		    backend->total / SOURCES + (i < backend->total % SOURCES);
		result->sources[i].requests_mode3 = result->sources[i].packets;
	}
	result->asns[0].asn = 100;
	result->asns[0].sources = SOURCES;
	result->asns[0].packets = backend->total;
	input_unlock(backend, acquired);
	return ANALYSIS_COPY_OK;
}

static int
not_stopped(void *context)
{
	(void)context;
	return 0;
}

static int
polling_idle(void *context, void *scratch, size_t size)
{
	(void)context;
	(void)scratch;
	assert(size == 0);
	return 0;
}

static void
runtime_status(void *context, const struct analysis_status *event)
{
	struct backend *backend = context;
	assert(event->errors == 0);
	if (event->phase == ANALYSIS_PUBLISHED) {
		backend->published++;
		if (event->duration_ms > backend->analysis_ms)
			backend->analysis_ms = event->duration_ms;
	}
}

static void *
analyze(void *context)
{
	unsigned int i;
	struct backend *backend = context;
	await_start(backend);
	for (i = 0; i < ITERATIONS; i++)
		assert(analysis_runtime_iteration(&backend->analysis) == 0);
	return NULL;
}

static void *
read_history(void *context)
{
	struct backend *backend = context;
	await_start(backend);
	do {
		struct history_query query;
		struct historical_result result;
		assert(history_query_open(&query, backend->database.path) == 0);
		assert(history_query_historical(&query, JOBS, "", -1, 0,
			   &result) == 0);
		assert(result.protocol.outcomes[0] % SOURCES == 0 &&
		    result.protocol.outcomes[0] <= JOBS * SOURCES);
		history_query_close(&query);
		backend->reads++;
	} while (!atomic_load(&backend->writer_done) || backend->reads < JOBS);
	return NULL;
}

static struct flush_job
make_job(unsigned int index)
{
	size_t i;
	struct flush_job job = {0};
	job.minute = FIRST_MINUTE + index;
	job.packets = SOURCES;
	strcpy(job.countries[0].code, "US");
	job.countries[0].total = job.countries[0].v4 = SOURCES;
	job.source_count = SOURCES;
	job.persist_sources = 1;
	job.group_count = 1;
	job.persist_rows = calloc(SOURCES, sizeof(*job.persist_rows));
	job.groups = calloc(1, sizeof(*job.groups));
	assert(job.persist_rows != NULL && job.groups != NULL);
	job.payload_bytes =
	    SOURCES * sizeof(*job.persist_rows) + sizeof(*job.groups);
	memset(job.history.session, 'a', 32);
	job.history.minute = job.minute;
	job.history.start_us = job.history.session_start_us =
	    job.minute * 60000000ULL;
	job.history.duration_us = 60000000ULL;
	job.history.end_us = job.history.start_us + job.history.duration_us;
	job.history.closed = 1;
	job.history.protocol.requests = job.history.protocol.outcomes[0] =
	    SOURCES;
	job.history.protocol.versions[4] = job.history.protocol.modes[3] =
	    SOURCES;
	job.history.totals.seen = job.history.totals.accounted = SOURCES;
	job.groups[0].used = 1;
	job.groups[0].family = AF_INET;
	job.groups[0].asn = 100;
	strcpy(job.groups[0].country, "US");
	job.groups[0].counts = job.history.protocol;
	for (i = 0; i < SOURCES; i++) {
		struct source_persist_row *row = &job.persist_rows[i];
		row->family = AF_INET;
		row->addr4.s_addr = htonl((uint32_t)i + 1);
		strcpy(row->country, "US");
		row->asn = 100;
		row->minute = job.minute;
		row->minute_packets = row->minute_client_requests = 1;
		row->minute_first_seen = row->minute_last_seen =
		    (double)(job.minute * 60 + 20);
		row->minute_client_first = row->minute_client_last =
		    row->minute_first_seen;
		row->minute_version_mask = 1U << 4;
	}
	return job;
}

struct output_pressure {
	size_t allowance;
	uint64_t blocked, written;
};

static long
pressure_write(void *context, const char *data, size_t length)
{
	struct output_pressure *pressure = context;
	(void)data;
	if (pressure->allowance == 0) {
		pressure->blocked++;
		errno = EAGAIN;
		return -1;
	}
	if (length > pressure->allowance)
		length = pressure->allowance;
	pressure->allowance -= length;
	pressure->written += length;
	return (long)length;
}

int
main(void)
{
	char directory[] = "/tmp/ntpgeo-backend.XXXXXXXX", path[256],
	     sidecar[272];
	assert(mkdtemp(directory) != NULL);
	assert(snprintf(path, sizeof(path), "%s/fixture.db", directory) > 0);
	struct backend backend = {0};
	for (size_t i = 0; i < SOURCES; i++)
		(void)snprintf(backend.sources[i].text,
		    sizeof(backend.sources[i].text), "source-%zu", i);
	atomic_init(&backend.writer_done, 0);
	assert(pthread_mutex_init(&backend.input_lock, NULL) == 0);
	assert(pthread_mutex_init(&backend.gate_lock, NULL) == 0);
	assert(ts_mutex_init(&backend.publication_lock) == 0);
	assert(pthread_cond_init(&backend.gate, NULL) == 0);
	backend.publication.lock = &backend.publication_lock;
	backend.publication.published = &backend.snapshot;
	database_init(&backend.database, path);
	assert(database_open(&backend.database) == 0);
	db_writer_sql_attach(&backend.sql, backend.database.handle,
	    &backend.database.status);
	assert(db_writer_sql_prepare(&backend.sql) == 0);
	db_writer_context_init(&backend.writer);
	db_writer_context_set_processor(&backend.writer, process_job, &backend);
	struct analysis_runtime_config config = {
	    .source_prefix_capacity = SOURCES};
	struct analysis_runtime_hooks hooks = {.context = &backend,
	    .stopped = not_stopped,
	    .polling_service = polling_idle,
	    .probe_capacity = probe,
	    .copy_input = copy_input,
	    .status = runtime_status};
	assert(analysis_runtime_init(&backend.analysis, &config, &hooks,
		   &backend.publication) == 0);
	alarm(30);
	pthread_t analyzer, reader;
	assert(pthread_create(&analyzer, NULL, analyze, &backend) == 0);
	assert(pthread_create(&reader, NULL, read_history, &backend) == 0);
	assert(db_writer_start(&backend.writer.queue, db_writer_worker,
		   &backend.writer) == 0);
	for (unsigned int i = 0; i < JOBS; i++) {
		struct flush_job job = make_job(i);
		ts_mutex_lock(&backend.writer.queue.lock);
		backend.submitted[i] = nanoseconds();
		assert(db_writer_queue_enqueue(&backend.writer.queue, &job) ==
		    DB_SUBMIT_OK);
		ts_mutex_unlock(&backend.writer.queue.lock);
	}
	atomic_store(&backend.writer.queue.stop_requested, 1);
	pthread_mutex_lock(&backend.gate_lock);
	while (backend.ready != 3)
		assert(
		    pthread_cond_wait(&backend.gate, &backend.gate_lock) == 0);
	backend.go = 1;
	pthread_cond_broadcast(&backend.gate);
	pthread_mutex_unlock(&backend.gate_lock);
	struct ui_output_state output;
	struct output_pressure pressure = {0};
	char frame[4096];
	memset(frame, 'x', sizeof(frame));
	ui_output_init(&output);
	for (unsigned int i = 0; i < ITERATIONS; i++) {
		pressure.allowance = 64;
		assert(ui_output_submit(&output, frame, sizeof(frame)) == 0);
		assert(
		    ui_output_drain(&output, pressure_write, &pressure) >= 0);
		assert(output.active.length + output.pending.length <=
		    2 * sizeof(frame));
	}
	pressure.allowance = SIZE_MAX;
	while (ui_output_pending(&output))
		assert(
		    ui_output_drain(&output, pressure_write, &pressure) >= 0);
	assert(pressure.blocked > 0 && output.replaced_frames > 0);
	assert(db_writer_join(&backend.writer.queue) == 0);
	assert(pthread_join(analyzer, NULL) == 0 &&
	    pthread_join(reader, NULL) == 0);
	alarm(0);
	struct db_writer_result result =
	    db_writer_context_result(&backend.writer);
	assert(result.committed == JOBS && result.failed == 0 &&
	    result.discarded == 0);
	assert(backend.published == ITERATIONS && backend.reads >= JOBS &&
	    backend.lock_samples > 0);
	struct analysis_result *held =
	    analysis_snapshot_acquire(&backend.publication);
	assert(held != NULL && held->source_total == SOURCES);
	analysis_runtime_destroy(&backend.analysis);
	assert(held->source_total == SOURCES);
	analysis_snapshot_release(held);
	assert(analysis_snapshot_publish(&backend.publication, NULL) == 0);
	struct rusage usage;
	assert(getrusage(RUSAGE_SELF, &usage) == 0);
	printf("backend queue_age_ms=%.3f analysis_peak_ms=%.3f "
	       "input_lock_wait_ms=%.3f input_lock_hold_ms=%.3f "
	       "lock_samples=%llu reads=%u commits=%llu output_blocked=%llu "
	       "output_replaced=%llu payload_peak=%zu rss_kib=%ld\n",
	    (double)backend.queue_age_ns / 1000000.0, backend.analysis_ms,
	    (double)backend.wait_ns / 1000000.0,
	    (double)backend.hold_ns / 1000000.0,
	    (unsigned long long)backend.lock_samples, backend.reads,
	    (unsigned long long)result.committed,
	    (unsigned long long)pressure.blocked,
	    (unsigned long long)output.replaced_frames,
	    backend.writer.queue.payload_highwater, usage.ru_maxrss);
	puts("backend_scope=real-writer+readonly-snapshots+analysis-runtime+"
	     "synthetic-output-pressure lock_scope=benchmark-input-copy "
	     "no-live-capture=1");
	ui_output_destroy(&output);
	db_writer_context_destroy(&backend.writer);
	db_writer_sql_detach(&backend.sql);
	assert(database_close(&backend.database) == 0);
	pthread_cond_destroy(&backend.gate);
	pthread_mutex_destroy(&backend.input_lock);
	pthread_mutex_destroy(&backend.gate_lock);
	ts_mutex_destroy(&backend.publication_lock);
	assert(unlink(path) == 0);
	(void)snprintf(sidecar, sizeof(sidecar), "%s-wal", path);
	(void)unlink(sidecar);
	(void)snprintf(sidecar, sizeof(sidecar), "%s-shm", path);
	(void)unlink(sidecar);
	assert(rmdir(directory) == 0);
	return 0;
}
