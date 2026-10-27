#include <assert.h>
#include <sched.h>
#include <time.h>
#include <unistd.h>

#include "../analysis_service.h"
#include "../analysis_worker.h"

struct fixture {
	unsigned calls;
};

static int
loop_step(void *context)
{
	struct fixture *fixture = context;
	fixture->calls++;
	return fixture->calls >= 3 ? 1 : 0;
}

static int
failed_step(void *context)
{
	(void)context;
	return -1;
}

static int
step(void *context, atomic_int *stop_requested)
{
	struct fixture *fixture = context;
	fixture->calls++;
	if (fixture->calls >= 3)
		atomic_store(stop_requested, 1);
	sched_yield();
	return 0;
}

static void *
thread_worker(void *context)
{
	(void)context;
	return NULL;
}

struct stop_fixture {
	pthread_mutex_t lock;
	pthread_cond_t ready;
	int entered;
};

static int
waiting_step(void *context)
{
	struct stop_fixture *fixture = context;
	pthread_mutex_lock(&fixture->lock);
	fixture->entered = 1;
	pthread_cond_signal(&fixture->ready);
	pthread_mutex_unlock(&fixture->lock);
	return 0;
}

static void
test_interruptible_stop(void)
{
	int round;
	struct analysis_worker worker;
	struct stop_fixture fixture = {PTHREAD_MUTEX_INITIALIZER,
	    PTHREAD_COND_INITIALIZER, 0};
	assert(analysis_worker_init_loop(&worker, waiting_step, &fixture,
		   3600) == 0);
	alarm(10);
	for (round = 0; round < 5; round++) {
		fixture.entered = 0;
		assert(analysis_worker_start(&worker) == 0);
		pthread_mutex_lock(&fixture.lock);
		while (!fixture.entered)
			pthread_cond_wait(&fixture.ready, &fixture.lock);
		pthread_mutex_unlock(&fixture.lock);
		struct timespec start, end;
		assert(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
		assert(analysis_worker_stop(&worker) == 0);
		assert(clock_gettime(CLOCK_MONOTONIC, &end) == 0);
		double elapsed = (double)(end.tv_sec - start.tv_sec) +
		    (double)(end.tv_nsec - start.tv_nsec) / 1000000000.0;
		assert(elapsed < 1.0);
	}
	analysis_worker_destroy(&worker);
	analysis_worker_destroy(&worker);
	alarm(0);
	pthread_cond_destroy(&fixture.ready);
	pthread_mutex_destroy(&fixture.lock);
}

int
main(void)
{
	struct analysis_worker worker;
	struct fixture fixture = {0};
	struct analysis_service service;
	assert(analysis_service_init(&service, NULL, &fixture) != 0);
	assert(analysis_service_init(&service, step, &fixture) == 0);
	assert(analysis_service_start(&service) == 0);
	assert(analysis_service_join(&service) == 0);
	assert(fixture.calls >= 3);
	assert(analysis_service_result(&service) == 0);
	analysis_service_destroy(&service);
	assert(analysis_worker_init(&worker, thread_worker, NULL) == 0);
	assert(analysis_worker_start(&worker) == 0);
	assert(analysis_worker_stop(&worker) == 0);
	analysis_worker_destroy(&worker);
	struct analysis_worker loop_worker;
	fixture.calls = 0;
	assert(analysis_worker_init_loop(&loop_worker, loop_step, &fixture,
		   0) == 0);
	assert(analysis_worker_start(&loop_worker) == 0);
	assert(analysis_worker_join(&loop_worker) == 0);
	assert(fixture.calls >= 3);
	analysis_worker_destroy(&loop_worker);
	assert(
	    analysis_worker_init_loop(&loop_worker, failed_step, NULL, 0) == 0);
	assert(analysis_worker_start(&loop_worker) == 0);
	assert(analysis_worker_join(&loop_worker) == 0);
	assert(analysis_service_result(&loop_worker.service) == 1);
	analysis_worker_destroy(&loop_worker);
	test_interruptible_stop();
	return 0;
}
