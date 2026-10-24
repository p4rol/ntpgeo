#include "../analysis_service.h"
#include "../analysis_worker.h"

#include <assert.h>
#include <sched.h>

struct fixture { unsigned calls; };

static int
loop_step(void *context)
{
	struct fixture *fixture = context;
	fixture->calls++;
	return fixture->calls >= 3 ? 1 : 0;
}

static int
step(void *context, atomic_int *stop_requested)
{
	struct fixture *fixture = context;
	fixture->calls++;
	if (fixture->calls >= 3) atomic_store(stop_requested, 1);
	sched_yield();
	return 0;
}

static void *
thread_worker(void *context)
{
	(void)context;
	return NULL;
}

int
main(void)
{
	struct fixture fixture = {0};
	struct analysis_service service;
	assert(analysis_service_init(&service, NULL, &fixture) != 0);
	assert(analysis_service_init(&service, step, &fixture) == 0);
	assert(analysis_service_start(&service) == 0);
	assert(analysis_service_join(&service) == 0);
	assert(fixture.calls >= 3);
	assert(analysis_service_result(&service) == 0);
	analysis_service_destroy(&service);
	struct analysis_worker worker;
	assert(analysis_worker_init(&worker, thread_worker, NULL) == 0);
	assert(analysis_worker_start(&worker) == 0);
	assert(analysis_worker_stop(&worker) == 0);
	analysis_worker_destroy(&worker);
	struct analysis_worker loop_worker;
	fixture.calls = 0;
	assert(analysis_worker_init_loop(&loop_worker, loop_step, &fixture, 0) == 0);
	assert(analysis_worker_start(&loop_worker) == 0);
	assert(analysis_worker_join(&loop_worker) == 0);
	assert(fixture.calls >= 3);
	analysis_worker_destroy(&loop_worker);
	return 0;
}
