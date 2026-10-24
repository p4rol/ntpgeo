#include "analysis_worker.h"

#include <errno.h>
#include <time.h>

static void *
analysis_worker_loop(void *argument)
{
	struct analysis_worker *worker = argument;
	while (!atomic_load(&worker->service.stop_requested)) {
		int result = worker->iteration(worker->iteration_context);
		if (result != 0) break;
		if (worker->interval_seconds != 0) {
			struct timespec delay = {(time_t)worker->interval_seconds, 0};
			(void)nanosleep(&delay, NULL);
		}
	}
	return NULL;
}

int
analysis_worker_init(struct analysis_worker *worker,
    analysis_service_thread_fn thread_fn, void *context)
{
	if (worker == NULL) return EINVAL;
	return analysis_service_init_thread(&worker->service, thread_fn, context);
}

int
analysis_worker_init_loop(struct analysis_worker *worker,
    int (*iteration)(void *), void *context, unsigned interval_seconds)
{
	int result;
	if (worker == NULL || iteration == NULL) return EINVAL;
	worker->iteration = iteration;
	worker->iteration_context = context;
	worker->interval_seconds = interval_seconds;
	result = analysis_service_init_thread(&worker->service,
	    analysis_worker_loop, worker);
	if (result != 0) {
		worker->iteration = NULL;
		worker->iteration_context = NULL;
		worker->interval_seconds = 0;
	}
	return result;
}

int
analysis_worker_start(struct analysis_worker *worker)
{
	if (worker == NULL) return EINVAL;
	return analysis_service_start(&worker->service);
}

int
analysis_worker_stop(struct analysis_worker *worker)
{
	if (worker == NULL) return EINVAL;
	(void)analysis_service_request_stop(&worker->service);
	return analysis_service_join(&worker->service);
}

int
analysis_worker_join(struct analysis_worker *worker)
{
	if (worker == NULL) return EINVAL;
	return analysis_service_join(&worker->service);
}

void
analysis_worker_destroy(struct analysis_worker *worker)
{
	if (worker == NULL) return;
	analysis_service_destroy(&worker->service);
	worker->iteration = NULL;
	worker->iteration_context = NULL;
	worker->interval_seconds = 0;
}
