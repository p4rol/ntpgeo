#include <errno.h>
#include <string.h>
#include <time.h>

#include "analysis_worker.h"

static void *
analysis_worker_loop(void *argument)
{
	struct analysis_worker *worker = argument;
	while (!atomic_load(&worker->service.stop_requested)) {
		int result = worker->iteration(worker->iteration_context);
		if (result != 0)
			return result < 0 ? worker : NULL;
		if (worker->interval_seconds != 0) {
			struct timespec deadline;
			if (clock_gettime(CLOCK_REALTIME, &deadline) == -1)
				return worker;
			deadline.tv_sec += (time_t)worker->interval_seconds;
			ts_mutex_lock(&worker->service.lock);
			while (!atomic_load(&worker->service.stop_requested)) {
				result = ts_cond_timedwait(&worker->wake,
				    &worker->service.lock, &deadline);
				if (result != 0)
					break;
			}
			ts_mutex_unlock(&worker->service.lock);
			if (result != 0 && result != ETIMEDOUT)
				return worker;
		}
	}
	return NULL;
}

int
analysis_worker_init(struct analysis_worker *worker,
    analysis_service_thread_fn thread_fn, void *context)
{
	if (worker == NULL)
		return EINVAL;
	memset(worker, 0, sizeof(*worker));
	return analysis_service_init_thread(&worker->service, thread_fn,
	    context);
}

int
analysis_worker_init_loop(struct analysis_worker *worker,
    int (*iteration)(void *), void *context, unsigned interval_seconds)
{
	int result;
	if (worker == NULL || iteration == NULL)
		return EINVAL;
	result = analysis_worker_init(worker, analysis_worker_loop, worker);
	if (result != 0)
		return result;
	result = pthread_cond_init(&worker->wake, NULL);
	if (result != 0) {
		analysis_service_destroy(&worker->service);
		return result;
	}
	worker->wake_initialized = 1;
	worker->iteration = iteration;
	worker->iteration_context = context;
	worker->interval_seconds = interval_seconds;
	return 0;
}

int
analysis_worker_start(struct analysis_worker *worker)
{
	if (worker == NULL)
		return EINVAL;
	return analysis_service_start(&worker->service);
}

int
analysis_worker_stop(struct analysis_worker *worker)
{
	if (worker == NULL)
		return EINVAL;
	int result = analysis_service_request_stop(&worker->service);
	if (result != 0)
		return result;
	if (worker->wake_initialized) {
		ts_mutex_lock(&worker->service.lock);
		pthread_cond_broadcast(&worker->wake);
		ts_mutex_unlock(&worker->service.lock);
	}
	return analysis_service_join(&worker->service);
}

int
analysis_worker_join(struct analysis_worker *worker)
{
	if (worker == NULL)
		return EINVAL;
	return analysis_service_join(&worker->service);
}

void
analysis_worker_destroy(struct analysis_worker *worker)
{
	if (worker == NULL)
		return;
	if (worker->service.initialized)
		(void)analysis_worker_stop(worker);
	if (worker->wake_initialized)
		pthread_cond_destroy(&worker->wake);
	analysis_service_destroy(&worker->service);
	memset(worker, 0, sizeof(*worker));
}
