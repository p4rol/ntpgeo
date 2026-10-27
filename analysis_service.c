#include <errno.h>
#include <string.h>

#include "analysis_service.h"

static void *
analysis_service_main(void *argument)
{
	struct analysis_service *service = argument;
	int result = 0;
	while (!atomic_load(&service->stop_requested)) {
		if (service->step == NULL)
			break;
		result =
		    service->step(service->context, &service->stop_requested);
		if (result != 0)
			break;
	}
	ts_mutex_lock(&service->lock);
	service->result = result;
	service->exited = 1;
	ts_mutex_unlock(&service->lock);
	return NULL;
}

static void *
analysis_service_legacy_main(void *argument)
{
	struct analysis_service *service = argument;
	void *result = service->thread_fn(service->context);
	ts_mutex_lock(&service->lock);
	service->result = result == NULL ? 0 : 1;
	service->exited = 1;
	ts_mutex_unlock(&service->lock);
	return result;
}

int
analysis_service_init(struct analysis_service *service,
    analysis_service_step_fn step, void *context)
{
	int result;
	if (service == NULL || step == NULL)
		return EINVAL;
	memset(service, 0, sizeof(*service));
	result = ts_mutex_init(&service->lock);
	if (result != 0)
		return result;
	atomic_init(&service->stop_requested, 0);
	service->step = step;
	service->context = context;
	service->initialized = 1;
	return 0;
}

int
analysis_service_init_thread(struct analysis_service *service,
    analysis_service_thread_fn thread_fn, void *context)
{
	int result;
	if (service == NULL || thread_fn == NULL)
		return EINVAL;
	memset(service, 0, sizeof(*service));
	result = ts_mutex_init(&service->lock);
	if (result != 0)
		return result;
	atomic_init(&service->stop_requested, 0);
	service->thread_fn = thread_fn;
	service->context = context;
	service->initialized = 1;
	return 0;
}

int
analysis_service_start(struct analysis_service *service)
{
	int result;
	if (service == NULL || !service->initialized || service->started)
		return EBUSY;
	atomic_store(&service->stop_requested, 0);
	service->exited = service->joined = 0;
	result = pthread_create(&service->thread, NULL,
	    service->thread_fn != NULL ? analysis_service_legacy_main :
					 analysis_service_main,
	    service);
	if (result != 0)
		return result;
	service->started = 1;
	return 0;
}

int
analysis_service_request_stop(struct analysis_service *service)
{
	if (service == NULL || !service->initialized)
		return EINVAL;
	atomic_store(&service->stop_requested, 1);
	return 0;
}

int
analysis_service_join(struct analysis_service *service)
{
	int result;
	if (service == NULL || !service->initialized)
		return EINVAL;
	if (!service->started || service->joined)
		return 0;
	result = pthread_join(service->thread, NULL);
	if (result != 0)
		return result;
	service->joined = 1;
	service->started = 0;
	return 0;
}

void
analysis_service_destroy(struct analysis_service *service)
{
	if (service == NULL || !service->initialized)
		return;
	(void)analysis_service_request_stop(service);
	(void)analysis_service_join(service);
	ts_mutex_destroy(&service->lock);
	memset(service, 0, sizeof(*service));
}

int
analysis_service_result(const struct analysis_service *service)
{
	if (service == NULL || !service->initialized)
		return EINVAL;
	/*
	 * The result is immutable after join; do not expose a racing status
	 * read.
	 */
	if (service->started && !service->joined)
		return EBUSY;
	return service->result;
}
