#ifndef NTPGEO_ANALYSIS_SERVICE_H
#define NTPGEO_ANALYSIS_SERVICE_H

#include <pthread.h>
#include <stdatomic.h>

#include "thread_safety.h"

typedef int (*analysis_service_step_fn)(void *, atomic_int *stop_requested);
typedef void *(*analysis_service_thread_fn)(void *);

struct analysis_service {
	pthread_t thread;
	struct ts_mutex lock;
	analysis_service_step_fn step;
	analysis_service_thread_fn thread_fn;
	void *context;
	atomic_int stop_requested;
	int initialized;
	int started;
	int exited;
	int joined;
	int result;
};

int analysis_service_init(struct analysis_service *, analysis_service_step_fn,
    void *);
int analysis_service_init_thread(struct analysis_service *,
    analysis_service_thread_fn, void *);
int analysis_service_start(struct analysis_service *);
int analysis_service_request_stop(struct analysis_service *);
int analysis_service_join(struct analysis_service *);
void analysis_service_destroy(struct analysis_service *);
int analysis_service_result(const struct analysis_service *);

#endif
