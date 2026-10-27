#ifndef NTPGEO_ANALYSIS_WORKER_H
#define NTPGEO_ANALYSIS_WORKER_H

#include "analysis_service.h"

struct analysis_worker {
	struct analysis_service service;
	int (*iteration)(void *);
	void *iteration_context;
	unsigned interval_seconds;
	pthread_cond_t wake;
	int wake_initialized;
};

int analysis_worker_init(struct analysis_worker *, analysis_service_thread_fn,
    void *);
/* iteration: zero continues, positive completes, negative records failure. */
int analysis_worker_init_loop(struct analysis_worker *, int (*)(void *), void *,
    unsigned);
int analysis_worker_start(struct analysis_worker *);
int analysis_worker_join(struct analysis_worker *);
int analysis_worker_stop(struct analysis_worker *);
void analysis_worker_destroy(struct analysis_worker *);

#endif
