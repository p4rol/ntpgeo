#ifndef NTPGEO_DIAGNOSTICS_H
#define NTPGEO_DIAGNOSTICS_H

#include <stdio.h>
#include <stdint.h>
#include <pthread.h>

#define DIAGNOSTIC_QUEUE_CAPACITY 64
#define DIAGNOSTIC_MESSAGE_SIZE 256

struct diagnostic_sink {
	pthread_mutex_t lock;
	char messages[DIAGNOSTIC_QUEUE_CAPACITY][DIAGNOSTIC_MESSAGE_SIZE];
	size_t head, count;
	uint64_t dropped;
};

void diagnostic_init(struct diagnostic_sink *);
void diagnostic_destroy(struct diagnostic_sink *);
void diagnostic_emit(struct diagnostic_sink *, const char *, ...);
void diagnostic_flush(struct diagnostic_sink *, FILE *);

#endif
