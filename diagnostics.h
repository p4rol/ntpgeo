#ifndef NTPGEO_DIAGNOSTICS_H
#define NTPGEO_DIAGNOSTICS_H

#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>

#include "thread_safety.h"

#define DIAGNOSTIC_QUEUE_CAPACITY 64
#define DIAGNOSTIC_MESSAGE_SIZE 256

struct diagnostic_sink {
	struct ts_mutex lock;
	char messages[DIAGNOSTIC_QUEUE_CAPACITY][DIAGNOSTIC_MESSAGE_SIZE];
	size_t head, count;
	_Atomic uint64_t dropped; /* also counted when the lock is busy */
};

void diagnostic_init(struct diagnostic_sink *);
void diagnostic_destroy(struct diagnostic_sink *);
void diagnostic_emit(struct diagnostic_sink *, const char *, ...);
void diagnostic_flush(struct diagnostic_sink *, FILE *);

#endif
