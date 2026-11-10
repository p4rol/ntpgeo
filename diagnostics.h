#ifndef NTPGEO_DIAGNOSTICS_H
#define NTPGEO_DIAGNOSTICS_H

#include <stdint.h>
#include <stdio.h>

#define DIAGNOSTIC_QUEUE_CAPACITY 64
#define DIAGNOSTIC_MESSAGE_SIZE 256

struct diagnostic_sink {
	char messages[DIAGNOSTIC_QUEUE_CAPACITY][DIAGNOSTIC_MESSAGE_SIZE];
	size_t head, count;
	uint64_t dropped; /* the ring was full */
};

void diagnostic_init(struct diagnostic_sink *);
void diagnostic_destroy(struct diagnostic_sink *);
void diagnostic_emit(struct diagnostic_sink *, const char *, ...)
    __attribute__((__format__(printf, 2, 3)));
void diagnostic_flush(struct diagnostic_sink *, FILE *);

#endif
