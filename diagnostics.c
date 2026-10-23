#include "diagnostics.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

void
diagnostic_init(struct diagnostic_sink *sink)
{
	memset(sink, 0, sizeof(*sink));
	pthread_mutex_init(&sink->lock, NULL);
}

void
diagnostic_destroy(struct diagnostic_sink *sink)
{
	pthread_mutex_destroy(&sink->lock);
}

void
diagnostic_emit(struct diagnostic_sink *sink, const char *format, ...)
{
	va_list ap;
	if (pthread_mutex_trylock(&sink->lock) != 0) { sink->dropped++; return; }
	if (sink->count == DIAGNOSTIC_QUEUE_CAPACITY) {
		sink->dropped++;
		pthread_mutex_unlock(&sink->lock);
		return;
	}
	va_start(ap, format);
	(void)vsnprintf(sink->messages[(sink->head + sink->count) % DIAGNOSTIC_QUEUE_CAPACITY],
	    DIAGNOSTIC_MESSAGE_SIZE, format, ap);
	va_end(ap);
	sink->count++;
	pthread_mutex_unlock(&sink->lock);
}

void
diagnostic_flush(struct diagnostic_sink *sink, FILE *stream)
{
	char message[DIAGNOSTIC_MESSAGE_SIZE];
	uint64_t dropped;
	for (;;) {
		pthread_mutex_lock(&sink->lock);
		if (sink->count == 0) {
			dropped = sink->dropped;
			sink->dropped = 0;
			pthread_mutex_unlock(&sink->lock);
			if (dropped != 0)
				fprintf(stream, "ntpgeo: diagnostic events dropped=%llu\n", (unsigned long long)dropped);
			return;
		}
		strlcpy(message, sink->messages[sink->head], sizeof(message));
		sink->head = (sink->head + 1) % DIAGNOSTIC_QUEUE_CAPACITY;
		sink->count--;
		pthread_mutex_unlock(&sink->lock);
		fprintf(stream, "%s\n", message);
	}
}
