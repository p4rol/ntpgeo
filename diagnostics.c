#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "diagnostics.h"

void
diagnostic_init(struct diagnostic_sink *sink)
{
	memset(sink, 0, sizeof(*sink));
	ts_mutex_init(&sink->lock);
}

void
diagnostic_destroy(struct diagnostic_sink *sink)
{
	ts_mutex_destroy(&sink->lock);
}

void
diagnostic_emit(struct diagnostic_sink *sink, const char *format, ...)
{
	va_list ap;
	if (!ts_mutex_trylock(&sink->lock)) {
		atomic_fetch_add(&sink->dropped, 1);
		return;
	}
	if (sink->count == DIAGNOSTIC_QUEUE_CAPACITY) {
		atomic_fetch_add(&sink->dropped, 1);
		ts_mutex_unlock(&sink->lock);
		return;
	}
	va_start(ap, format);
	(void)vsnprintf(sink->messages[(sink->head + sink->count) %
			    DIAGNOSTIC_QUEUE_CAPACITY],
	    DIAGNOSTIC_MESSAGE_SIZE, format, ap);
	va_end(ap);
	sink->count++;
	ts_mutex_unlock(&sink->lock);
}

void
diagnostic_flush(struct diagnostic_sink *sink, FILE *stream)
{
	char message[DIAGNOSTIC_MESSAGE_SIZE];
	uint64_t dropped;
	/* As log.c on standard error; syslog names the program itself. */
	const char *prefix = stream == stderr ? "ntpgeo" : "";

	for (;;) {
		ts_mutex_lock(&sink->lock);
		if (sink->count == 0) {
			dropped = atomic_exchange(&sink->dropped, 0);
			ts_mutex_unlock(&sink->lock);
			if (dropped != 0)
				fprintf(stream, "%s%sdiagnostic events "
						"dropped=%llu\n",
				    prefix, prefix[0] ? ": " : "",
				    (unsigned long long)dropped);
			return;
		}
		strlcpy(message, sink->messages[sink->head], sizeof(message));
		sink->head = (sink->head + 1) % DIAGNOSTIC_QUEUE_CAPACITY;
		sink->count--;
		ts_mutex_unlock(&sink->lock);
		fprintf(stream, "%s%s%s\n", prefix, prefix[0] ? ": " : "",
		    message);
	}
}
