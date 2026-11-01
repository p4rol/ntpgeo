#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "diagnostics.h"

void
diagnostic_init(struct diagnostic_sink *sink)
{
	memset(sink, 0, sizeof(*sink));
}

void
diagnostic_destroy(struct diagnostic_sink *sink)
{
	(void)sink;
}

void
diagnostic_emit(struct diagnostic_sink *sink, const char *format, ...)
{
	va_list ap;
	if (sink->count == DIAGNOSTIC_QUEUE_CAPACITY) {
		sink->dropped++;
		return;
	}
	va_start(ap, format);
	(void)vsnprintf(sink->messages[(sink->head + sink->count) %
			    DIAGNOSTIC_QUEUE_CAPACITY],
	    DIAGNOSTIC_MESSAGE_SIZE, format, ap);
	va_end(ap);
	sink->count++;
}

void
diagnostic_flush(struct diagnostic_sink *sink, FILE *stream)
{
	char message[DIAGNOSTIC_MESSAGE_SIZE];
	uint64_t dropped;
	/* As log.c on standard error; syslog names the program itself. */
	const char *prefix = stream == stderr ? "ntpgeo" : "";

	for (;;) {
		if (sink->count == 0) {
			dropped = sink->dropped;
			sink->dropped = 0;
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
		fprintf(stream, "%s%s%s\n", prefix, prefix[0] ? ": " : "",
		    message);
	}
}
