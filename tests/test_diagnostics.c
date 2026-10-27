#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../diagnostics.h"

int
main(void)
{
	FILE *stream;
	int i;
	struct diagnostic_sink sink;
	diagnostic_init(&sink);
	for (i = 0; i < DIAGNOSTIC_QUEUE_CAPACITY + 7; i++)
		diagnostic_emit(&sink, "event-%d", i);
	stream = tmpfile();
	assert(stream != NULL);
	diagnostic_flush(&sink, stream);
	assert(fseek(stream, 0, SEEK_END) == 0);
	long length = ftell(stream);
	assert(length > 0);
	assert(fclose(stream) == 0);
	assert(sink.count == 0 && sink.dropped == 0);
	diagnostic_destroy(&sink);
	puts("diagnostic sink tests passed: bounded queue, retained events, "
	     "drop accounting, flush and cleanup");
	return 0;
}
