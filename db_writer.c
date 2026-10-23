#include "db_writer.h"

#include <stdlib.h>
#include <string.h>

void
db_writer_job_destroy(struct flush_job *job)
{
	if (job == NULL) return;
	free(job->sources);
	free(job->persist_rows);
	free(job->groups);
	memset(job, 0, sizeof(*job));
}
