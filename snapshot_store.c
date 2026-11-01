#include <stdlib.h>

#include "snapshot_store.h"

static void
snapshot_free(struct analysis_result *snapshot)
{
	if (snapshot == NULL || !snapshot->heap_owned)
		return;
	free(snapshot->sources);
	free(snapshot->asns);
	free(snapshot->clouds);
	free(snapshot->cloud_nondata);
	free(snapshot->cloud_countries);
	free(snapshot->cloud_regions);
	free(snapshot);
}

struct analysis_result *
analysis_snapshot_acquire(struct analysis_publication *publication)
{
	struct analysis_result *snapshot;
	if (publication == NULL || publication->published == NULL)
		return NULL;
	snapshot = *publication->published;
	if (snapshot != NULL && snapshot->heap_owned)
		snapshot->references++;
	return snapshot;
}

void
analysis_snapshot_release(struct analysis_result *snapshot)
{
	if (snapshot == NULL || !snapshot->heap_owned)
		return;
	if (snapshot->references == 0 || --snapshot->references != 0)
		return;
	snapshot_free(snapshot);
}

int
analysis_snapshot_publish(struct analysis_publication *publication,
    struct analysis_result *snapshot)
{
	struct analysis_result *old;
	if (publication == NULL || publication->published == NULL)
		return -1;
	old = *publication->published;
	if (old == snapshot) {
		return 0;
	}
	*publication->published = snapshot;
	publication->generation++;
	analysis_snapshot_release(old);
	return 0;
}

uint64_t
analysis_snapshot_generation(const struct analysis_publication *publication)
{
	return publication == NULL ? 0 : publication->generation;
}
