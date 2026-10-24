#include "snapshot_store.h"

#include <stdlib.h>

static void
snapshot_free(struct analysis_result *snapshot)
{
	if (snapshot == NULL || !snapshot->heap_owned) return;
	free(snapshot->sources);
	free(snapshot->asns);
	free(snapshot);
}

struct analysis_result *
analysis_snapshot_acquire(struct analysis_publication *publication)
{
	struct analysis_result *snapshot;
	if (publication == NULL || publication->lock == NULL || publication->published == NULL)
		return NULL;
	pthread_mutex_lock(publication->lock);
	snapshot = *publication->published;
	if (snapshot != NULL && snapshot->heap_owned)
		(void)atomic_fetch_add(&snapshot->references, 1);
	pthread_mutex_unlock(publication->lock);
	return snapshot;
}

void
analysis_snapshot_release(struct analysis_result *snapshot)
{
	if (snapshot == NULL || !snapshot->heap_owned) return;
	if (atomic_load(&snapshot->references) == 0 ||
	    atomic_fetch_sub(&snapshot->references, 1) != 1) return;
	snapshot_free(snapshot);
}

int
analysis_snapshot_publish(struct analysis_publication *publication,
    struct analysis_result *snapshot)
{
	struct analysis_result *old;
	if (publication == NULL || publication->lock == NULL || publication->published == NULL)
		return -1;
	pthread_mutex_lock(publication->lock);
	old = *publication->published;
	if (old == snapshot) {
		pthread_mutex_unlock(publication->lock);
		return 0;
	}
	*publication->published = snapshot;
	publication->generation++;
	pthread_mutex_unlock(publication->lock);
	analysis_snapshot_release(old);
	return 0;
}

uint64_t
analysis_snapshot_generation(const struct analysis_publication *publication)
{
	uint64_t generation;
	if (publication == NULL || publication->lock == NULL) return 0;
	pthread_mutex_lock(publication->lock);
	generation = publication->generation;
	pthread_mutex_unlock(publication->lock);
	return generation;
}
