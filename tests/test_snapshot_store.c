#include "../analysis_snapshot.h"

#include <assert.h>
#include <stdlib.h>

int
main(void)
{
	pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
	struct analysis_result *published = NULL;
	struct analysis_publication publication = {&lock, &published, 0};
	struct analysis_result *first = calloc(1, sizeof(*first));
	struct analysis_result *second = calloc(1, sizeof(*second));
	assert(first != NULL && second != NULL);
	atomic_init(&first->references, 1); first->heap_owned = 1; first->requests = 11;
	atomic_init(&second->references, 1); second->heap_owned = 1; second->requests = 22;
	assert(analysis_snapshot_publish(&publication, first) == 0);
	assert(analysis_snapshot_generation(&publication) == 1);
	assert(analysis_snapshot_publish(&publication, first) == 0);
	assert(analysis_snapshot_generation(&publication) == 1);
	struct analysis_result *held = analysis_snapshot_acquire(&publication);
	assert(held == first && held->requests == 11);
	assert(analysis_snapshot_publish(&publication, second) == 0);
	assert(analysis_snapshot_generation(&publication) == 2);
	assert(held->requests == 11);
	analysis_snapshot_release(held);
	held = analysis_snapshot_acquire(&publication);
	assert(held == second && held->requests == 22);
	analysis_snapshot_release(held);
	assert(analysis_snapshot_publish(&publication, NULL) == 0);
	pthread_mutex_destroy(&lock);
	return 0;
}
