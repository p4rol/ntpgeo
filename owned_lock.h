#ifndef NTPGEO_OWNED_LOCK_H
#define NTPGEO_OWNED_LOCK_H

#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>

/* A mutex that records its owning thread, so "caller holds the lock" is an
 * assertion checked at run time rather than a comment. Non-recursive. */
struct owned_lock {
	pthread_mutex_t mutex;
	atomic_uintptr_t owner;   /* 0 when free; written only by the holder */
};

#define OWNED_LOCK_INITIALIZER {PTHREAD_MUTEX_INITIALIZER, 0}

_Static_assert(sizeof(pthread_t) <= sizeof(uintptr_t), "pthread_t must fit in uintptr_t");

static inline uintptr_t
owned_lock_self(void)
{
	pthread_t self = pthread_self();
	uintptr_t id = 0;
	__builtin_memcpy(&id, &self, sizeof(self));
	return id;
}

static inline int
owned_lock_held(struct owned_lock *l)
{
	return atomic_load_explicit(&l->owner, memory_order_relaxed) == owned_lock_self();
}

static inline void
owned_lock_acquire(struct owned_lock *l)
{
	int rc;
	assert(!owned_lock_held(l)); /* non-recursive: re-entry is a bug */
	rc = pthread_mutex_lock(&l->mutex);
	assert(rc == 0);
	(void)rc;
	atomic_store_explicit(&l->owner, owned_lock_self(), memory_order_relaxed);
}

static inline void
owned_lock_release(struct owned_lock *l)
{
	assert(owned_lock_held(l));
	atomic_store_explicit(&l->owner, 0, memory_order_relaxed);
	(void)pthread_mutex_unlock(&l->mutex);
}

#endif
