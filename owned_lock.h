#ifndef NTPGEO_OWNED_LOCK_H
#define NTPGEO_OWNED_LOCK_H

#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>

#include "thread_safety.h"

/*
 * A mutex that records its owning thread, so "caller holds the lock" is an
 * assertion checked at run time rather than a comment. Non-recursive.
 * It also measures itself: contended waits are timed exactly, and hold time
 * is sampled on one acquisition in sixteen to keep the clock off most of the
 * per-packet path.
 */
struct CAPABILITY("mutex") owned_lock {
	pthread_mutex_t mutex;
	atomic_uintptr_t owner; /* 0 when free; written only by the holder */
	uint64_t acquired_ns; /* holder only: sample start, or 0 */
	uint32_t sample; /* holder only */
	atomic_uint_fast64_t acquisitions, contended, wait_max_ns, hold_max_ns;
};

struct owned_lock_stats {
	uint64_t acquisitions, contended, wait_max_ns, hold_max_ns;
};

#define OWNED_LOCK_INITIALIZER {PTHREAD_MUTEX_INITIALIZER, 0, 0, 0, 0, 0, 0, 0}

/*
 * Real monotonic time, compiled separately so tests that replace
 * clock_gettime for the coordinator do not distort lock measurements.
 */
uint64_t owned_lock_clock_ns(void);

_Static_assert(sizeof(pthread_t) <= sizeof(uintptr_t),
    "pthread_t must fit in uintptr_t");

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
	return atomic_load_explicit(&l->owner, memory_order_relaxed) ==
	    owned_lock_self();
}

static inline void
owned_lock_raise(atomic_uint_fast64_t *peak, uint64_t value)
{
	uint_fast64_t current =
	    atomic_load_explicit(peak, memory_order_relaxed);
	while (value > current &&
	    !atomic_compare_exchange_weak_explicit(peak, &current, value,
		memory_order_relaxed, memory_order_relaxed))
		;
}

static inline void owned_lock_acquire(struct owned_lock *l) ACQUIRE(*l)
NO_THREAD_SAFETY_ANALYSIS;
static inline void
owned_lock_acquire(struct owned_lock *l)
{
	assert(!owned_lock_held(l)); /* non-recursive: re-entry is a bug */
	if (pthread_mutex_trylock(&l->mutex) != 0) {
		uint64_t began = owned_lock_clock_ns();
		int rc = pthread_mutex_lock(&l->mutex);
		assert(rc == 0);
		(void)rc;
		owned_lock_raise(&l->wait_max_ns,
		    owned_lock_clock_ns() - began);
		atomic_fetch_add_explicit(&l->contended, 1,
		    memory_order_relaxed);
	}
	atomic_store_explicit(&l->owner, owned_lock_self(),
	    memory_order_relaxed);
	atomic_fetch_add_explicit(&l->acquisitions, 1, memory_order_relaxed);
	l->acquired_ns = (++l->sample & 15) == 0 ? owned_lock_clock_ns() : 0;
}

static inline void owned_lock_release(struct owned_lock *l) RELEASE(*l)
NO_THREAD_SAFETY_ANALYSIS;
static inline void
owned_lock_release(struct owned_lock *l)
{
	assert(owned_lock_held(l));
	if (l->acquired_ns != 0)
		owned_lock_raise(&l->hold_max_ns,
		    owned_lock_clock_ns() - l->acquired_ns);
	atomic_store_explicit(&l->owner, 0, memory_order_relaxed);
	(void)pthread_mutex_unlock(&l->mutex);
}

/*
 * For code that runs before any other thread exists: tells the compile-time
 * analysis the lock is held, and checks that it is at run time.
 */
static inline void owned_lock_assert_held(struct owned_lock *l)
    ASSERT_CAPABILITY(*l) NO_THREAD_SAFETY_ANALYSIS;
static inline void
owned_lock_assert_held(struct owned_lock *l)
{
	assert(owned_lock_held(l));
	(void)l;
}

static inline void
owned_lock_stats(struct owned_lock *l, struct owned_lock_stats *s)
{
	s->acquisitions =
	    atomic_load_explicit(&l->acquisitions, memory_order_relaxed);
	s->contended =
	    atomic_load_explicit(&l->contended, memory_order_relaxed);
	s->wait_max_ns =
	    atomic_load_explicit(&l->wait_max_ns, memory_order_relaxed);
	s->hold_max_ns =
	    atomic_load_explicit(&l->hold_max_ns, memory_order_relaxed);
}

#endif
