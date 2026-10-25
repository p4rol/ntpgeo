#ifndef NTPGEO_THREAD_SAFETY_H
#define NTPGEO_THREAD_SAFETY_H

#include <pthread.h>

/* Clang thread-safety annotations. Under clang with -Wthread-safety, a missing
 * lock is a compile error instead of a run-time assertion; elsewhere these
 * expand to nothing.
 *
 * C limits what can be expressed: GUARDED_BY works on globals and on struct
 * fields guarded by a *global* lock, but a field cannot name a lock in its own
 * struct. Module structs with their own lock (the writer queue, the diagnostic
 * sink) therefore state their rules on functions with REQUIRES, not on fields. */
#if defined(__clang__) && defined(__has_attribute)
#if __has_attribute(capability)
#define TS_ATTR(x) __attribute__((x))
#endif
#endif
#ifndef TS_ATTR
#define TS_ATTR(x)
#endif

#define CAPABILITY(x)          TS_ATTR(capability(x))
#define GUARDED_BY(x)          TS_ATTR(guarded_by(x))
#define PT_GUARDED_BY(x)       TS_ATTR(pt_guarded_by(x))
#define REQUIRES(...)          TS_ATTR(requires_capability(__VA_ARGS__))
#define EXCLUDES(...)          TS_ATTR(locks_excluded(__VA_ARGS__))
#define ACQUIRE(...)           TS_ATTR(acquire_capability(__VA_ARGS__))
#define RELEASE(...)           TS_ATTR(release_capability(__VA_ARGS__))
#define TRY_ACQUIRE(...)       TS_ATTR(try_acquire_capability(__VA_ARGS__))
#define ASSERT_CAPABILITY(x)   TS_ATTR(assert_capability(x))
#define NO_THREAD_SAFETY_ANALYSIS TS_ATTR(no_thread_safety_analysis)

/* A pthread mutex the analysis understands. The mutex itself is .m, for
 * condition-variable waits and initialisation only. */
struct CAPABILITY("mutex") ts_mutex {
	pthread_mutex_t m;
};

#define TS_MUTEX_INITIALIZER {PTHREAD_MUTEX_INITIALIZER}

static inline int ts_mutex_init(struct ts_mutex *l) { return pthread_mutex_init(&l->m, NULL); }
static inline int ts_mutex_destroy(struct ts_mutex *l) { return pthread_mutex_destroy(&l->m); }

static inline void ts_mutex_lock(struct ts_mutex *l) ACQUIRE(*l) NO_THREAD_SAFETY_ANALYSIS;
static inline void
ts_mutex_lock(struct ts_mutex *l)
{
	(void)pthread_mutex_lock(&l->m);
}

static inline void ts_mutex_unlock(struct ts_mutex *l) RELEASE(*l) NO_THREAD_SAFETY_ANALYSIS;
static inline void
ts_mutex_unlock(struct ts_mutex *l)
{
	(void)pthread_mutex_unlock(&l->m);
}

/* Returns nonzero when the lock was taken. */
static inline int ts_mutex_trylock(struct ts_mutex *l) TRY_ACQUIRE(1, *l) NO_THREAD_SAFETY_ANALYSIS;
static inline int
ts_mutex_trylock(struct ts_mutex *l)
{
	return pthread_mutex_trylock(&l->m) == 0;
}

static inline int ts_cond_wait(pthread_cond_t *c, struct ts_mutex *l) REQUIRES(*l) NO_THREAD_SAFETY_ANALYSIS;
static inline int
ts_cond_wait(pthread_cond_t *c, struct ts_mutex *l)
{
	return pthread_cond_wait(c, &l->m);
}

static inline int ts_cond_timedwait(pthread_cond_t *c, struct ts_mutex *l,
    const struct timespec *deadline) REQUIRES(*l) NO_THREAD_SAFETY_ANALYSIS;
static inline int
ts_cond_timedwait(pthread_cond_t *c, struct ts_mutex *l, const struct timespec *deadline)
{
	return pthread_cond_timedwait(c, &l->m, deadline);
}

#endif
