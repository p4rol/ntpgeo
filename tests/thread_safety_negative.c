/*
 * Proves the compile-time lock check is live: built normally this file must
 * FAIL to compile (a guarded counter is written without its lock); built with
 * -DTS_NEGATIVE_LOCKED it must compile, so the failure is the analysis and
 * nothing else. Run by `make test-thread-safety`.
 */
#include "../owned_lock.h"

static struct owned_lock lock = OWNED_LOCK_INITIALIZER;
static unsigned long counter GUARDED_BY(lock);

static void bump(void) REQUIRES(lock);
static void
bump(void)
{
	counter++;
}

int
main(void)
{
#ifdef TS_NEGATIVE_LOCKED
	owned_lock_acquire(&lock);
	bump();
	owned_lock_release(&lock);
#else
	bump();
#endif
	return 0;
}
