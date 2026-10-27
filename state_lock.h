#ifndef NTPGEO_STATE_LOCK_H
#define NTPGEO_STATE_LOCK_H

#include <assert.h>

#include "owned_lock.h"

/*
 * The capture thread's live state (accounting, sources, polling, session
 * history). Data it guards is GUARDED_BY(state_lock) and functions that need
 * it are REQUIRES(state_lock), so clang checks both at compile time;
 * assert_state_locked() keeps the run-time check as a second net.
 */
extern struct owned_lock state_lock;

#define assert_state_locked() assert(owned_lock_held(&state_lock))

#endif
