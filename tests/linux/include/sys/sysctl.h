#ifndef NTPGEO_LINUX_SYSCTL_H
#define NTPGEO_LINUX_SYSCTL_H

/*
 * Linux has no sysctl(2). The memory size query fails, so settings.c takes
 * its fallback, as on a host where the query fails.
 */
#include <errno.h>
#include <stddef.h>

#define CTL_HW		6
#define HW_PHYSMEM64	19

static inline int
sysctl(const int *name, unsigned int namelen, void *oldp, size_t *oldlenp,
    void *newp, size_t newlen)
{
	(void)name;
	(void)namelen;
	(void)oldp;
	(void)oldlenp;
	(void)newp;
	(void)newlen;
	errno = ENOSYS;
	return -1;
}

#endif
