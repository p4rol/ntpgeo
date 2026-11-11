/*
 * OpenBSD system calls Linux lacks, for the sanitizer test builds only:
 * they succeed and restrict nothing, so tests of the restrictions
 * themselves are left out on Linux.
 */
#include "compat.h"

int
pledge(const char *promises, const char *execpromises)
{
	(void)promises;
	(void)execpromises;
	return 0;
}

int
unveil(const char *path, const char *permissions)
{
	(void)path;
	(void)permissions;
	return 0;
}

/* The process title is left alone. */
void
setproctitle(const char *fmt, ...)
{
	(void)fmt;
}
