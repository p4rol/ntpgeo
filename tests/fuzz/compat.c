#include "compat.h"

#if !defined(__OpenBSD__)
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* OpenBSD's strtonum(3), for the Linux libFuzzer builds. */
long long
strtonum(const char *s, long long min, long long max, const char **errstr)
{
	long long value = 0;
	char *end;

	*errstr = NULL;
	if (min > max) {
		*errstr = "invalid";
		return 0;
	}
	errno = 0;
	value = strtoll(s, &end, 10);
	if (s == end || *end != '\0')
		*errstr = "invalid";
	else if ((value == LLONG_MIN && errno == ERANGE) || value < min)
		*errstr = "too small";
	else if ((value == LLONG_MAX && errno == ERANGE) || value > max)
		*errstr = "too large";
	return *errstr == NULL ? value : 0;
}

/* OpenBSD's freezero(3): cleared, then freed. */
void
freezero(void *p, size_t size)
{
	if (p == NULL)
		return;
	explicit_bzero(p, size);
	free(p);
}
#else
/* Nothing to supply on OpenBSD; keep the unit non-empty. */
typedef int compat_unused;
#endif
