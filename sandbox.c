#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "sandbox.h"
#ifdef __OpenBSD__
#include <err.h>
#endif

#ifdef __OpenBSD__
int
sandbox_apply(const struct sandbox_paths *paths, int capture,
    int terminal_needed)
{
	char dbdir[PATH_MAX];
	char *slash;
	const char *promises;

	if (strlcpy(dbdir, paths->database, sizeof(dbdir)) >= sizeof(dbdir))
		return -1;
	slash = strrchr(dbdir, '/');
	if (slash != NULL && slash != dbdir)
		*slash = '\0';
	else
		strlcpy(dbdir, ".", sizeof(dbdir));
	if ((capture &&
		(unveil(paths->geoip, "r") == -1 ||
		    (strcmp(paths->asn, "off") != 0 &&
			unveil(paths->asn, "r") == -1))) ||
	    unveil(dbdir, capture ? "rwc" : "r") == -1 ||
	    unveil(NULL, NULL) == -1) {
		warn("unveil");
		return -1;
	}
	if (capture && terminal_needed)
		promises = "stdio rpath wpath cpath fattr flock tty";
	else if (capture)
		promises = "stdio rpath wpath cpath fattr flock";
	else
		promises = "stdio rpath flock";
	if (pledge(promises, NULL) == -1) {
		warn("pledge");
		return -1;
	}
	fprintf(stderr, "ntpgeo: sandbox active mode=%s\n",
	    capture ? "capture" : "report");
	return 0;
}
#else
int
sandbox_apply(const struct sandbox_paths *paths, int capture,
    int terminal_needed)
{
	(void)paths;
	(void)capture;
	(void)terminal_needed;
	return 0;
}
#endif
