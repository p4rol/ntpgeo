#include <err.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "sandbox.h"
#include "log.h"

int
sandbox_apply(const struct sandbox_paths *paths, enum sandbox_mode mode,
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
	if ((mode == SANDBOX_CAPTURE &&
		(unveil(paths->geoip, "r") == -1 ||
		    (strcmp(paths->asn, "off") != 0 &&
			unveil(paths->asn, "r") == -1))) ||
	    unveil(dbdir, mode == SANDBOX_WRITER ? "rwc" : "r") == -1 ||
	    (mode == SANDBOX_REPORT && paths->temp_dir != NULL &&
		unveil(paths->temp_dir, "rwc") == -1) ||
	    unveil(NULL, NULL) == -1) {
		warn("unveil");
		return -1;
	}
	switch (mode) {
	case SANDBOX_WRITER:
		promises = "stdio rpath wpath cpath fattr flock";
		break;
	case SANDBOX_CAPTURE:
		if (paths->control)
			promises = terminal_needed ? "stdio rpath unix tty" :
						     "stdio rpath unix";
		else
			promises = terminal_needed ? "stdio rpath tty" :
						     "stdio rpath";
		break;
	default:
		/* SQLite's temporary files, in their private directory only. */
		promises = paths->temp_dir != NULL ?
		    "stdio rpath wpath cpath flock" :
		    "stdio rpath flock";
		break;
	}
	if (pledge(promises, NULL) == -1) {
		warn("pledge");
		return -1;
	}
	log_detail("sandbox active mode=%s",
	    mode == SANDBOX_WRITER      ? "writer" :
		mode == SANDBOX_CAPTURE ? "capture" :
					  "report");
	return 0;
}
