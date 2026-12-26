/*
 * Copyright (c) 2026 p4rol
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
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
		/* No report writes a file: temporary data stays in memory. */
		promises = "stdio rpath flock";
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
