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
#include <sys/stat.h>

#include <assert.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../src/capture_child.h"
#include "../src/capture_session.h"

/*
 * Who the main process becomes when started as root: root-owned directories
 * and missing ones are refused with a fix, a private directory of another
 * user is accepted, and an open one warns. Without root the directory is this
 * user's; as root (CI) it is refused, then given to nobody.
 */
static void
test_database_owner(void)
{
	char error[2048], warning[1024],
	    dir[] = "/tmp/ntpgeo-privileges.XXXXXXXX", path[256];
	uid_t uid = 1, owner = getuid();
	gid_t gid = 1;
	struct stat tmp;
	struct passwd *nobody;
	assert(stat("/tmp", &tmp) == 0);
	if (tmp.st_uid == 0) {
		assert(
		    capture_session_database_owner("/tmp/ntpgeo.db", &uid, &gid,
			error, sizeof(error), warning, sizeof(warning)) == -1);
		assert(strstr(error, "owned by root") != NULL &&
		    strstr(error, "chown -R _ntpgeodb:_ntpgeodb /tmp") != NULL);
	}
	assert(
	    capture_session_database_owner("/no/such/dir/ntpgeo.db", &uid, &gid,
		error, sizeof(error), warning, sizeof(warning)) == -1 &&
	    strstr(error, "/no/such/dir") != NULL);
	assert(mkdtemp(dir) != NULL);
	snprintf(path, sizeof(path), "%s/ntpgeo.db", dir);
	assert(chmod(dir, 0700) == 0);
	if (geteuid() == 0) {
		assert(capture_session_database_owner(path, &uid, &gid, error,
			   sizeof(error), warning, sizeof(warning)) == -1);
		assert(strstr(error, "owned by root") != NULL &&
		    strstr(error, dir) != NULL);
		assert((nobody = getpwnam("nobody")) != NULL &&
		    nobody->pw_uid != 0);
		assert(chown(dir, nobody->pw_uid, nobody->pw_gid) == 0);
		owner = nobody->pw_uid;
	}
	assert(capture_session_database_owner(path, &uid, &gid, error,
		   sizeof(error), warning, sizeof(warning)) == 0);
	assert(uid == owner && warning[0] == '\0');
	assert(chmod(dir, 0750) == 0);
	assert(capture_session_database_owner(path, &uid, &gid, error,
		   sizeof(error), warning, sizeof(warning)) == 0);
	assert(strstr(warning, "can be read by other users") != NULL &&
	    strstr(warning, "chmod 700") != NULL);
	assert(rmdir(dir) == 0);
	/* Not root: nothing changes and nothing is refused. */
	if (geteuid() != 0)
		assert(capture_session_drop_privileges("/tmp/ntpgeo.db") == 0);
}

/* The capture process runs as _ntpgeo or not at all: no nobody fallback. */
static void
test_capture_identity(void)
{
	struct capture_child_identity id;
	struct passwd *pw = getpwnam(CAPTURE_CHILD_USER);
	if (pw == NULL)
		assert(capture_child_identity(&id) == -1 && !id.valid);
	else {
		assert(capture_child_identity(&id) == 0 && id.valid);
		assert(strcmp(id.name, CAPTURE_CHILD_USER) == 0 &&
		    id.uid == pw->pw_uid);
	}
}

int
main(void)
{
	test_database_owner();
	test_capture_identity();
	printf("privilege tests passed: database owner rules, no nobody "
	       "fallback (%s %s)\n",
	    CAPTURE_CHILD_USER,
	    getpwnam(CAPTURE_CHILD_USER) != NULL ? "present" : "absent");
	return 0;
}
