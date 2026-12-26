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
/*
 * Opening only files others cannot change: a good file and a sticky
 * directory pass, and the descriptor is the file's, blocking; group- and
 * world-writable files, a group-writable or unreadable directory, a
 * symbolic link, a FIFO and a directory are refused with a message naming
 * the fix, EPERM, and no descriptor left open. As root, the owner rules.
 */
#include <sys/types.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../src/filecheck.h"
#include "check.h"

static char dir[] = "/tmp/ntpgeo-filecheck.XXXXXXXX";

static void
make(const char *name, mode_t mode, char *path)
{
	FILE *f;

	snprintf(path, PATH_MAX, "%s/%s", dir, name);
	REQUIRE((f = fopen(path, "w")) != NULL);
	fputs("data\n", f);
	fclose(f);
	REQUIRE(chmod(path, mode) == 0);
}

/* Descriptors 0 to 63 open now: the same after a call that left none. */
static uint64_t
open_fds(void)
{
	uint64_t open = 0;
	int fd;

	for (fd = 0; fd < 64; fd++)
		if (fcntl(fd, F_GETFD) != -1)
			open |= 1ULL << fd;
	return open;
}

static void
refused(const char *path, enum filecheck_kind kind, const char *message,
    int error_number)
{
	char error[512];
	uint64_t fds = open_fds();

	error[0] = '\0';
	CHECK(filecheck_open(path, kind, error, sizeof(error)) == -1);
	CHECK(errno == error_number);
	CHECK_STR(error, message);
	CHECK(open_fds() == fds);
	CHECK(filecheck_path(path, kind, error, sizeof(error)) == -1);
	CHECK(open_fds() == fds);
}

/* Opened: the file itself, read from the start, with blocking reads. */
static void
opened(const char *path, enum filecheck_kind kind)
{
	struct stat by_name, by_fd;
	char error[512], data[8];
	uint64_t fds = open_fds();
	int fd;

	REQUIRE((fd = filecheck_open(path, kind, error, sizeof(error))) != -1);
	REQUIRE(stat(path, &by_name) == 0 && fstat(fd, &by_fd) == 0);
	CHECK(by_name.st_dev == by_fd.st_dev);
	CHECK(by_name.st_ino == by_fd.st_ino);
	CHECK(read(fd, data, sizeof(data)) == 5);
	CHECK(memcmp(data, "data\n", 5) == 0);
	CHECK((fcntl(fd, F_GETFL) & O_NONBLOCK) == 0);
	close(fd);
	CHECK(open_fds() == fds);
	CHECK(filecheck_path(path, kind, error, sizeof(error)) == 0);
	CHECK(open_fds() == fds);
}

/*
 * As root (CI): someone else's file is refused, and _ntpgeo's is trusted
 * for data, as the networks and names files are, but not configuration.
 */
static void
owners(void)
{
	char path[PATH_MAX], message[128];
	struct passwd *pw;

	make("owned", 0644, path);
	REQUIRE((pw = getpwnam("nobody")) != NULL);
	REQUIRE(chown(path, pw->pw_uid, (gid_t)-1) == 0);
	snprintf(message, sizeof(message), "owned is owned by uid %u, not "
	    "root, the running user or _ntpgeo", (unsigned int)pw->pw_uid);
	refused(path, FILECHECK_DATA, message, EPERM);
	snprintf(message, sizeof(message), "owned is owned by uid %u, not "
	    "root or the running user", (unsigned int)pw->pw_uid);
	refused(path, FILECHECK_CONFIG, message, EPERM);
	if ((pw = getpwnam("_ntpgeo")) != NULL) {
		REQUIRE(chown(path, pw->pw_uid, (gid_t)-1) == 0);
		opened(path, FILECHECK_DATA);
		snprintf(message, sizeof(message), "owned is owned by uid %u, "
		    "not root or the running user", (unsigned int)pw->pw_uid);
		refused(path, FILECHECK_CONFIG, message, EPERM);
	}
	unlink(path);
}

int
main(void)
{
	char path[PATH_MAX], link[PATH_MAX], sub[PATH_MAX], error[512];

	REQUIRE(mkdtemp(dir) != NULL);
	REQUIRE(chmod(dir, 0700) == 0);
	make("good", 0644, path);
	opened(path, FILECHECK_DATA);
	opened(path, FILECHECK_CONFIG);
	/* Root's files are trusted, as the running user's are. */
	CHECK(filecheck_path("/etc/hosts", FILECHECK_CONFIG, error,
	    sizeof(error)) == 0);
	/* A name without a directory is in the current one. */
	REQUIRE(chdir(dir) == 0);
	opened("good", FILECHECK_DATA);
	REQUIRE(chdir("/") == 0);
	if (geteuid() == 0)
		owners();

	make("group", 0664, path);
	refused(path, FILECHECK_DATA, "writable by group: chmod go-w", EPERM);
	make("world", 0646, path);
	refused(path, FILECHECK_CONFIG, "writable by others", EPERM);
	snprintf(link, sizeof(link), "%s/link", dir);
	snprintf(path, sizeof(path), "%s/good", dir);
	REQUIRE(symlink(path, link) == 0);
	refused(link, FILECHECK_DATA,
	    "is a symbolic link; name the file itself", ELOOP);
	snprintf(path, sizeof(path), "%s/fifo", dir);
	REQUIRE(mkfifo(path, 0600) == 0);
	refused(path, FILECHECK_DATA, "fifo is not a regular file", EPERM);
	refused(dir, FILECHECK_DATA, "not a regular file", EPERM);
	snprintf(path, sizeof(path), "%s/missing", dir);
	refused(path, FILECHECK_DATA, "missing: No such file or directory",
	    ENOENT);

	/* A group-writable directory: its files are refused. */
	snprintf(sub, sizeof(sub), "%s/shared", dir);
	REQUIRE(mkdir(sub, 0700) == 0 && chmod(sub, 0770) == 0);
	snprintf(path, sizeof(path), "%s/file", sub);
	REQUIRE(fclose(fopen(path, "w")) == 0 && chmod(path, 0644) == 0);
	refused(path, FILECHECK_DATA, "shared is writable by group", EPERM);
	/*
	 * One that cannot be read, though its files can be opened; root
	 * reads it anyway.
	 */
	if (geteuid() != 0) {
		REQUIRE(chmod(sub, 0300) == 0);
		refused(path, FILECHECK_DATA, "shared: Permission denied",
		    EPERM);
	}
	/* Sticky, as /tmp is: allowed. */
	REQUIRE(chmod(sub, 01777) == 0);
	CHECK(filecheck_path(path, FILECHECK_DATA, error, sizeof(error)) == 0);
	unlink(path);
	rmdir(sub);

	snprintf(path, sizeof(path), "%s/good", dir);
	unlink(link);
	unlink(path);
	snprintf(path, sizeof(path), "%s/group", dir);
	unlink(path);
	snprintf(path, sizeof(path), "%s/world", dir);
	unlink(path);
	snprintf(path, sizeof(path), "%s/fifo", dir);
	unlink(path);
	rmdir(dir);
	printf("file check tests passed: good file and its descriptor, a name "
	       "in the current directory, sticky directory, group, others, "
	       "link, FIFO, directory, missing, shared and unreadable "
	       "directories, errno, nothing left open\n");
	return 0;
}
