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
#include <sys/types.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pwd.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "filecheck.h"

#define FILECHECK_WRITER "_ntpgeo"

/* _ntpgeo's uid, looked up once; (uid_t)-1 when there is no such user. */
static uid_t
writer_uid(void)
{
	static int looked;
	static uid_t uid = (uid_t)-1;
	struct passwd *pw;

	if (!looked) {
		looked = 1;
		if ((pw = getpwnam(FILECHECK_WRITER)) != NULL)
			uid = pw->pw_uid;
	}
	return uid;
}

static int
trusted_owner(uid_t owner, enum filecheck_kind kind)
{
	return owner == 0 || owner == geteuid() ||
	    (kind == FILECHECK_DATA && owner == writer_uid() &&
		owner != (uid_t)-1);
}

/* 0 when st, the file or directory named what, is safe; else a message. */
static int
safe_status(const struct stat *st, const char *what, enum filecheck_kind kind,
    char *error, size_t size)
{
	if (!trusted_owner(st->st_uid, kind)) {
		snprintf(error, size, "%s is owned by uid %u, not root%s", what,
		    (unsigned int)st->st_uid,
		    kind == FILECHECK_DATA ? ", the running user or "
					     FILECHECK_WRITER :
					     " or the running user");
		return -1;
	}
	if (S_ISDIR(st->st_mode) && (st->st_mode & S_ISVTX))
		return 0;
	if (st->st_mode & (S_IWGRP | S_IWOTH)) {
		snprintf(error, size, "%s is writable by %s: chmod go-w %s",
		    what, st->st_mode & S_IWOTH ? "others" : "group", what);
		return -1;
	}
	return 0;
}

/* The directory holding path. */
static int
check_directory(const char *path, enum filecheck_kind kind, char *error,
    size_t size)
{
	char dir[PATH_MAX], *slash;
	struct stat st;
	int fd, rc;

	if (strlcpy(dir, path, sizeof(dir)) >= sizeof(dir)) {
		snprintf(error, size, "%s: name too long", path);
		return -1;
	}
	if ((slash = strrchr(dir, '/')) == NULL)
		strlcpy(dir, ".", sizeof(dir));
	else if (slash == dir)
		slash[1] = '\0';
	else
		*slash = '\0';
	if ((fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC)) == -1) {
		snprintf(error, size, "%s: %s", dir, strerror(errno));
		return -1;
	}
	rc = fstat(fd, &st) == 0 ? safe_status(&st, dir, kind, error, size) :
				   -1;
	close(fd);
	return rc;
}

int
filecheck_open(const char *path, enum filecheck_kind kind, char *error,
    size_t size)
{
	struct stat st;
	int fd, saved;

	(void)writer_uid();
	if ((fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)) ==
	    -1) {
		saved = errno;
		if (saved == ELOOP)
			snprintf(error, size,
			    "%s is a symbolic link; name the file itself",
			    path);
		else
			snprintf(error, size, "%s: %s", path, strerror(saved));
		errno = saved;
		return -1;
	}
	if (fstat(fd, &st) == -1) {
		snprintf(error, size, "%s: %s", path, strerror(errno));
		goto refused;
	}
	if (!S_ISREG(st.st_mode)) {
		snprintf(error, size, "%s is not a regular file", path);
		goto refused;
	}
	if (safe_status(&st, path, kind, error, size) == -1 ||
	    check_directory(path, kind, error, size) == -1)
		goto refused;
	/* Back to blocking reads; O_NONBLOCK only kept a FIFO from hanging. */
	(void)fcntl(fd, F_SETFL, 0);
	return fd;
refused:
	close(fd);
	errno = EPERM;
	return -1;
}

int
filecheck_path(const char *path, enum filecheck_kind kind, char *error,
    size_t size)
{
	int fd = filecheck_open(path, kind, error, size);

	if (fd == -1)
		return -1;
	close(fd);
	return 0;
}
