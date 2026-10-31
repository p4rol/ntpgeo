/*
 * Opening only files others cannot change: a good file and a sticky
 * directory pass; group- and world-writable files, a group-writable
 * directory, a symbolic link, a FIFO and a directory are refused with a
 * message naming the fix. Runs unprivileged.
 */
#include <sys/types.h>
#include <sys/stat.h>

#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../filecheck.h"

static char dir[] = "/tmp/ntpgeo-filecheck.XXXXXXXX";

static void
make(const char *name, mode_t mode, char *path)
{
	FILE *f;

	snprintf(path, PATH_MAX, "%s/%s", dir, name);
	assert((f = fopen(path, "w")) != NULL);
	fputs("data\n", f);
	fclose(f);
	assert(chmod(path, mode) == 0);
}

static void
refused(const char *path, enum filecheck_kind kind, const char *message)
{
	char error[512];

	assert(filecheck_open(path, kind, error, sizeof(error)) == -1);
	if (strstr(error, message) == NULL) {
		fprintf(stderr, "expected \"%s\", got \"%s\"\n", message,
		    error);
		abort();
	}
}

int
main(void)
{
	char path[PATH_MAX], link[PATH_MAX], sub[PATH_MAX], error[512];
	int fd;

	assert(mkdtemp(dir) != NULL);
	assert(chmod(dir, 0700) == 0);
	make("good", 0644, path);
	assert((fd = filecheck_open(path, FILECHECK_DATA, error,
		    sizeof(error))) != -1);
	close(fd);
	assert(filecheck_path(path, FILECHECK_CONFIG, error,
		   sizeof(error)) == 0);

	make("group", 0664, path);
	refused(path, FILECHECK_DATA, "writable by group: chmod go-w");
	make("world", 0646, path);
	refused(path, FILECHECK_CONFIG, "writable by others");
	snprintf(link, sizeof(link), "%s/link", dir);
	snprintf(path, sizeof(path), "%s/good", dir);
	assert(symlink(path, link) == 0);
	refused(link, FILECHECK_DATA, "is a symbolic link");
	snprintf(path, sizeof(path), "%s/fifo", dir);
	assert(mkfifo(path, 0600) == 0);
	refused(path, FILECHECK_DATA, "not a regular file");
	refused(dir, FILECHECK_DATA, "not a regular file");
	snprintf(path, sizeof(path), "%s/missing", dir);
	assert(filecheck_open(path, FILECHECK_DATA, error, sizeof(error)) ==
		-1 &&
	    errno == ENOENT);

	/* A group-writable directory: its files are refused. */
	snprintf(sub, sizeof(sub), "%s/shared", dir);
	assert(mkdir(sub, 0700) == 0 && chmod(sub, 0770) == 0);
	snprintf(path, sizeof(path), "%s/file", sub);
	assert(fclose(fopen(path, "w")) == 0 && chmod(path, 0644) == 0);
	refused(path, FILECHECK_DATA, "shared is writable by group");
	/* Sticky, as /tmp is: allowed. */
	assert(chmod(sub, 01777) == 0);
	assert(filecheck_path(path, FILECHECK_DATA, error, sizeof(error)) ==
	    0);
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
	printf("file check tests passed: good file, sticky directory, group, "
	       "others, link, FIFO, directory, shared directory\n");
	return 0;
}
