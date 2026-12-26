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
 * Startup warnings for the reference files: a missing default file and an
 * old one name their setup script, a fresh or explicitly named one is
 * quiet, and "off" is quiet.
 */
#include <sys/stat.h>

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include "../src/log.h"
#include "../src/reference.h"

static char logged[4096];

/* Runs nothing; returns what went to standard error since the last call. */
static const char *
drain(FILE *err)
{
	size_t n;

	fflush(stderr);
	rewind(err);
	n = fread(logged, 1, sizeof(logged) - 1, err);
	logged[n] = '\0';
	rewind(err);
	assert(ftruncate(fileno(err), 0) == 0);
	return logged;
}

/* ntpgeo-dbip's side file: its changed figure, or nothing. */
static void
info_file(const char *dir)
{
	char info[96], changed[16];
	FILE *f;

	snprintf(info, sizeof(info), "%s/db.mmdb.info", dir);
	assert((f = fopen(info, "w")) != NULL);
	fputs("# ntpgeo-dbip 1\n# fetched 2026-10-31T05:23:00Z built "
	      "2026-10-01 bytes 4033189 changed 1.2%\n",
	    f);
	fclose(f);
	reference_info_changed(info, changed, sizeof(changed));
	assert(strcmp(changed, "1.2%") == 0);
	assert(chmod(info, 0666) == 0); /* refused by the file check */
	reference_info_changed(info, changed, sizeof(changed));
	assert(changed[0] == '\0');
	unlink(info);
	reference_info_changed(info, changed, sizeof(changed));
	assert(changed[0] == '\0');
}

int
main(void)
{
	struct cloud_table kinds;
	struct registry_table registry;
	struct reference_file file = {"off", 0};
	char dir[] = "/tmp/ntpgeo-reference.XXXXXXXX", path[64];
	time_t now = 1800000000;
	FILE *err = tmpfile(), *f;

	assert(err != NULL && mkdtemp(dir) != NULL);
	log_init(1, LOG_DAEMON);
	assert(dup2(fileno(err), STDERR_FILENO) != -1);

	assert(reference_freshness("address kinds", "setup-kinds.sh", 0, 0, 3,
		   now) == 1);
	assert(strstr(drain(err), "warning: no address kinds; run doas sh "
				  "/usr/local/share/ntpgeo/setup-kinds.sh") !=
	    NULL);
	assert(reference_freshness("address kinds", "setup-kinds.sh", 1,
		   now - 2 * 86400, 3, now) == 0);
	assert(drain(err)[0] == '\0');
	assert(reference_freshness("registration ranges", "setup-registry.sh",
		   1, now - 10 * 86400, 3, now) == 1);
	assert(strstr(drain(err), "registration ranges are 10 days old") !=
	    NULL);
	assert(strstr(logged, "/usr/local/share/ntpgeo/setup-registry.sh") !=
	    NULL);
	/* A build time of 0 is unknown, not old. */
	assert(reference_freshness("x", "y", 1, 0, 3, now) == 0);

	/* The default file missing: not found, and the warning. */
	snprintf(path, sizeof(path), "%s/kinds.tsv", dir);
	memset(&kinds, 0, sizeof(kinds));
	assert(reference_clouds_load(&kinds, path, path, &file) == 0 &&
	    strcmp(file.status, "not found") == 0);
	assert(strstr(drain(err), "no address kinds") != NULL);
	/* Off: quiet. */
	assert(reference_registry_load(&registry, "off", path, &file) == 0 &&
	    strcmp(file.status, "off") == 0 && drain(err)[0] == '\0');
	/* Named explicitly and just written: loaded, no warning. */
	assert((f = fopen(path, "w")) != NULL);
	fputs(CLOUD_HEADER "\n3.0.0.0/8\taws\tx\n", f);
	fclose(f);
	assert(reference_clouds_load(&kinds, path, "/nonexistent", &file) ==
		0 &&
	    strcmp(file.status, "loaded") == 0);
	assert(strstr(drain(err), "warning") == NULL);
	cloud_table_clear(&kinds);
	/* Writable by group: a default file is skipped with a warning... */
	assert(chmod(path, 0664) == 0);
	assert(reference_clouds_load(&kinds, path, path, &file) == 0 &&
	    strcmp(file.status, "unreadable") == 0 && kinds.count == 0);
	assert(strstr(drain(err), "writable by group") != NULL);
	/* ...and a file named explicitly stops ntpgeo. */
	assert(reference_clouds_load(&kinds, path, "/nonexistent", &file) ==
	    -1);
	(void)drain(err);
	info_file(dir);
	unlink(path);
	rmdir(dir);
	fprintf(stdout, "reference warning tests passed: missing, old, "
			"fresh, off, named\n");
	return 0;
}
