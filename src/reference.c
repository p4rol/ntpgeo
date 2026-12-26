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
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "fetched.h"
#include "filecheck.h"
#include "log.h"
#include "reference.h"

/* The tables the hooks read; set once, before capture starts. */
static const struct cloud_table *hook_clouds;
static const struct registry_table *hook_registry;

static time_t
file_time(const char *path)
{
	struct stat st;

	return stat(path, &st) == 0 ? st.st_mtime : 0;
}

int
reference_freshness(const char *what, const char *script, int found,
    time_t time, int stale_days, time_t now)
{
	long long days;

	if (!found) {
		log_warnx("warning: no %s; run doas sh %s/%s", what,
		    REFERENCE_SETUP_DIR, script);
		return 1;
	}
	if (time == 0 || now - time <= (time_t)stale_days * 86400)
		return 0;
	days = (long long)(now - time) / 86400;
	log_warnx("warning: the %s %s %lld days old; is its refresh "
		  "running? doas sh %s/%s",
	    what, days == 1 ? "is" : "are", days, REFERENCE_SETUP_DIR, script);
	return 1;
}

void
reference_info_changed(const char *path, char *out, size_t size)
{
	char line[256], error[256];
	FILE *f;
	int fd;

	out[0] = '\0';
	if ((fd = filecheck_open(path, FILECHECK_DATA, error,
		 sizeof(error))) == -1)
		return;
	if ((f = fdopen(fd, "r")) == NULL) {
		close(fd);
		return;
	}
	while (fgets(line, sizeof(line), f) != NULL) {
		line[strcspn(line, "\n")] = '\0';
		if (strncmp(line, "# fetched ", 10) == 0)
			fetched_changed(line, out, size);
	}
	fclose(f);
}

/*
 * "off", or the default file absent: nothing to load (1). 0 to load it.
 */
static int
nothing_to_load(const char *path, const char *default_path,
    struct reference_file *file)
{
	if (strcmp(path, "off") == 0) {
		file->status = "off";
		return 1;
	}
	if (strcmp(path, default_path) == 0 && access(path, F_OK) == -1 &&
	    errno == ENOENT) {
		file->status = "not found";
		return 1;
	}
	file->status = "";
	return 0;
}

/* A load failed: an error for a named file, else a warning. */
static int
not_loaded(const char *what, const char *error, int explicit_path,
    struct reference_file *file)
{
	log_warnx("%s%s %s", explicit_path ? "" : "warning: ", what, error);
	file->status = "unreadable";
	return explicit_path ? -1 : 0;
}

/* A default file missing or old: the warning naming its setup script. */
static void
check_default(const char *what, const char *script, const char *path,
    const char *default_path, const struct reference_file *file)
{
	if (strcmp(path, default_path) != 0 || strcmp(file->status, "off") == 0)
		return;
	(void)reference_freshness(what, script,
	    strcmp(file->status, "not found") != 0, file->time, 3, time(NULL));
}

int
reference_clouds_load(struct cloud_table *t, const char *path,
    const char *default_path, struct reference_file *file)
{
	char error[256];

	if (nothing_to_load(path, default_path, file)) {
		check_default("address kinds", "setup-kinds.sh", path,
		    default_path, file);
		return 0;
	}
	if (cloud_table_load(t, path, error, sizeof(error)) == -1)
		return not_loaded("address kinds", error,
		    strcmp(path, default_path) != 0, file);
	file->status = "loaded";
	file->time = file_time(path);
	log_info("address kinds: %zu prefixes%s%s", t->count,
	    t->fetched[0] ? ", fetched " : "", t->fetched);
	check_default("address kinds", "setup-kinds.sh", path, default_path,
	    file);
	return 0;
}

int
reference_registry_load(struct registry_table *t, const char *path,
    const char *default_path, struct reference_file *file)
{
	char error[256];

	if (nothing_to_load(path, default_path, file)) {
		check_default("registration ranges", "setup-registry.sh", path,
		    default_path, file);
		return 0;
	}
	if (registry_table_load(t, path, error, sizeof(error)) == -1)
		return not_loaded("registration ranges", error,
		    strcmp(path, default_path) != 0, file);
	file->status = "loaded";
	file->time = file_time(path);
	log_info("registration ranges: %zu%s%s", t->v4_count + t->v6_count,
	    t->fetched[0] ? ", fetched " : "", t->fetched);
	check_default("registration ranges", "setup-registry.sh", path,
	    default_path, file);
	return 0;
}

static size_t
cloud_hook(void *context, const struct sockaddr *sa)
{
	const struct cloud_entry *e = cloud_table_lookup(hook_clouds, sa);

	(void)context;
	return e != NULL ? (size_t)e->region_id + 1 : 0;
}

static size_t
registry_hook(void *context, const struct sockaddr *sa)
{
	(void)context;
	return registry_table_lookup(hook_registry, sa);
}

/* Accounting counts per kinds region: it learns which provider each is. */
static void
clouds_setup(struct accounting *a, const struct cloud_table *t)
{
	uint8_t *providers;
	size_t i;

	if (t->region_count == 0)
		return;
	if ((providers = malloc(t->region_count)) == NULL) {
		log_warnx("no memory for cloud region counts");
		return;
	}
	for (i = 0; i < t->region_count; i++)
		providers[i] = t->regions[i].provider;
	if (accounting_set_cloud_regions(a, cloud_kind_slots(t), providers,
		t->region_count) == -1)
		log_warnx("no memory for cloud region counts");
	free(providers);
}

void
reference_accounting_setup(struct accounting *a, const struct cloud_table *c,
    const struct registry_table *r)
{
	hook_clouds = c;
	hook_registry = r;
	a->hooks.cloud = cloud_hook;
	a->hooks.registry = registry_hook;
	clouds_setup(a, c);
	if (r->country_count != 0 &&
	    accounting_set_registry_countries(a, r->countries,
		r->country_count) == -1)
		log_warnx("no memory for registration counts");
}
