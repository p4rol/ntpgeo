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
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>

#include <assert.h>
#include <err.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../src/geoip.h"
#include "../src/log.h"

/*
 * Deterministic mutation fuzzing of the path from a downloaded .mmdb file to
 * a country code: geoip.c over the real libmaxminddb. A private copy of a
 * real DB-IP file has bytes changed in its search tree, data section or
 * metadata, or is cut short; each result is opened and looked up, and then
 * put back, so the file is written once. An accepted file may answer
 * anything, but only as two capitals or "??". Anything this finds in the
 * library goes upstream; capture contains it meanwhile in an unprivileged,
 * pledged process. Skips without a DB-IP file. Built with UBSan in trap mode
 * and run with guard-page malloc.
 */
#ifdef NDEBUG
#error "fuzz_mmdb requires assertions"
#endif

#define CHANGES_MAX 8

/* geoip.c's only log call: a broken file is the expected case here. */
void
log_warnx(const char *format, ...)
{
	(void)format;
}

static uint64_t state = UINT64_C(0xa4093822299f31d1);

struct seed {
	unsigned char *data;
	size_t size, data_start, metadata_start;
	int fd;
	char path[PATH_MAX];
};

struct change {
	off_t at;
	unsigned char byte;
};

static uint64_t
next(void)
{
	state ^= state << 13;
	state ^= state >> 7;
	state ^= state << 17;
	return state;
}

/* A sockaddr for a random address, IPv4 or IPv6. */
static void
random_address(struct sockaddr_storage *ss)
{
	memset(ss, 0, sizeof(*ss));
	if (next() % 2) {
		struct sockaddr_in *in = (struct sockaddr_in *)ss;
		in->sin_family = AF_INET;
		in->sin_addr.s_addr = (in_addr_t)next();
	} else {
		struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)ss;
		uint64_t high = next(), low = next();
		in6->sin6_family = AF_INET6;
		memcpy(in6->sin6_addr.s6_addr, &high, 8);
		memcpy(in6->sin6_addr.s6_addr + 8, &low, 8);
	}
}

static void
check_lookups(struct geoip *g, unsigned long *known)
{
	int q;
	for (q = 0; q < 64; q++) {
		struct sockaddr_storage ss;
		char code[3];
		random_address(&ss);
		if (geoip_country(g, (struct sockaddr *)&ss, code)) {
			assert(code[0] >= 'A' && code[0] <= 'Z' &&
			    code[1] >= 'A' && code[1] <= 'Z' &&
			    code[2] == '\0');
			(*known)++;
		} else
			assert(strcmp(code, "??") == 0);
	}
}

/* A copy the file checks accept, and where its sections begin. */
static void
seed_load(struct seed *s, const char *source)
{
	struct geoip g = {0};
	struct stat st;
	char directory[] = "/tmp/ntpgeo-fuzz-mmdb.XXXXXXXX";
	int in = open(source, O_RDONLY);

	assert(in != -1 && fstat(in, &st) == 0);
	s->size = (size_t)st.st_size;
	assert((s->data = malloc(s->size)) != NULL);
	assert(read(in, s->data, s->size) == (ssize_t)s->size);
	close(in);
	assert(mkdtemp(directory) != NULL);
	assert(snprintf(s->path, sizeof(s->path), "%s/fuzz.mmdb",
		   directory) > 0);
	s->fd = open(s->path, O_RDWR | O_CREAT | O_EXCL, 0600);
	assert(s->fd != -1);
	assert(write(s->fd, s->data, s->size) == (ssize_t)s->size);
	assert(geoip_open(&g, s->path) == 0);
	s->data_start = (size_t)(g.mmdb.data_section - g.mmdb.file_content);
	s->metadata_start = (size_t)(g.mmdb.metadata_section -
	    g.mmdb.file_content);
	geoip_close(&g);
}

static void
seed_remove(struct seed *s)
{
	char *slash = strrchr(s->path, '/');
	close(s->fd);
	assert(unlink(s->path) == 0);
	*slash = '\0';
	assert(rmdir(s->path) == 0);
	free(s->data);
}

/* Anywhere in one section, the parts that steer the library most often. */
static off_t
pick_offset(const struct seed *s)
{
	switch (next() % 4) {
	case 0:
		return (off_t)(next() % 4096);
	case 1:
		return (off_t)(next() % s->data_start);
	case 2:
		return (off_t)(s->data_start +
		    next() % (s->metadata_start - s->data_start));
	default:
		return (off_t)(s->metadata_start - 16 +
		    next() % (s->size - s->metadata_start + 16));
	}
}

static size_t
mutate(const struct seed *s, struct change *changes)
{
	static const unsigned char interesting[] = {0x00, 0x01, 0x20, 0x41,
	    0x7f, 0x80, 0xc0, 0xe0, 0xff};
	size_t i, count = 1 + (size_t)(next() % CHANGES_MAX);
	for (i = 0; i < count; i++) {
		unsigned char byte = next() % 2 ?
		    interesting[next() % sizeof(interesting)] :
		    (unsigned char)next();
		changes[i].at = pick_offset(s);
		changes[i].byte = s->data[changes[i].at];
		assert(pwrite(s->fd, &byte, 1, changes[i].at) == 1);
	}
	return count;
}

/* Last change first: two may have landed on one byte. */
static void
restore(const struct seed *s, const struct change *changes, size_t count)
{
	while (count-- > 0)
		assert(pwrite(s->fd, &changes[count].byte, 1,
			   changes[count].at) == 1);
}

/* Cut short somewhere in the metadata or after the tree. */
static void
truncate_once(const struct seed *s, unsigned long *known,
    unsigned long *opened, unsigned long *refused)
{
	struct geoip g = {0};
	size_t from = s->data_start + next() % (s->size - s->data_start);

	assert(ftruncate(s->fd, (off_t)from) == 0);
	if (geoip_open(&g, s->path) == 0) {
		check_lookups(&g, known);
		geoip_close(&g);
		(*opened)++;
	} else
		(*refused)++;
	assert(pwrite(s->fd, s->data + from, s->size - from, (off_t)from) ==
	    (ssize_t)(s->size - from));
}

int
main(int argc, char **argv)
{
	static const char *const sources[] = {
	    "/var/db/ntpgeo-dbip/dbip-country-lite.mmdb",
	    "/var/db/dbip/dbip-country-lite.mmdb"};
	struct seed seed;
	struct change changes[CHANGES_MAX];
	struct geoip g = {0};
	unsigned long i, opened = 0, refused = 0, known = 0;
	unsigned long iterations = argc > 1 ?
	    (unsigned long)strtonum(argv[1], 0, 10000000, NULL) :
	    2000;
	const char *source = argc > 2 ? argv[2] : NULL;

	if (iterations == 0)
		return 2;
	for (i = 0; source == NULL && i < 2; i++)
		if (access(sources[i], R_OK) == 0)
			source = sources[i];
	if (source == NULL) {
		printf("mmdb fuzz skipped: no DB-IP file\n");
		return 0;
	}
	seed_load(&seed, source);
	for (i = 0; i < iterations; i++) {
		size_t count;
		if (next() % 16 == 0) {
			truncate_once(&seed, &known, &opened, &refused);
			continue;
		}
		count = mutate(&seed, changes);
		if (geoip_open(&g, seed.path) == 0) {
			check_lookups(&g, &known);
			geoip_close(&g);
			opened++;
		} else
			refused++;
		restore(&seed, changes, count);
	}
	/* Both outcomes seen, and the file is whole again. */
	assert(opened > 0 && refused > 0 && known > 0);
	assert(geoip_open(&g, seed.path) == 0);
	geoip_close(&g);
	seed_remove(&seed);
	printf("mmdb fuzz passed: files=%lu opened=%lu refused=%lu known=%lu\n",
	    iterations, opened, refused, known);
	return 0;
}
