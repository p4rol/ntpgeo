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
#include <assert.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../src/log.h"
#include "../src/options.h"

/*
 * Deterministic mutation fuzzing of the configuration parser (parse.y):
 * files built from its keywords, strings with quotes, backslashes,
 * newlines and NUL bytes, unterminated strings, numbers at and past their
 * limits, units, comments and tokens longer than the lexer's buffer. Each
 * file is parsed twice, to catch state kept between calls; an accepted one
 * must leave every path terminated and every number in range. Built with
 * UBSan in trap mode and run with guard-page malloc.
 */
#ifdef NDEBUG
#error "fuzz_conf requires assertions"
#endif

static uint64_t state = UINT64_C(0xa0761d6478bd642f);

static uint64_t
next(void)
{
	state ^= state << 13;
	state ^= state >> 7;
	state ^= state << 17;
	return state;
}

static void
token(FILE *f)
{
	static const char *const words[] = {"capture", "on", "buffer",
	    "database", "retention", "country", "network", "from", "names",
	    "address", "tracking", "max-memory", "kind", "cloud", "registry",
	    "off", "yes", "no", "days", "day", "hours", "hour", "em0",
	    "\"/var/db/x.db\"", "\"\"", "\"unterminated", "\"a\\\"b\"",
	    "\"line\nbreak\"", "16M", "2G", "1K", "0", "1", "400", "401",
	    "9223372036854775807", "99999999999999999999", "-1", "12h", "#",
	    "{", "}", "=", "\\", "'", "\t", " "};
	size_t i, n;

	switch (next() % 16) {
	case 0: /* a long word, past the lexer's buffer */
		n = (size_t)(PATH_MAX - 64 + next() % 200);
		if (next() % 2)
			fputc('"', f);
		for (i = 0; i < n; i++)
			fputc('a' + (int)(next() % 26), f);
		break;
	case 1: /* random bytes, NUL included */
		n = 1 + (size_t)(next() % 12);
		for (i = 0; i < n; i++)
			fputc((int)(next() % 256), f);
		break;
	default:
		fputs(words[next() % (sizeof(words) / sizeof(words[0]))], f);
	}
}

/* Mostly well-formed settings, with tokens thrown in. */
static void
write_file(FILE *f)
{
	static const char *const lines[] = {"capture on em0",
	    "capture buffer 16M", "capture database \"/var/db/ntpgeo/x.db\"",
	    "capture retention 30 days", "capture retention 36 hours",
	    "country database \"/var/db/c.mmdb\"", "network database off",
	    "network database from \"https://example.org/a.gz\"",
	    "network names off", "address tracking no",
	    "address max-memory 512M", "kind database off",
	    "cloud database \"/var/db/k.tsv\"", "registry database off",
	    "# a comment"};
	unsigned int count = (unsigned int)(next() % 12), l, t;

	for (l = 0; l < count; l++) {
		if (next() % 3) {
			size_t pick = (size_t)(next() %
			    (sizeof(lines) / sizeof(lines[0])));
			fputs(lines[pick], f);
		} else {
			for (t = (unsigned int)(1 + next() % 5); t > 0; t--) {
				token(f);
				fputc(' ', f);
			}
		}
		if (next() % 20)
			fputc('\n', f);
	}
}

static void
check_options(const struct options *o)
{
	assert(strnlen(o->db_path, sizeof(o->db_path)) < sizeof(o->db_path));
	assert(strnlen(o->geoip_path, sizeof(o->geoip_path)) <
	    sizeof(o->geoip_path));
	assert(strnlen(o->asn_mode, sizeof(o->asn_mode)) <
	    sizeof(o->asn_mode));
	assert(strnlen(o->peeringdb_path, sizeof(o->peeringdb_path)) <
	    sizeof(o->peeringdb_path));
	assert(strnlen(o->cloud_path, sizeof(o->cloud_path)) <
	    sizeof(o->cloud_path));
	assert(strnlen(o->registry_path, sizeof(o->registry_path)) <
	    sizeof(o->registry_path));
	assert(strnlen(o->iface_name, sizeof(o->iface_name)) <
	    sizeof(o->iface_name));
	assert(o->retention_minutes == 0 ||
	    (o->retention_minutes >= OPTIONS_RETENTION_MIN &&
		o->retention_minutes <= OPTIONS_RETENTION_MAX));
}

int
main(int argc, char **argv)
{
	struct options o;
	char path[] = "/tmp/ntpgeo-fuzz-conf.XXXXXXXX";
	unsigned long i, iterations = argc > 1 ?
	    (unsigned long)strtonum(argv[1], 0, 10000000, NULL) :
	    4000;
	unsigned long accepted = 0, refused = 0;
	uint64_t seed;
	int fd, first, second, null;
	FILE *f;

	if (argc > 2)
		state = (uint64_t)strtonum(argv[2], 0, LLONG_MAX, NULL) | 1;
	seed = state;
	if (iterations == 0 || (fd = mkstemp(path)) == -1)
		return 2;
	close(fd);
	log_init(1, 0);
	/* The parser's messages are not the point; keep them quiet. */
	assert((null = open("/dev/null", O_WRONLY)) != -1);
	fflush(stderr);
	assert(dup2(null, STDERR_FILENO) != -1);
	for (i = 0; i < iterations; i++) {
		assert((f = fopen(path, "w")) != NULL);
		write_file(f);
		assert(fclose(f) == 0);
		options_init(&o);
		first = parse_config(path, 1, &o);
		assert(first == 0 || first == -1);
		if (first == 0)
			check_options(&o);
		/* Again from scratch: the same answer. */
		options_init(&o);
		second = parse_config(path, 1, &o);
		assert(second == first);
		if (first == 0)
			accepted++;
		else
			refused++;
	}
	unlink(path);
	printf("configuration parser fuzzing passed: %lu files (%lu "
	       "accepted, %lu refused), seed %llu\n",
	    iterations, accepted, refused, (unsigned long long)seed);
	return 0;
}
