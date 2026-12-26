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
 * The mmdb fuzz target's seeds (tests/fuzz/make_seeds.c, written by
 * tests/fuzz/mmdb_write.h) are the databases they are meant to be: the
 * installed libmaxminddb opens each through geoip_open, and each address
 * gives the country, or the unknown, the seed was written to give. Seeds
 * the library refused would leave the fuzzer in MMDB_open's refusals.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>

#include "../src/geoip.h"
#include "check.h"

/* geoip.c's only log call. */
void log_warnx(const char *, ...) __attribute__((__format__(printf, 1, 2)));

void
log_warnx(const char *format, ...)
{
	va_list ap;

	va_start(ap, format);
	vfprintf(stderr, format, ap);
	va_end(ap);
	fputc('\n', stderr);
}

static const struct {
	const char *seed, *address, *code;
	int found;
} expect[] = {
	{"v4-24", "192.0.2.1", "GB", 1}, {"v4-24", "198.51.100.1", "DE", 1},
	{"v4-24", "203.0.113.1", "??", 1}, {"v4-24", "10.0.0.1", "??", 0},
	{"v4-24", "2001:db8::1", "??", 0},
	{"v6-28", "192.0.2.1", "GB", 1}, {"v6-28", "198.51.100.1", "DE", 1},
	{"v6-28", "203.0.113.1", "??", 1}, {"v6-28", "2001:db8::1", "FR", 1},
	{"v6-28", "2001:db9::1", "??", 0}, {"v6-28", "10.0.0.1", "??", 0},
	{"v6-32", "192.0.2.1", "GB", 1}, {"v6-32", "198.51.100.1", "DE", 1},
	{"v6-32", "203.0.113.1", "??", 1}, {"v6-32", "2001:db8::1", "FR", 1},
	{"v6-32", "2001:db9::1", "??", 0},
	{"types", "192.0.2.1", "??", 1}, {"types", "198.51.100.1", "??", 1},
	{"types", "203.0.113.1", "??", 1}, {"types", "233.252.0.1", "??", 1},
	{"types", "192.88.99.1", "??", 1},
	{"pointers", "192.0.2.1", "GB", 1},
	{"pointers", "198.51.100.1", "GB", 1},
	{"self-pointer", "192.0.2.1", "??", 1},
};

static void
address(const char *text, struct sockaddr_storage *ss)
{
	struct sockaddr_in *in = (struct sockaddr_in *)ss;
	struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)ss;

	memset(ss, 0, sizeof(*ss));
	if (inet_pton(AF_INET, text, &in->sin_addr) == 1) {
		in->sin_family = AF_INET;
		return;
	}
	REQUIRE(inet_pton(AF_INET6, text, &in6->sin6_addr) == 1);
	in6->sin6_family = AF_INET6;
}

/* The seed's database, without its four addresses, as a file of its own. */
static void
seed_database(const char *seed, const char *path)
{
	static unsigned char data[1 << 16];
	FILE *f;
	size_t n;
	int fd;

	REQUIRE((f = fopen(seed, "rb")) != NULL);
	n = fread(data, 1, sizeof(data), f);
	fclose(f);
	REQUIRE(n > 32);
	REQUIRE((fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600)) != -1);
	REQUIRE(write(fd, data + 32, n - 32) == (ssize_t)(n - 32));
	close(fd);
}

int
main(int argc, char **argv)
{
	char dir[] = "/tmp/ntpgeo-mmdb-seeds.XXXXXXXX", path[PATH_MAX],
	     seed[PATH_MAX];
	size_t i;
	int checked = 0;

	if (argc != 2) {
		fprintf(stderr, "usage: test_mmdb_seeds SEED-DIRECTORY\n");
		return 2;
	}
	REQUIRE(mkdtemp(dir) != NULL);
	snprintf(path, sizeof(path), "%s/seed.mmdb", dir);
	for (i = 0; i < sizeof(expect) / sizeof(expect[0]); i++) {
		struct geoip g = {0};
		struct sockaddr_storage ss;
		MMDB_lookup_result_s result;
		char code[3];
		int error, known;

		if (i == 0 || strcmp(expect[i].seed, expect[i - 1].seed) != 0) {
			snprintf(seed, sizeof(seed), "%s/%s", argv[1],
			    expect[i].seed);
			seed_database(seed, path);
		}
		REQUIRE(geoip_open(&g, path) == 0);
		address(expect[i].address, &ss);
		known = geoip_country(&g, (struct sockaddr *)&ss, code);
		if (strcmp(code, expect[i].code) != 0 ||
		    known != (strcmp(expect[i].code, "??") != 0))
			fprintf(stderr, "%s %s: %s, not %s\n", expect[i].seed,
			    expect[i].address, code, expect[i].code);
		CHECK(strcmp(code, expect[i].code) == 0);
		CHECK(known == (strcmp(expect[i].code, "??") != 0));
		/* Found, or not, as written: not refused before the data. */
		result = MMDB_lookup_sockaddr(&g.mmdb, (struct sockaddr *)&ss,
		    &error);
		CHECK((error == MMDB_SUCCESS && result.found_entry) ==
		    expect[i].found);
		geoip_close(&g);
		checked++;
	}
	unlink(path);
	rmdir(dir);
	printf("mmdb seed tests passed: %d lookups in 6 seeds, 24-, 28- and "
	       "32-bit records, IPv4 and IPv6, codes of other types, "
	       "pointers\n", checked);
	return 0;
}
