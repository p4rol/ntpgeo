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
 * One line in, accepted (1) or not (0) out, by ntpgeo's own parser for the
 * format named: kinds, registry, networks or peeringdb. Each line is parsed
 * as a file holding just its header and that line. For kinds, "# kind"
 * lines before the others are declarations: no answer, and written into
 * every file after the version 2 header. The helpers' outputs go through
 * it in tests/test_differential.sh.
 */
#include <sys/types.h>
#include <sys/socket.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/asn_table.h"
#include "../src/cloud_table.h"
#include "../src/peeringdb.h"
#include "../src/registry_table.h"

/* The kinds declared so far, written before each kinds line. */
static char declarations[65536];

static int
accepted(const char *format, const char *line)
{
	char error[256];
	FILE *f = tmpfile();
	int ok = 0;

	if (f == NULL)
		exit(2);
	if (strcmp(format, "kinds") == 0) {
		struct cloud_table t;
		fprintf(f, "%s\n%s%s\n",
		    declarations[0] ? CLOUD_HEADER_V2 : CLOUD_HEADER,
		    declarations, line);
		rewind(f);
		if ((ok = cloud_table_parse(&t, f, error, sizeof(error)) == 0))
			cloud_table_clear(&t);
	} else if (strcmp(format, "registry") == 0) {
		struct registry_table t;
		fprintf(f, "%s\n%s\n", REGISTRY_HEADER, line);
		rewind(f);
		if ((ok = registry_table_parse(&t, f, error, sizeof(error)) ==
			0))
			registry_table_clear(&t);
	} else if (strcmp(format, "peeringdb") == 0) {
		struct peeringdb_table t;
		fprintf(f, "%s\n%s\n", PEERINGDB_HEADER_ORGS, line);
		rewind(f);
		if ((ok = peeringdb_parse(&t, f, error, sizeof(error)) == 0))
			peeringdb_clear(&t);
	} else if (strcmp(format, "networks") == 0) {
		struct asn_table t = {0};
		fprintf(f, "%s\n", line);
		rewind(f);
		ok = asn_table_parse(&t, f) == ASN_TABLE_OK && t.count == 1 &&
		    t.malformed == 0;
		asn_table_clear(&t);
	} else
		exit(2);
	fclose(f);
	return ok;
}

/*
 * A whole IPtoASN file from stdin, as ntpgeo loads it: "ranges malformed
 * fetched changed" ("-" for an empty field).
 */
static int
networks_file(void)
{
	struct asn_table t = {0};
	int rc = asn_table_parse(&t, stdin);

	printf("%zu %llu %s %s\n", rc == ASN_TABLE_OK ? t.count : 0,
	    (unsigned long long)t.malformed, t.fetched[0] ? t.fetched : "-",
	    t.changed[0] ? t.changed : "-");
	asn_table_clear(&t);
	return 0;
}

/*
 * A whole kinds, registration or PeeringDB file from stdin, as ntpgeo
 * loads it: "1", or "0" and the parser's reason.
 */
static int
whole_file(const char *format)
{
	char error[256] = "";
	int ok;

	if (strcmp(format, "kinds-file") == 0) {
		struct cloud_table t;
		if ((ok = cloud_table_parse(&t, stdin, error, sizeof(error)) ==
			0))
			cloud_table_clear(&t);
	} else if (strcmp(format, "registry-file") == 0) {
		struct registry_table t;
		if ((ok = registry_table_parse(&t, stdin, error,
			 sizeof(error)) == 0))
			registry_table_clear(&t);
	} else if (strcmp(format, "peeringdb-file") == 0) {
		struct peeringdb_table t;
		if ((ok = peeringdb_parse(&t, stdin, error, sizeof(error)) ==
			0))
			peeringdb_clear(&t);
	} else
		return 2;
	if (ok)
		puts("1");
	else
		printf("0 %s\n", error);
	return 0;
}

int
main(int argc, char *argv[])
{
	char line[8192];
	size_t n;

	if (argc == 2 && strcmp(argv[1], "networks-file") == 0)
		return networks_file();
	if (argc == 2 && strstr(argv[1], "-file") != NULL)
		return whole_file(argv[1]);
	if (argc != 2)
		return 2;
	while (fgets(line, sizeof(line), stdin) != NULL) {
		n = strlen(line);
		if (n > 0 && line[n - 1] == '\n')
			line[--n] = '\0';
		if (strcmp(argv[1], "kinds") == 0 &&
		    strncmp(line, "# kind ", 7) == 0) {
			if (strlen(declarations) + n + 2 > sizeof(declarations))
				return 2;
			strlcat(declarations, line, sizeof(declarations));
			strlcat(declarations, "\n", sizeof(declarations));
			continue;
		}
		printf("%d\n", accepted(argv[1], line));
	}
	return 0;
}
