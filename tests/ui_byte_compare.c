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
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Records are a native uint64 length followed by exactly that many bytes.
 * Both captures must be produced on the same baseline validation host.
 */
int
main(int argc, char **argv)
{
	FILE *a, *b;
	size_t records = 0, total = 0;
	int result = 0;
	if (argc != 3)
		return 2;
	a = fopen(argv[1], "rb");
	b = fopen(argv[2], "rb");
	if (a == NULL || b == NULL)
		return 2;
	for (;;) {
		uint64_t na = 0, nb = 0;
		size_t ra = fread(&na, 1, sizeof(na), a),
		       rb = fread(&nb, 1, sizeof(nb), b);
		if (ra == 0 && rb == 0 && feof(a) && feof(b))
			break;
		if (ra != sizeof(na) || rb != sizeof(nb) || na > 1048576 ||
		    nb > 1048576) {
			result = 1;
			break;
		}
		unsigned char *da = malloc((size_t)na + 1),
			      *db = malloc((size_t)nb + 1);
		if (da == NULL || db == NULL)
			return 2;
		if (fread(da, 1, (size_t)na, a) != na ||
		    fread(db, 1, (size_t)nb, b) != nb)
			return 2;
		if (na != nb || memcmp(da, db, (size_t)na) != 0) {
			size_t i;
			fprintf(stderr,
			    "record %zu (view %zu mode %zu size %zu): lengths "
			    "%" PRIu64 "/%" PRIu64 "\n",
			    records, records / 14, records / 7 % 2, records % 7,
			    na, nb);
			size_t first = 0, n = (size_t)(na < nb ? na : nb);
			while (first < n && da[first] == db[first])
				first++;
			fprintf(stderr,
			    "first differing byte %zu, expected/actual hex:\n",
			    first);
			for (i = first > 24 ? first - 24 : 0;
			    i < n && i < first + 40; i++)
				fprintf(stderr, "%zu %02x %02x\n", i, da[i],
				    db[i]);
			result = 1;
		}
		total += (size_t)na;
		records++;
		free(da);
		free(db);
	}
	if (ferror(a) || ferror(b))
		result = 1;
	fclose(a);
	fclose(b);
	if (result == 0)
		printf("UI byte parity passed: %zu records, %zu payload "
		       "bytes\n",
		    records, total);
	return result;
}
