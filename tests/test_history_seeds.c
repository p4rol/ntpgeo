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
 * The history fuzz target's seeds reach every query: run through the entry
 * point (tests/fuzz/fuzz_targets.c, -DFUZZ_TARGET_HISTORY), each query must
 * answer with data for at least one seed. Seeds that reach nothing would
 * leave the fuzzer in the refusals; a schema change can do that quietly.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *, size_t);
extern unsigned int fuzz_history_reached;

static const char *const queries[] = {"status", "rows",
    "latest minute", "rate", "country", "countries", "historical",
    "address figures", "poll intervals", "source coverage", "source rows",
    "network totals"};

int
main(int argc, char **argv)
{
	static uint8_t seed[1 << 16];
	unsigned int all = (1U << (sizeof(queries) / sizeof(queries[0]))) - 1,
		     i;
	int a, failed = 0;

	for (a = 1; a < argc; a++) {
		FILE *f = fopen(argv[a], "rb");
		size_t n;

		if (f == NULL) {
			perror(argv[a]);
			return 2;
		}
		n = fread(seed, 1, sizeof(seed), f);
		fclose(f);
		LLVMFuzzerTestOneInput(seed, n);
	}
	for (i = 0; i < sizeof(queries) / sizeof(queries[0]); i++)
		if (!(fuzz_history_reached & 1U << i)) {
			fprintf(stderr,
			    "history seeds: no seed gives %s data\n",
			    queries[i]);
			failed = 1;
		}
	if (failed || (fuzz_history_reached & all) != all)
		return 1;
	printf("history seed tests passed: %d seeds reach all %zu queries\n",
	    argc - 1, sizeof(queries) / sizeof(queries[0]));
	return 0;
}
