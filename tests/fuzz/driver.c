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
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Standalone driver for the libFuzzer entry points where libFuzzer is not
 * available (OpenBSD base). Runs every seed file given on the command line,
 * then a fixed number of deterministic mutations of each seed. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static uint64_t state = UINT64_C(0xa4093822299f31d0);

static uint64_t
next(void)
{
	state ^= state << 13; state ^= state >> 7; state ^= state << 17;
	return state;
}

int
main(int argc, char **argv)
{
	static uint8_t seed[1 << 16], buffer[1 << 16];
	unsigned long rounds = 20000, runs = 0;
	int first = 1;
	if (argc > 2 && strcmp(argv[1], "-runs") == 0) { rounds = strtoul(argv[2], NULL, 10); first = 3; }
	for (int a = first; a < argc; a++) {
		FILE *f = fopen(argv[a], "rb");
		size_t n;
		if (f == NULL) { perror(argv[a]); return 2; }
		n = fread(seed, 1, sizeof(seed), f);
		fclose(f);
		LLVMFuzzerTestOneInput(seed, n);
		runs++;
		for (unsigned long r = 0; r < rounds; r++) {
			size_t length = n;
			memcpy(buffer, seed, n);
			unsigned int edits = 1 + (unsigned int)(next() % 8);
			for (unsigned int e = 0; e < edits; e++) {
				size_t at = length ? (size_t)(next() % length) : 0;
				switch (next() % 4) {
				case 0: if (length) buffer[at] ^= (uint8_t)(1U << (next() % 8)); break;
				case 1: if (length) buffer[at] = (uint8_t)next(); break;
				case 2: length = length ? (size_t)(next() % (length + 1)) : 0; break;
				default: if (length < sizeof(buffer)) buffer[length++] = (uint8_t)next(); break;
				}
			}
			LLVMFuzzerTestOneInput(buffer, length);
			runs++;
		}
	}
	printf("fuzz driver: %lu inputs\n", runs);
	return 0;
}
