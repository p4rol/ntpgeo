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
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "../src/source_capacity.h"

int
main(void)
{
	size_t i;
	static const char *const invalid[] = {"", "-1", "+1", " 1", "1 ", "1\n",
	    "1x", "1.5", "0x10", "999999999999999999999999999999"};
	size_t value = 17;
	assert(source_capacity_parse(NULL, &value) == -1 && value == 17);
	for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++)
		assert(source_capacity_parse(invalid[i], &value) == -1 &&
		    value == 17);
	errno = ERANGE;
	assert(source_capacity_parse("00008", &value) == 0 && value == 8);
	assert(source_capacity_parse("0", &value) == 0 && value == 0);
	char maximum[64], overflow[64];
	snprintf(maximum, sizeof(maximum), "%zu", SIZE_MAX);
	assert(
	    source_capacity_parse(maximum, &value) == 0 && value == SIZE_MAX);
	memcpy(overflow, maximum, strlen(maximum) + 1);
	for (i = strlen(overflow); i != 0; i--) {
		if (overflow[i - 1] != '9') {
			overflow[i - 1]++;
			break;
		}
		overflow[i - 1] = '0';
	}
	assert(
	    source_capacity_parse(overflow, &value) == -1 && value == SIZE_MAX);
	assert(source_tracking_complete(0, 0));
	assert(
	    !source_tracking_complete(1, 0) && !source_tracking_complete(0, 1));
	assert(!source_tracking_complete(UINT64_MAX, 1));
	puts(
	    "source capacity parser tests passed: strict decimal, "
	    "SIZE_MAX/overflow, unchanged failure output, completeness causes");
	return 0;
}
