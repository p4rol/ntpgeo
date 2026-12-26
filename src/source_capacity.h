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
#ifndef NTPGEO_SOURCE_CAPACITY_H
#define NTPGEO_SOURCE_CAPACITY_H

#include <stddef.h>
#include <stdint.h>

struct source_capacity_state {
	size_t record_limit;
	uint64_t limit_rejections;
	int tracking_incomplete;
};

static inline int
source_tracking_complete(uint64_t allocation_failures,
    uint64_t limit_rejections)
{
	return allocation_failures == 0 && limit_rejections == 0;
}

static inline int
source_capacity_parse(const char *text, size_t *limit)
{
	const unsigned char *p;
	size_t value = 0;
	if (text == NULL || *text == '\0')
		return -1;
	for (p = (const unsigned char *)text; *p != '\0'; p++) {
		size_t digit;
		if (*p < '0' || *p > '9')
			return -1;
		digit = (size_t)(*p - '0');
		if (value > (SIZE_MAX - digit) / 10)
			return -1;
		value = value * 10 + digit;
	}
	*limit = value;
	return 0;
}

static inline int
source_capacity_reject(const struct source_capacity_state *state,
    size_t retained)
{
	return state->record_limit != 0 && retained >= state->record_limit;
}

#endif
